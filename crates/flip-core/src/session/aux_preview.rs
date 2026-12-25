#[allow(unused_imports)]
use super::*;

impl SessionManager {
    /// Clear cached "aux SFTP unsupported" flag for `session_id` (e.g. after InlineSftpDrawer
    /// releases a `MaxSessions=2` channel slot).
    pub fn clear_aux_sftp_unsupported(&self, session_id: &str) {
        if let Ok(rt) = self.get_runtime(session_id)
            && let SessionTransport::Ssh {
                aux_sftp_unsupported_epoch,
                ..
            } = &rt.transport
        {
            aux_sftp_unsupported_epoch.store(0, Ordering::Release);
        }
    }

    /// Release the read-only auxiliary SFTP channel for `session_id` so interactive SFTP drawers
    /// or editors can claim the 2nd SSH channel under `MaxSessions=2` without triggering an
    /// independent SSH connection (v0.6.1 P1-04).
    pub async fn release_aux_sftp(&self, session_id: &str) -> FlipResult<()> {
        let rt = self.get_runtime(session_id)?;
        let SessionTransport::Ssh {
            aux_sftp,
            aux_sftp_raw_slot,
            aux_sftp_unsupported_epoch,
            ..
        } = &rt.transport
        else {
            return Ok(());
        };
        if let Some((_, raw)) = aux_sftp_raw_slot.lock().unwrap().take() {
            let _ = raw.close_session();
        }
        let old = aux_sftp.lock().await.take();
        if let Some(aux) = old {
            aux.close();
        }
        aux_sftp_unsupported_epoch.store(0, Ordering::Release);
        // Yield briefly so the SSH channel close packet flushes before a subsequent SFTP open.
        tokio::time::sleep(Duration::from_millis(15)).await;
        Ok(())
    }

    /// Lazily obtain (or initialize single-flight) the read-only `RawSftpSession` for an SSH session.
    /// Returns `Ok(Some((raw, home_dir, epoch)))` on success, or `Ok(None)` when the session should
    /// fall back gracefully to native shell completion.
    async fn get_or_init_aux_sftp(
        &self,
        rt: &Arc<SessionRuntime>,
        init_timeout: Duration,
    ) -> FlipResult<Option<(Arc<RawSftpSession>, Option<String>, u64)>> {
        let (running, is_tmux) = {
            let info = rt.info.lock().unwrap();
            (
                info.state == SessionState::Running,
                info.tmux_binding.is_some(),
            )
        };
        if !running || is_tmux {
            return Ok(None);
        }
        let SessionTransport::Ssh {
            ssh_handle,
            ssh_conn_epoch,
            aux_sftp,
            aux_sftp_raw_slot,
            aux_sftp_unsupported_epoch,
            ..
        } = &rt.transport
        else {
            return Ok(None);
        };

        let epoch = ssh_conn_epoch.load(Ordering::Acquire);
        if epoch == 0 {
            return Ok(None);
        }
        if aux_sftp_unsupported_epoch.load(Ordering::Acquire) == epoch {
            return Ok(None);
        }

        let handle = match ssh_handle.lock().unwrap().clone() {
            Some(h) if !h.is_closed() => h,
            _ => return Ok(None),
        };
        if ssh_conn_epoch.load(Ordering::Acquire) != epoch {
            return Ok(None);
        }

        // Single-flight acquire/init guarded by `aux_sftp` tokio Mutex, bounded by `init_timeout`.
        let Ok(mut guard) = tokio::time::timeout(init_timeout, aux_sftp.lock()).await else {
            return Ok(None);
        };

        // Re-check epoch after acquiring lock
        if ssh_conn_epoch.load(Ordering::Acquire) != epoch {
            if let Some(old) = guard.take() {
                old.close();
            }
            return Ok(None);
        }
        if aux_sftp_unsupported_epoch.load(Ordering::Acquire) == epoch {
            return Ok(None);
        }

        if let Some(existing) = guard.as_ref() {
            if existing.epoch == epoch {
                return Ok(Some((
                    Arc::clone(&existing.raw),
                    existing.home_dir.clone(),
                    epoch,
                )));
            }
            if let Some(stale) = guard.take() {
                stale.close();
            }
        }

        let open_res = tokio::time::timeout(init_timeout, async {
            let ch = handle.channel_open_session().await.map_err(|e| {
                FlipError::SshProtocol {
                    stage: "aux_sftp".into(),
                    message: format!("channel_open_session failed: {e}"),
                }
            })?;
            ch.request_subsystem(true, "sftp").await.map_err(|e| {
                FlipError::SshProtocol {
                    stage: "aux_sftp".into(),
                    message: format!("request_subsystem(sftp) failed: {e}"),
                }
            })?;
            let raw = Arc::new(RawSftpSession::new(ch.into_stream()));
            raw.set_timeout(3);
            raw.init().await.map_err(|e| FlipError::SshProtocol {
                stage: "aux_sftp".into(),
                message: format!("SFTP init failed: {e}"),
            })?;
            let home_dir = match tokio::time::timeout(
                Duration::from_millis(120),
                raw.realpath("."),
            )
            .await
            {
                Ok(Ok(name)) => name
                    .files
                    .first()
                    .map(|f| f.filename.clone()),
                _ => None,
            };
            Ok::<_, FlipError>((raw, home_dir))
        })
        .await;

        match open_res {
            Ok(Ok((raw, home_dir))) => {
                // Re-verify epoch didn't rotate while initializing; discard immediately if stale.
                if ssh_conn_epoch.load(Ordering::Acquire) != epoch {
                    let _ = raw.close_session();
                    return Ok(None);
                }
                *aux_sftp_raw_slot.lock().unwrap() = Some((epoch, Arc::clone(&raw)));
                *guard = Some(EphemeralAuxSftp {
                    epoch,
                    raw: Arc::clone(&raw),
                    home_dir: home_dir.clone(),
                });
                Ok(Some((raw, home_dir, epoch)))
            }
            Ok(Err(_)) => {
                // Record unsupported for this connection epoch only on explicit SSH refusal
                // (e.g. MaxSessions=1 or disabled sftp subsystem); reset automatically on reconnect.
                if ssh_conn_epoch.load(Ordering::Acquire) == epoch {
                    aux_sftp_unsupported_epoch.store(epoch, Ordering::Release);
                }
                Ok(None)
            }
            Err(_) => {
                // Transient init timeout: fall back cleanly without permanently poisoning this epoch.
                Ok(None)
            }
        }
    }

    async fn drop_aux_sftp_if_epoch(&self, rt: &Arc<SessionRuntime>, epoch: u64) {
        if let SessionTransport::Ssh {
            aux_sftp,
            aux_sftp_raw_slot,
            ..
        } = &rt.transport
        {
            {
                let mut raw_slot = aux_sftp_raw_slot.lock().unwrap();
                if raw_slot.as_ref().is_some_and(|(ep, _)| *ep == epoch) {
                    if let Some((_, raw)) = raw_slot.take() {
                        let _ = raw.close_session();
                    }
                }
            }
            if let Ok(mut guard) = aux_sftp.try_lock()
                && guard.as_ref().is_some_and(|a| a.epoch == epoch)
                && let Some(old) = guard.take()
            {
                old.close();
            }
        }
    }

    /// Bounded directory listing for Tab path completion (v0.6.1 M1 / P2-01).
    /// - Local sessions: `spawn_blocking` `std::fs::read_dir`, stopping at `max_scan`.
    /// - SSH sessions: `RawSftpSession` `opendir` + batched `readdir` + RAII `RawHandleGuard`
    ///   ensuring the remote dir handle is always closed even on timeout cancellation.
    pub async fn complete_session_path(
        &self,
        session_id: &str,
        dir_path: &str,
        dirs_only: bool,
        max_scan: usize,
        timeout_ms: u64,
    ) -> FlipResult<PathCompletionResult> {
        let rt = self.get_runtime(session_id)?;
        let limit = max_scan.clamp(1, 2048);
        let budget = Duration::from_millis(timeout_ms.clamp(50, 5000));
        let (kind, cwd, running, is_tmux) = {
            let info = rt.info.lock().unwrap();
            (
                info.kind,
                info.cwd.clone(),
                info.state == SessionState::Running,
                info.tmux_binding.is_some(),
            )
        };
        if !running || is_tmux {
            return Ok(PathCompletionResult {
                resolved_dir: dir_path.to_string(),
                entries: Vec::new(),
                truncated: false,
                fallback_to_shell: true,
                ssh_conn_epoch: self.get_ssh_conn_epoch(session_id).unwrap_or(0),
            });
        }

        match kind {
            SessionKind::Local => {
                let target = expand_local_path(dir_path, cwd.as_deref());
                let resolved_dir = target.to_string_lossy().into_owned();
                let scan_res = tokio::time::timeout(
                    budget,
                    tokio::task::spawn_blocking(move || -> std::io::Result<(Vec<PathCompletionEntry>, bool)> {
                        let rd = std::fs::read_dir(&target)?;
                        let mut entries = Vec::new();
                        let mut scanned_raw = 0usize;
                        let mut truncated = false;
                        for item in rd {
                            let Ok(ent) = item else { continue };
                            let name = ent.file_name().to_string_lossy().into_owned();
                            if name == "." || name == ".." {
                                continue;
                            }
                            if scanned_raw >= limit {
                                truncated = true;
                                break;
                            }
                            scanned_raw += 1;
                            let path = ent.path();
                            let lmeta = std::fs::symlink_metadata(&path).ok();
                            let is_symlink = lmeta
                                .as_ref()
                                .is_some_and(|m| m.file_type().is_symlink());
                            let fmeta = if is_symlink {
                                std::fs::metadata(&path).ok().or(lmeta)
                            } else {
                                lmeta
                            };
                            let is_dir = fmeta.as_ref().is_some_and(|m| m.is_dir());
                            let size = fmeta.as_ref().map(|m| m.len()).unwrap_or(0);
                            let is_executable = !is_dir
                                && fmeta.as_ref().is_some_and(local_meta_is_executable);
                            if dirs_only && !is_dir {
                                continue;
                            }
                            entries.push(PathCompletionEntry {
                                name,
                                is_dir,
                                is_symlink,
                                is_executable,
                                size,
                            });
                        }
                        Ok((entries, truncated))
                    }),
                )
                .await;

                match scan_res {
                    Ok(Ok(Ok((entries, truncated)))) => Ok(PathCompletionResult {
                        resolved_dir,
                        entries,
                        truncated,
                        fallback_to_shell: false,
                        ssh_conn_epoch: 0,
                    }),
                    _ => Ok(PathCompletionResult {
                        resolved_dir,
                        entries: Vec::new(),
                        truncated: false,
                        fallback_to_shell: true,
                        ssh_conn_epoch: 0,
                    }),
                }
            }
            SessionKind::Ssh => {
                let init_timeout = budget.max(Duration::from_millis(450));
                let Some((raw, home_dir, epoch)) = self.get_or_init_aux_sftp(&rt, init_timeout).await?
                else {
                    return Ok(PathCompletionResult {
                        resolved_dir: dir_path.to_string(),
                        entries: Vec::new(),
                        truncated: false,
                        fallback_to_shell: true,
                        ssh_conn_epoch: self.get_ssh_conn_epoch(session_id).unwrap_or(0),
                    });
                };

                let remote_dir = expand_remote_path(dir_path, cwd.as_deref(), home_dir.as_deref());
                let scan_res = tokio::time::timeout(budget, async {
                    let dir_handle = raw.opendir(remote_dir.as_str()).await?;
                    let guard = RawHandleGuard::new(Arc::clone(&raw), dir_handle.handle);
                    let mut entries: Vec<PathCompletionEntry> = Vec::new();
                    let mut scanned_raw = 0usize;
                    let mut truncated = false;
                    let mut symlink_indices: Vec<usize> = Vec::new();

                    'scan: loop {
                        match raw.readdir(guard.handle()).await {
                            Ok(name_pkt) => {
                                if name_pkt.files.is_empty() {
                                    break;
                                }
                                for f in name_pkt.files {
                                    let fname = f.filename.clone();
                                    if fname == "." || fname == ".." {
                                        continue;
                                    }
                                    if scanned_raw >= limit {
                                        truncated = true;
                                        break 'scan;
                                    }
                                    scanned_raw += 1;
                                    let is_symlink = f.attrs.is_symlink();
                                    let is_dir = f.attrs.is_dir();
                                    let perms = f.attrs.permissions.unwrap_or(0);
                                    let is_executable = !is_dir && (perms & 0o111 != 0);
                                    let size = f.attrs.size.unwrap_or(0);
                                    if is_symlink && symlink_indices.len() < 16 {
                                        symlink_indices.push(entries.len());
                                        entries.push(PathCompletionEntry {
                                            name: fname,
                                            is_dir,
                                            is_symlink: true,
                                            is_executable,
                                            size,
                                        });
                                    } else if !dirs_only || is_dir {
                                        entries.push(PathCompletionEntry {
                                            name: fname,
                                            is_dir,
                                            is_symlink,
                                            is_executable,
                                            size,
                                        });
                                    }
                                }
                            }
                            Err(SftpClientError::Status(s))
                                if s.status_code == StatusCode::Eof =>
                            {
                                break;
                            }
                            Err(e) => {
                                guard.close_now().await;
                                return Err(e);
                            }
                        }
                    }

                    guard.close_now().await;

                    // Resolve up to 16 symlinks to learn whether they point to directories
                    if !symlink_indices.is_empty() {
                        for idx in symlink_indices {
                            let child_path = join_remote_path(&remote_dir, &entries[idx].name);
                            if let Ok(attrs) = raw.stat(child_path.as_str()).await {
                                entries[idx].is_dir = attrs.attrs.is_dir();
                                if !entries[idx].is_dir {
                                    let p = attrs.attrs.permissions.unwrap_or(0);
                                    entries[idx].is_executable = p & 0o111 != 0;
                                }
                            }
                        }
                        if dirs_only {
                            entries.retain(|e| e.is_dir);
                        }
                    }

                    Ok::<_, SftpClientError>((entries, truncated))
                })
                .await;

                // Ensure epoch did not rotate while scanning
                if self.get_ssh_conn_epoch(session_id) != Some(epoch) {
                    return Ok(PathCompletionResult {
                        resolved_dir: remote_dir,
                        entries: Vec::new(),
                        truncated: false,
                        fallback_to_shell: true,
                        ssh_conn_epoch: self.get_ssh_conn_epoch(session_id).unwrap_or(0),
                    });
                }

                match scan_res {
                    Ok(Ok((entries, truncated))) => Ok(PathCompletionResult {
                        resolved_dir: remote_dir,
                        entries,
                        truncated,
                        fallback_to_shell: false,
                        ssh_conn_epoch: epoch,
                    }),
                    Ok(Err(SftpClientError::Status(s)))
                        if matches!(
                            s.status_code,
                            StatusCode::NoSuchFile | StatusCode::PermissionDenied
                        ) =>
                    {
                        Ok(PathCompletionResult {
                            resolved_dir: remote_dir,
                            entries: Vec::new(),
                            truncated: false,
                            fallback_to_shell: true,
                            ssh_conn_epoch: epoch,
                        })
                    }
                    Ok(Err(SftpClientError::UnexpectedBehavior(_)))
                    | Ok(Err(SftpClientError::IO(_))) => {
                        self.drop_aux_sftp_if_epoch(&rt, epoch).await;
                        Ok(PathCompletionResult {
                            resolved_dir: remote_dir,
                            entries: Vec::new(),
                            truncated: false,
                            fallback_to_shell: true,
                            ssh_conn_epoch: epoch,
                        })
                    }
                    _ => Ok(PathCompletionResult {
                        resolved_dir: remote_dir,
                        entries: Vec::new(),
                        truncated: false,
                        fallback_to_shell: true,
                        ssh_conn_epoch: epoch,
                    }),
                }
            }
            _ => Ok(PathCompletionResult {
                resolved_dir: dir_path.to_string(),
                entries: Vec::new(),
                truncated: false,
                fallback_to_shell: true,
                ssh_conn_epoch: 0,
            }),
        }
    }

    /// Stat a path within a session (local filesystem or SSH `EphemeralAuxSftp`) (v0.6.1 M2).
    pub async fn stat_session_path(
        &self,
        session_id: &str,
        target_path: &str,
    ) -> FlipResult<SessionPathStat> {
        let rt = self.get_runtime(session_id)?;
        let (kind, cwd) = {
            let info = rt.info.lock().unwrap();
            (info.kind, info.cwd.clone())
        };
        match kind {
            SessionKind::Local => {
                let target = expand_local_path(target_path, cwd.as_deref());
                let fallback_resolved = target.to_string_lossy().into_owned();
                let stat = tokio::task::spawn_blocking(move || -> SessionPathStat {
                    let lmeta = match std::fs::symlink_metadata(&target) {
                        Ok(m) => m,
                        Err(_) => {
                            return SessionPathStat {
                                exists: false,
                                resolved_path: fallback_resolved,
                                is_dir: false,
                                is_file: false,
                                is_symlink: false,
                                is_executable: false,
                                size: 0,
                                permissions: 0,
                                mtime: None,
                                ssh_conn_epoch: 0,
                            };
                        }
                    };
                    let is_symlink = lmeta.file_type().is_symlink();
                    let fmeta = if is_symlink {
                        std::fs::metadata(&target).ok().unwrap_or(lmeta)
                    } else {
                        lmeta
                    };
                    let resolved_path = std::fs::canonicalize(&target)
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or(fallback_resolved);
                    let is_dir = fmeta.is_dir();
                    let is_file = fmeta.is_file();
                    let size = fmeta.len();
                    let permissions = local_meta_mode(&fmeta);
                    let is_executable = !is_dir && local_meta_is_executable(&fmeta);
                    let mtime = fmeta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64);
                    SessionPathStat {
                        exists: true,
                        resolved_path,
                        is_dir,
                        is_file,
                        is_symlink,
                        is_executable,
                        size,
                        permissions,
                        mtime,
                        ssh_conn_epoch: 0,
                    }
                })
                .await
                .map_err(|e| FlipError::InvalidArgument(format!("stat task failed: {e}")))?;
                Ok(stat)
            }
            SessionKind::Ssh => {
                let Some((raw, home_dir, epoch)) = self
                    .get_or_init_aux_sftp(&rt, Duration::from_millis(800))
                    .await?
                else {
                    return Err(FlipError::SshProtocol {
                        stage: "aux_sftp".into(),
                        message: "Auxiliary SFTP channel unavailable for this session".into(),
                    });
                };
                let remote_path =
                    expand_remote_path(target_path, cwd.as_deref(), home_dir.as_deref());
                let op = tokio::time::timeout(Duration::from_millis(1200), async {
                    let lstat = match raw.lstat(remote_path.as_str()).await {
                        Ok(a) => a,
                        Err(SftpClientError::Status(s))
                            if s.status_code == StatusCode::NoSuchFile =>
                        {
                            return Ok::<_, SftpClientError>(SessionPathStat {
                                exists: false,
                                resolved_path: remote_path.clone(),
                                is_dir: false,
                                is_file: false,
                                is_symlink: false,
                                is_executable: false,
                                size: 0,
                                permissions: 0,
                                mtime: None,
                                ssh_conn_epoch: epoch,
                            });
                        }
                        Err(e) => return Err(e),
                    };
                    let is_symlink = lstat.attrs.is_symlink();
                    let attrs = if is_symlink {
                        raw.stat(remote_path.as_str())
                            .await
                            .map(|a| a.attrs)
                            .unwrap_or(lstat.attrs)
                    } else {
                        lstat.attrs
                    };
                    let resolved_path = raw
                        .realpath(remote_path.as_str())
                        .await
                        .ok()
                        .and_then(|n| {
                            n.files
                                .first()
                                .map(|f| f.filename.clone())
                        })
                        .unwrap_or_else(|| remote_path.clone());
                    let is_dir = attrs.is_dir();
                    let is_file = attrs.is_regular() || (!is_dir && !attrs.is_fifo());
                    let perms = attrs.permissions.unwrap_or(0);
                    let is_executable = !is_dir && (perms & 0o111 != 0);
                    Ok(SessionPathStat {
                        exists: true,
                        resolved_path,
                        is_dir,
                        is_file,
                        is_symlink,
                        is_executable,
                        size: attrs.size.unwrap_or(0),
                        permissions: perms,
                        mtime: attrs.mtime.map(|m| m as i64),
                        ssh_conn_epoch: epoch,
                    })
                })
                .await;

                match op {
                    Ok(Ok(st)) => Ok(st),
                    Ok(Err(e)) => {
                        if matches!(
                            e,
                            SftpClientError::UnexpectedBehavior(_) | SftpClientError::IO(_)
                        ) {
                            self.drop_aux_sftp_if_epoch(&rt, epoch).await;
                        }
                        Err(FlipError::SshProtocol {
                            stage: "aux_sftp".into(),
                            message: format!("stat failed: {e}"),
                        })
                    }
                    Err(_) => Err(FlipError::SshProtocol {
                        stage: "aux_sftp".into(),
                        message: "stat timed out".into(),
                    }),
                }
            }
            _ => Err(FlipError::InvalidArgument(
                "stat_session_path is only supported for local and SSH sessions".into(),
            )),
        }
    }

    /// Read a bounded UTF-8 text preview over the session's existing `EphemeralAuxSftp`
    /// (zero extra SSH channels under `MaxSessions=2`, strictly read-only) or local filesystem (v0.6.1 P1-04).
    pub async fn read_session_text_preview(
        &self,
        session_id: &str,
        target_path: &str,
        max_bytes: usize,
    ) -> FlipResult<SessionTextPreview> {
        let limit = max_bytes.clamp(1024, 2 * 1024 * 1024);
        let rt = self.get_runtime(session_id)?;
        let (kind, cwd) = {
            let info = rt.info.lock().unwrap();
            (info.kind, info.cwd.clone())
        };
        match kind {
            SessionKind::Local => {
                let target = expand_local_path(target_path, cwd.as_deref());
                let raw_str = target.to_string_lossy().into_owned();
                tokio::task::spawn_blocking(move || read_local_text_preview_file(&raw_str, limit))
                    .await
                    .map_err(|e| FlipError::InvalidArgument(format!("preview task failed: {e}")))?
            }
            SessionKind::Ssh => {
                let Some((raw, home_dir, epoch)) = self
                    .get_or_init_aux_sftp(&rt, Duration::from_millis(1200))
                    .await?
                else {
                    return Err(FlipError::SshProtocol {
                        stage: "aux_sftp".into(),
                        message: "Auxiliary SFTP channel unavailable for read-only preview".into(),
                    });
                };
                let remote_path =
                    expand_remote_path(target_path, cwd.as_deref(), home_dir.as_deref());
                let res = tokio::time::timeout(Duration::from_secs(8), async {
                    let resolved_path = raw
                        .realpath(remote_path.as_str())
                        .await
                        .ok()
                        .and_then(|n| {
                            n.files
                                .first()
                                .map(|f| f.filename.clone())
                        })
                        .unwrap_or_else(|| remote_path.clone());
                    let meta = raw
                        .stat(resolved_path.as_str())
                        .await
                        .map_err(|e| FlipError::SshProtocol {
                            stage: "aux_sftp".into(),
                            message: format!("stat failed: {e}"),
                        })?
                        .attrs;
                    if meta.is_dir() {
                        return Err(FlipError::InvalidArgument(
                            "Target path is a directory, not a text file".into(),
                        ));
                    }
                    let size = meta.size.unwrap_or(0);
                    if size > limit as u64 {
                        return Err(FlipError::InvalidArgument(format!(
                            "File is too large for built-in preview ({:.2} MiB > {:.1} MiB limit).",
                            size as f64 / (1024.0 * 1024.0),
                            limit as f64 / (1024.0 * 1024.0)
                        )));
                    }

                    let opened = raw
                        .open(
                            resolved_path.as_str(),
                            OpenFlags::READ,
                            FileAttributes::empty(),
                        )
                        .await
                        .map_err(|e| FlipError::SshProtocol {
                            stage: "aux_sftp".into(),
                            message: format!("open failed: {e}"),
                        })?;
                    let guard = RawHandleGuard::new(Arc::clone(&raw), opened.handle);

                    let mut bytes = Vec::with_capacity((size as usize).min(limit));
                    let mut offset = 0u64;
                    let chunk_size: u32 = 64 * 1024;
                    loop {
                        let remaining = (limit + 1).saturating_sub(bytes.len());
                        if remaining == 0 {
                            break;
                        }
                        let to_read = (remaining as u32).min(chunk_size);
                        match raw.read(guard.handle(), offset, to_read).await {
                            Ok(pkt) => {
                                if pkt.data.is_empty() {
                                    break;
                                }
                                offset += pkt.data.len() as u64;
                                bytes.extend_from_slice(&pkt.data);
                            }
                            Err(SftpClientError::Status(s))
                                if s.status_code == StatusCode::Eof =>
                            {
                                break;
                            }
                            Err(e) => {
                                guard.close_now().await;
                                return Err(FlipError::SshProtocol {
                                    stage: "aux_sftp".into(),
                                    message: format!("read failed: {e}"),
                                });
                            }
                        }
                    }
                    guard.close_now().await;

                    if bytes.len() > limit {
                        return Err(FlipError::InvalidArgument(
                            "File exceeded built-in preview byte limit".into(),
                        ));
                    }
                    if bytes.contains(&0) {
                        return Err(FlipError::InvalidArgument(
                            "Binary file detected (contains NUL bytes); download or open externally instead.".into(),
                        ));
                    }
                    let size_bytes = bytes.len();
                    let (content, lossy_utf8) = match String::from_utf8(bytes) {
                        Ok(s) => (s, false),
                        Err(e) => (
                            String::from_utf8_lossy(e.as_bytes()).into_owned(),
                            true,
                        ),
                    };
                    Ok(SessionTextPreview {
                        path: target_path.to_string(),
                        resolved_path,
                        content,
                        original_size: size,
                        size_bytes,
                        permissions: meta.permissions.unwrap_or(0o644),
                        mtime: meta.mtime.map(|m| m as u64),
                        lossy_utf8,
                        read_only: true,
                    })
                })
                .await;

                match res {
                    Ok(Ok(preview)) => Ok(preview),
                    Ok(Err(e)) => Err(e),
                    Err(_) => {
                        self.drop_aux_sftp_if_epoch(&rt, epoch).await;
                        Err(FlipError::SshProtocol {
                            stage: "aux_sftp".into(),
                            message: "Read-only preview timed out".into(),
                        })
                    }
                }
            }
            _ => Err(FlipError::InvalidArgument(
                "read_session_text_preview is only supported for local and SSH sessions".into(),
            )),
        }
    }

    /// Read a bounded image or PDF binary preview (up to 50 MiB) over the local filesystem
    /// or the session's existing `EphemeralAuxSftp` (zero extra SSH channels, strictly read-only).
    pub async fn read_session_media_preview(
        &self,
        session_id: &str,
        target_path: &str,
        max_bytes: usize,
    ) -> FlipResult<SessionMediaPreviewPayload> {
        let limit = max_bytes.clamp(1024, MAX_MEDIA_PREVIEW_BYTES);
        let rt = self.get_runtime(session_id)?;
        let (kind, cwd) = {
            let info = rt.info.lock().unwrap();
            (info.kind, info.cwd.clone())
        };
        match kind {
            SessionKind::Local => {
                let target = expand_local_path(target_path, cwd.as_deref());
                let raw_str = target.to_string_lossy().into_owned();
                tokio::task::spawn_blocking(move || read_local_media_preview_file(&raw_str, limit))
                    .await
                    .map_err(|e| {
                        FlipError::InvalidArgument(format!("media preview task failed: {e}"))
                    })?
            }
            SessionKind::Ssh => {
                let Some((raw, home_dir, epoch)) = self
                    .get_or_init_aux_sftp(&rt, Duration::from_millis(1200))
                    .await?
                else {
                    return Err(FlipError::SshProtocol {
                        stage: "aux_sftp".into(),
                        message: "Auxiliary SFTP channel unavailable for read-only media preview"
                            .into(),
                    });
                };
                let remote_path =
                    expand_remote_path(target_path, cwd.as_deref(), home_dir.as_deref());
                let res = tokio::time::timeout(Duration::from_secs(45), async {
                    let resolved_path = raw
                        .realpath(remote_path.as_str())
                        .await
                        .ok()
                        .and_then(|n| n.files.first().map(|f| f.filename.clone()))
                        .unwrap_or_else(|| remote_path.clone());
                    let expected_kind = classify_media_extension(&resolved_path)
                        .or_else(|| classify_media_extension(target_path))
                        .ok_or_else(|| {
                            FlipError::InvalidArgument(
                                "Unsupported file type for media preview (only images and PDF are supported)."
                                    .into(),
                            )
                        })?;
                    let meta = raw
                        .stat(resolved_path.as_str())
                        .await
                        .map_err(|e| FlipError::SshProtocol {
                            stage: "aux_sftp".into(),
                            message: format!("stat failed: {e}"),
                        })?
                        .attrs;
                    if meta.is_dir() {
                        return Err(FlipError::InvalidArgument(
                            "Target path is a directory, not an image or PDF file".into(),
                        ));
                    }
                    let has_file_type_bits =
                        meta.permissions.is_some_and(|m| (m & 0o170000) != 0);
                    if meta.is_fifo() || (has_file_type_bits && !meta.is_regular()) {
                        return Err(FlipError::InvalidArgument(
                            "Target remote path is not a regular file".into(),
                        ));
                    }
                    if let Some(size) = meta.size {
                        if size == 0 {
                            return Err(FlipError::InvalidArgument(
                                "File is empty and cannot be previewed as an image or PDF.".into(),
                            ));
                        }
                        if size > limit as u64 {
                            return Err(FlipError::InvalidArgument(format_media_limit_exceeded(
                                size, limit,
                            )));
                        }
                    }

                    let opened = raw
                        .open(
                            resolved_path.as_str(),
                            OpenFlags::READ,
                            FileAttributes::empty(),
                        )
                        .await
                        .map_err(|e| FlipError::SshProtocol {
                            stage: "aux_sftp".into(),
                            message: format!("open failed: {e}"),
                        })?;
                    let guard = RawHandleGuard::new(Arc::clone(&raw), opened.handle);

                    let bytes = read_raw_sftp_sliding_window(
                        &raw,
                        guard.handle(),
                        meta.size,
                        limit,
                    )
                    .await;
                    guard.close_now().await;
                    let bytes = bytes?;

                    if bytes.is_empty() {
                        return Err(FlipError::InvalidArgument(
                            "File is empty and cannot be previewed as an image or PDF.".into(),
                        ));
                    }
                    if bytes.len() > limit {
                        return Err(FlipError::InvalidArgument(format_media_limit_only(limit)));
                    }
                    let (media_kind, mime_type) = detect_and_validate_media(
                        &resolved_path,
                        Some(target_path),
                        &bytes,
                        expected_kind,
                    )?;
                    let file_name = if classify_media_extension(&resolved_path).is_some() {
                        Path::new(&resolved_path)
                            .file_name()
                            .and_then(|s| s.to_str())
                    } else {
                        Path::new(target_path)
                            .file_name()
                            .and_then(|s| s.to_str())
                    }
                    .or_else(|| {
                        Path::new(&resolved_path)
                            .file_name()
                            .and_then(|s| s.to_str())
                    })
                    .unwrap_or("preview")
                    .to_string();
                    let size_bytes = bytes.len();
                    Ok(SessionMediaPreviewPayload {
                        path: target_path.to_string(),
                        resolved_path,
                        file_name,
                        media_kind,
                        mime_type: mime_type.to_string(),
                        original_size: meta.size.unwrap_or(size_bytes as u64),
                        size_bytes,
                        permissions: meta.permissions.unwrap_or(0o644),
                        mtime: meta.mtime.map(|m| m as u64),
                        bytes,
                    })
                })
                .await;

                match res {
                    Ok(Ok(preview)) => Ok(preview),
                    Ok(Err(e)) => Err(e),
                    Err(_) => {
                        self.drop_aux_sftp_if_epoch(&rt, epoch).await;
                        Err(FlipError::SshProtocol {
                            stage: "aux_sftp".into(),
                            message: "Read-only media preview timed out".into(),
                        })
                    }
                }
            }
            _ => Err(FlipError::InvalidArgument(
                "read_session_media_preview is only supported for local and SSH sessions".into(),
            )),
        }
    }
}

/// Bounded 16-in-flight sliding-window reader over `RawSftpSession::read`.
///
/// Caps in-flight reads to 16 × 64 KiB (≤ 1 MiB) so media previews saturate high-BDP
/// links without causing head-of-line blocking on shared SSH transports. Automatically
/// adapts `chunk_size` and discards stale prefetched offsets on server short reads so
/// assembled bytes never contain gaps or duplicates.
pub(crate) async fn read_raw_sftp_sliding_window(
    raw: &Arc<RawSftpSession>,
    handle: russh_sftp::protocol::SftpHandle,
    expected_size: Option<u64>,
    limit: usize,
) -> FlipResult<Vec<u8>> {
    const MAX_IN_FLIGHT: usize = 16;
    const INITIAL_CHUNK_SIZE: u32 = 64 * 1024;
    const MIN_CHUNK_SIZE: u32 = 16 * 1024;

    let initial_cap = expected_size
        .map(|s| (s as usize).min(limit))
        .unwrap_or(64 * 1024);
    let mut bytes = Vec::with_capacity(initial_cap);
    let max_read_end = expected_size
        .map(|s| s.min(limit as u64 + 1))
        .unwrap_or(limit as u64 + 1);

    let mut chunk_size: u32 = INITIAL_CHUNK_SIZE;
    let mut next_issue_off: u64 = 0;
    let mut inflight: VecDeque<(
        u64,
        u32,
        tokio::task::JoinHandle<Result<russh_sftp::protocol::Data, SftpClientError>>,
    )> = VecDeque::with_capacity(MAX_IN_FLIGHT);

    let abort_all = |q: &mut VecDeque<(
        u64,
        u32,
        tokio::task::JoinHandle<Result<russh_sftp::protocol::Data, SftpClientError>>,
    )>| {
        for (_, _, task) in q.drain(..) {
            task.abort();
        }
    };

    loop {
        while inflight.len() < MAX_IN_FLIGHT && next_issue_off < max_read_end {
            let remaining = (max_read_end - next_issue_off).min(chunk_size as u64) as u32;
            if remaining == 0 {
                break;
            }
            let req_off = next_issue_off;
            let raw_c = Arc::clone(raw);
            let h_owned = handle.clone();
            let task = tokio::spawn(async move { raw_c.read(h_owned, req_off, remaining).await });
            inflight.push_back((req_off, remaining, task));
            next_issue_off += remaining as u64;
        }

        let Some((req_off, req_len, task)) = inflight.pop_front() else {
            break;
        };

        match task.await {
            Ok(Ok(pkt)) => {
                if pkt.data.is_empty() {
                    abort_all(&mut inflight);
                    break;
                }
                let got = pkt.data.len();
                bytes.extend_from_slice(&pkt.data);
                let completed_off = req_off + got as u64;
                if bytes.len() > limit {
                    abort_all(&mut inflight);
                    break;
                }
                if got < req_len as usize {
                    if expected_size.is_some_and(|s| completed_off >= s) {
                        abort_all(&mut inflight);
                        break;
                    }
                    // Server returned a short read (e.g. smaller max_read_len or near EOF).
                    // Discard prefetched requests that started beyond `completed_off` so we
                    // never leave a gap, adapt chunk_size, and continue from `completed_off`.
                    abort_all(&mut inflight);
                    chunk_size = (got as u32).clamp(MIN_CHUNK_SIZE, chunk_size);
                    next_issue_off = completed_off;
                }
            }
            Ok(Err(SftpClientError::Status(s))) if s.status_code == StatusCode::Eof => {
                abort_all(&mut inflight);
                break;
            }
            Ok(Err(e)) => {
                abort_all(&mut inflight);
                return Err(FlipError::SshProtocol {
                    stage: "aux_sftp".into(),
                    message: format!("read failed: {e}"),
                });
            }
            Err(e) => {
                abort_all(&mut inflight);
                return Err(FlipError::SshProtocol {
                    stage: "aux_sftp".into(),
                    message: format!("read task failed: {e}"),
                });
            }
        }
    }

    Ok(bytes)
}


