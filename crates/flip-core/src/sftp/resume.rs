#[allow(unused_imports)]
use super::*;

// =========================================================================
// v0.3 M5: Resumable Large-File SFTP Engine Helpers
// =========================================================================

pub(super) fn conflict_policy_to_str(p: SftpConflictPolicy) -> &'static str {
    match p {
        SftpConflictPolicy::Overwrite => "overwrite",
        SftpConflictPolicy::Skip => "skip",
        SftpConflictPolicy::Rename => "rename",
    }
}

pub(super) fn conflict_policy_from_str(s: &str) -> SftpConflictPolicy {
    match s {
        "skip" => SftpConflictPolicy::Skip,
        "rename" => SftpConflictPolicy::Rename,
        _ => SftpConflictPolicy::Overwrite,
    }
}

pub(super) fn is_safe_remote_temp_path(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|name| name.starts_with(".flip-tmp-") && !name.contains(".."))
}

pub(super) fn is_safe_local_part_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.starts_with('.') && name.contains(".flip-part-"))
}

#[derive(Clone)]
pub(super) struct TailWindow {
    buf: Vec<u8>,
}

impl TailWindow {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(RESUME_FINGERPRINT_WINDOW_BYTES),
        }
    }

    fn seed(&mut self, bytes: Vec<u8>) {
        if bytes.len() > RESUME_FINGERPRINT_WINDOW_BYTES {
            self.buf = bytes[bytes.len() - RESUME_FINGERPRINT_WINDOW_BYTES..].to_vec();
        } else {
            self.buf = bytes;
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        if chunk.len() >= RESUME_FINGERPRINT_WINDOW_BYTES {
            self.buf.clear();
            self.buf
                .extend_from_slice(&chunk[chunk.len() - RESUME_FINGERPRINT_WINDOW_BYTES..]);
        } else {
            let total = self.buf.len() + chunk.len();
            if total > RESUME_FINGERPRINT_WINDOW_BYTES {
                let drop_n = total - RESUME_FINGERPRINT_WINDOW_BYTES;
                self.buf.drain(0..drop_n);
            }
            self.buf.extend_from_slice(chunk);
        }
    }

    fn len(&self) -> usize {
        self.buf.len()
    }

    fn sha256_hex(&self) -> String {
        sha256_hex_bytes(&self.buf)
    }
}

pub(super) async fn read_local_slice(path: &Path, offset: u64, len: usize) -> FlipResult<Vec<u8>> {
    let mut f = tokio::fs::File::open(path).await?;
    f.seek(SeekFrom::Start(offset)).await?;
    let mut out = vec![0u8; len];
    let mut read_total = 0usize;
    while read_total < len {
        let n = f.read(&mut out[read_total..]).await?;
        if n == 0 {
            return Err(FlipError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "local file shorter than expected fingerprint window",
            )));
        }
        read_total += n;
    }
    Ok(out)
}

pub(super) async fn read_remote_slice(
    sftp: &SftpSession,
    path: &str,
    offset: u64,
    len: usize,
) -> FlipResult<Vec<u8>> {
    let mut f = sftp
        .open_with_flags(path, OpenFlags::READ)
        .await
        .map_err(|e| map_sftp_error("resume slice open", e))?;
    f.seek(SeekFrom::Start(offset))
        .await
        .map_err(|e| map_sftp_error("resume slice seek", e))?;
    let mut out = vec![0u8; len];
    let mut read_total = 0usize;
    while read_total < len {
        let n = f
            .read(&mut out[read_total..])
            .await
            .map_err(|e| map_sftp_error("resume slice read", e))?;
        if n == 0 {
            let _ = f.close().await;
            return Err(FlipError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "remote file shorter than expected fingerprint window",
            )));
        }
        read_total += n;
    }
    let _ = f.close().await;
    Ok(out)
}

pub(super) async fn gc_expired_remote_checkpoints_on_sftp(
    store: &Store,
    sftp: &SftpSession,
    host_id: &str,
) -> FlipResult<usize> {
    let now = now_unix_secs();
    let expired = store.list_expired_sftp_resume_checkpoints(now)?;
    let mut cleaned = 0usize;
    for ckpt in expired {
        if ckpt.direction == "upload" && ckpt.host_id.as_deref() == Some(host_id) {
            if is_safe_remote_temp_path(&ckpt.temp_path)
                && let Ok(lmeta) = sftp.symlink_metadata(&ckpt.temp_path).await
                && !lmeta.is_symlink()
                && !lmeta.is_dir()
            {
                let _ = sftp.remove_file(&ckpt.temp_path).await;
            }
            let _ = store.delete_sftp_resume_checkpoint(&ckpt.id);
            cleaned += 1;
        }
    }
    Ok(cleaned)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn resumable_upload_large_file<F>(
    active: &ActiveSftp,
    store: &Arc<Store>,
    local_path: &Path,
    target_remote: &str,
    local_meta: &fs::Metadata,
    opts: &SftpSafeWriteOptions,
    default_data_dir: Option<&Path>,
    cancel_flag: &Arc<AtomicBool>,
    emit_full: &F,
) -> FlipResult<SftpTransferProgress>
where
    F: Fn(
            &str,
            u64,
            TransferStatus,
            Option<String>,
            u64,
            bool,
            Option<String>,
        ) -> SftpTransferProgress
        + Sync,
{
    let sftp = &active.sftp;
    let total_bytes = local_meta.len();
    let local_path_str = local_path.display().to_string();
    let source_mtime = local_meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    let env = opts.environment_override.unwrap_or_else(|| {
        resolve_env_for_host(active.store.as_deref(), active.info.host_id.as_deref())
    });

    // 1. Target metadata & symlink guard (matching safe_write_remote_core)
    let orig_meta = match sftp.symlink_metadata(target_remote).await {
        Ok(lmeta) if lmeta.is_symlink() => {
            let err = FlipError::PolicyDenied {
                code: "SFTP_SYMLINK_WRITE_DENIED".into(),
                stage: "sftp".into(),
                message: format!("Refusing to upload through remote symlink: {target_remote}"),
            };
            emit_full(
                target_remote,
                0,
                TransferStatus::Failed,
                Some(err.to_string()),
                0,
                false,
                None,
            );
            return Err(err);
        }
        Ok(lmeta) if lmeta.is_dir() => {
            let err =
                FlipError::InvalidArgument(format!("remote path is a directory: {target_remote}"));
            emit_full(
                target_remote,
                0,
                TransferStatus::Failed,
                Some(err.to_string()),
                0,
                false,
                None,
            );
            return Err(err);
        }
        Ok(lmeta) => Some(lmeta),
        Err(e) if is_no_such_file_error(&e) => None,
        Err(e) => {
            let err = map_sftp_error("upload stat", e);
            emit_full(
                target_remote,
                0,
                TransferStatus::Failed,
                Some(err.to_string()),
                0,
                false,
                None,
            );
            return Err(err);
        }
    };

    if orig_meta.is_some() && opts.expect_not_exists {
        return Ok(emit_full(
            target_remote,
            0,
            TransferStatus::Skipped,
            None,
            0,
            false,
            None,
        ));
    }

    // If overwriting existing file on a server already known to lack posix_rename, delegate to
    // safe_write_remote_core (enforces PROD/Unknown non-atomic ban and creates no checkpoint).
    if orig_meta.is_some() && !active.supports_posix_rename.load(Ordering::Acquire) {
        let last_emit = Mutex::new(Instant::now());
        let on_prog = |sent: u64| {
            let mut g = last_emit.lock().unwrap();
            if g.elapsed() >= Duration::from_millis(50) {
                emit_full(
                    target_remote,
                    sent,
                    TransferStatus::Running,
                    None,
                    0,
                    false,
                    None,
                );
                *g = Instant::now();
            }
        };
        return match safe_write_remote_core(
            active,
            SafeWriteSource::LocalFile(local_path),
            target_remote,
            opts,
            default_data_dir,
            Some(cancel_flag),
            Some(&on_prog),
        )
        .await
        {
            Ok(Ok(o)) => Ok(emit_full(
                &o.resolved_path,
                o.bytes_written,
                TransferStatus::Completed,
                None,
                0,
                false,
                None,
            )),
            Ok(Err(sent)) => Ok(emit_full(
                target_remote,
                sent,
                TransferStatus::Cancelled,
                Some("cancelled".into()),
                0,
                false,
                None,
            )),
            Err(e) => {
                emit_full(
                    target_remote,
                    0,
                    TransferStatus::Failed,
                    Some(e.to_string()),
                    0,
                    false,
                    None,
                );
                Err(e)
            }
        };
    }

    // 2. Compute local source head 64 KiB fingerprint
    let head_len = (total_bytes as usize).min(RESUME_FINGERPRINT_WINDOW_BYTES);
    let source_head_bytes = match read_local_slice(local_path, 0, head_len).await {
        Ok(b) => b,
        Err(e) => {
            emit_full(
                target_remote,
                0,
                TransferStatus::Failed,
                Some(e.to_string()),
                0,
                false,
                None,
            );
            return Err(e);
        }
    };
    let source_head_sha256 = sha256_hex_bytes(&source_head_bytes);

    // 3. Lookup & validate any existing unexpired SQLite checkpoint (7-point ownership + anti-tamper check)
    let now_secs = now_unix_secs();
    let mut resume_state: Option<(
        String,  // ckpt_id
        String,  // created_at
        String,  // tmp_path
        u64,     // offset
        Vec<u8>, // verified tail window bytes
        russh_sftp::client::fs::File,
    )> = None;

    if let Ok(Some(ckpt)) = store.find_sftp_resume_checkpoint(
        active.info.host_id.as_deref(),
        "upload",
        &local_path_str,
        target_remote,
    ) {
        let expired = ckpt
            .expires_at
            .parse::<u64>()
            .map(|exp| exp <= now_secs)
            .unwrap_or(true);
        let mut valid_resume = false;
        let mut verified_tail_bytes = Vec::new();

        if !expired
            && ckpt.source_size == total_bytes
            && ckpt.source_mtime == source_mtime
            && ckpt.source_head_sha256 == source_head_sha256
            && ckpt.transferred_bytes >= RESUME_MIN_COMMIT_BYTES
            && ckpt.transferred_bytes < total_bytes
            && ckpt.tail_window_offset < ckpt.transferred_bytes
            && is_safe_remote_temp_path(&ckpt.temp_path)
        {
            let tail_len = (ckpt.transferred_bytes - ckpt.tail_window_offset) as usize;
            if tail_len <= RESUME_FINGERPRINT_WINDOW_BYTES {
                // Validation 1: Local source tail window still matches checkpoint
                let local_tail_ok =
                    match read_local_slice(local_path, ckpt.tail_window_offset, tail_len).await {
                        Ok(bytes) if sha256_hex_bytes(&bytes) == ckpt.tail_window_sha256 => {
                            verified_tail_bytes = bytes;
                            true
                        }
                        _ => false,
                    };

                // Validation 2: Remote temp part exists, is NOT a symlink/dir, size in range, and head+tail SHA-256 match
                if local_tail_ok
                    && let Ok(tmeta) = sftp.symlink_metadata(&ckpt.temp_path).await
                    && !tmeta.is_symlink()
                    && !tmeta.is_dir()
                    && let Some(tsize) = tmeta.size
                    && ckpt.transferred_bytes <= tsize
                    && tsize <= total_bytes
                {
                    let r_head_ok = read_remote_slice(sftp, &ckpt.temp_path, 0, head_len)
                        .await
                        .map(|b| sha256_hex_bytes(&b) == source_head_sha256)
                        .unwrap_or(false);
                    let r_tail_ok = if r_head_ok {
                        read_remote_slice(sftp, &ckpt.temp_path, ckpt.tail_window_offset, tail_len)
                            .await
                            .map(|b| sha256_hex_bytes(&b) == ckpt.tail_window_sha256)
                            .unwrap_or(false)
                    } else {
                        false
                    };

                    if r_head_ok && r_tail_ok {
                        // Open WITHOUT CREATE/TRUNCATE and seek to exact committed offset
                        if let Ok(mut rf) = sftp
                            .open_with_flags(&ckpt.temp_path, OpenFlags::READ | OpenFlags::WRITE)
                            .await
                            && rf
                                .seek(SeekFrom::Start(ckpt.transferred_bytes))
                                .await
                                .is_ok()
                        {
                            valid_resume = true;
                            resume_state = Some((
                                ckpt.id.clone(),
                                ckpt.created_at.clone(),
                                ckpt.temp_path.clone(),
                                ckpt.transferred_bytes,
                                verified_tail_bytes,
                                rf,
                            ));
                        }
                    }
                }
            }
        }

        if !valid_resume {
            // Invalid/tampered/stale checkpoint: delete old temp (unlinking symlink itself safely) & start clean from 0
            if is_safe_remote_temp_path(&ckpt.temp_path) {
                let _ = sftp.remove_file(&ckpt.temp_path).await;
            }
            let _ = store.delete_sftp_resume_checkpoint(&ckpt.id);
        }
    }

    // 4. Either use validated resumed handle or create fresh 0600+EXCLUDE remote temp file
    let (ckpt_id, created_at, tmp_path, resumed_from_bytes, mut tail_window, mut remote_f) =
        if let Some((cid, cat, tp, off, tbytes, rf)) = resume_state {
            let mut tw = TailWindow::new();
            tw.seed(tbytes);
            (cid, cat, tp, off, tw, rf)
        } else {
            let (parent_dir, safe_name) = split_remote_parent_and_name(target_remote)?;
            let short_id = short_random_suffix();
            let tp = join_remote_path(&parent_dir, &format!(".flip-tmp-{short_id}-{safe_name}"));
            let rf = match sftp
                .open_with_flags_and_attributes(
                    &tp,
                    OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
                    FileAttributes {
                        permissions: Some(0o600),
                        ..FileAttributes::empty()
                    },
                )
                .await
            {
                Ok(f) => f,
                Err(e) if is_parent_dir_not_writable_error(&e) => {
                    // Delegate to non-atomic policy handler (PROD/Unknown blocked, no resume checkpoint)
                    return match safe_write_remote_core(
                        active,
                        SafeWriteSource::LocalFile(local_path),
                        target_remote,
                        opts,
                        default_data_dir,
                        Some(cancel_flag),
                        None,
                    )
                    .await
                    {
                        Ok(Ok(o)) => Ok(emit_full(
                            &o.resolved_path,
                            o.bytes_written,
                            TransferStatus::Completed,
                            None,
                            0,
                            false,
                            None,
                        )),
                        Ok(Err(sent)) => Ok(emit_full(
                            target_remote,
                            sent,
                            TransferStatus::Cancelled,
                            Some("cancelled".into()),
                            0,
                            false,
                            None,
                        )),
                        Err(err) => {
                            emit_full(
                                target_remote,
                                0,
                                TransferStatus::Failed,
                                Some(err.to_string()),
                                0,
                                false,
                                None,
                            );
                            Err(err)
                        }
                    };
                }
                Err(e) => {
                    let err = map_sftp_error("atomic temp create", e);
                    emit_full(
                        target_remote,
                        0,
                        TransferStatus::Failed,
                        Some(err.to_string()),
                        0,
                        false,
                        None,
                    );
                    return Err(err);
                }
            };
            (
                new_uuid_v7(),
                now_secs.to_string(),
                tp,
                0u64,
                TailWindow::new(),
                rf,
            )
        };

    let mut local_f = match tokio::fs::File::open(local_path).await {
        Ok(f) => f,
        Err(e) => {
            let err = FlipError::Io(e);
            let _ = remote_f.close().await;
            if resumed_from_bytes == 0 {
                let _ = sftp.remove_file(&tmp_path).await;
            }
            emit_full(
                target_remote,
                resumed_from_bytes,
                TransferStatus::Failed,
                Some(err.to_string()),
                resumed_from_bytes,
                false,
                None,
            );
            return Err(err);
        }
    };
    if resumed_from_bytes > 0
        && let Err(e) = local_f.seek(SeekFrom::Start(resumed_from_bytes)).await
    {
        let err = FlipError::Io(e);
        let _ = remote_f.close().await;
        emit_full(
            target_remote,
            resumed_from_bytes,
            TransferStatus::Failed,
            Some(err.to_string()),
            resumed_from_bytes,
            false,
            None,
        );
        return Err(err);
    }

    let build_ckpt_record =
        |committed: u64, tw: &TailWindow| -> Option<SftpResumeCheckpointRecord> {
            if committed < RESUME_MIN_COMMIT_BYTES || tw.len() == 0 {
                return None;
            }
            let now_u = now_unix_secs();
            Some(SftpResumeCheckpointRecord {
                id: ckpt_id.clone(),
                host_id: active.info.host_id.clone(),
                direction: "upload".into(),
                local_path: local_path_str.clone(),
                remote_path: target_remote.to_string(),
                temp_path: tmp_path.clone(),
                source_size: total_bytes,
                source_mtime,
                source_head_sha256: source_head_sha256.clone(),
                transferred_bytes: committed,
                tail_window_offset: committed.saturating_sub(tw.len() as u64),
                tail_window_sha256: tw.sha256_hex(),
                conflict_policy: conflict_policy_to_str(opts.conflict_policy).into(),
                created_at: created_at.clone(),
                updated_at: now_u.to_string(),
                expires_at: (now_u + RESUME_TTL_SECS).to_string(),
            })
        };
    let mut bg_ckpt_task: Option<tokio::task::JoinHandle<()>> = None;

    emit_full(
        target_remote,
        resumed_from_bytes,
        TransferStatus::Running,
        None,
        resumed_from_bytes,
        false,
        None,
    );

    // 5. Stream chunks from offset to EOF.
    // Preferred fast path: open a lightweight auxiliary `RawSftpSession` on the active SSH handle
    // and pipeline up to 16 `write_nowait` chunks (<= 1 MiB total in flight) with strict FIFO ACK
    // tracking — ZERO mid-file `fsync` RPCs, ZERO 512 KiB pipeline drain stalls, and 100% strict
    // `acked_committed <= server_acked_offset` checkpoint safety!
    let mut acked_committed = resumed_from_bytes;
    let mut acked_tail_window = tail_window.clone();
    let mut last_ckpt_offset = resumed_from_bytes;
    let mut last_emit = Instant::now();

    let raw_opened = if let Some(meta) = active.get_or_open_raw_sftp().await {
        match meta
            .raw
            .open(
                tmp_path.as_str(),
                OpenFlags::READ | OpenFlags::WRITE,
                FileAttributes::empty(),
            )
            .await
        {
            Ok(h) => Some((meta.raw, meta.has_fsync, meta.write_chunk_len, h.handle)),
            Err(_) => {
                active.invalidate_raw_sftp().await;
                None
            }
        }
    } else {
        None
    };

    if let Some((raw, has_fsync, write_chunk_len, raw_handle)) = raw_opened {
        // Close the high-level handle now that `raw_handle` is open on `tmp_path` with O_RDWR
        // so bytes `[0..resumed_from_bytes)` and `0600` permissions are preserved intact.
        let _ = remote_f.close().await;

        let mut write_offset = resumed_from_bytes;
        let mut sent = resumed_from_bytes;
        let mut pending_acks: VecDeque<(Vec<u8>, russh_sftp::client::rawsession::PendingWrite)> =
            VecDeque::with_capacity(MAX_UPLOAD_PIPELINE_IN_FLIGHT);

        let finalize_raw_failure =
            |err: FlipError,
             acked_committed: u64,
             acked_tail_window: TailWindow,
             bg_task: Option<tokio::task::JoinHandle<()>>| {
                let store_c = Arc::clone(store);
                let sftp_c = Arc::clone(sftp);
                let tmp_c = tmp_path.clone();
                let ckpt_id_c = ckpt_id.clone();
                let rec = build_ckpt_record(acked_committed, &acked_tail_window);
                async move {
                    active.invalidate_raw_sftp().await;
                    if let Some(t) = bg_task {
                        let _ = t.await;
                    }
                    let resumable = acked_committed >= RESUME_MIN_COMMIT_BYTES;
                    if resumable {
                        if let Some(r) = rec {
                            let st = Arc::clone(&store_c);
                            let _ = tokio::task::spawn_blocking(move || {
                                let _ = st.upsert_sftp_resume_checkpoint(&r);
                            })
                            .await;
                        }
                    } else {
                        let _ = sftp_c.remove_file(&tmp_c).await;
                        let _ = store_c.delete_sftp_resume_checkpoint(&ckpt_id_c);
                    }
                    (err, resumable)
                }
            };

        let mut eof = false;
        loop {
            if cancel_flag.load(Ordering::Acquire) {
                drop(pending_acks);
                let _ =
                    tokio::time::timeout(Duration::from_millis(500), raw.close(raw_handle.clone()))
                        .await;
                if let Some(t) = bg_ckpt_task.take() {
                    let _ = t.await;
                }
                let _ = sftp.remove_file(&tmp_path).await;
                let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                return Ok(emit_full(
                    target_remote,
                    sent,
                    TransferStatus::Cancelled,
                    Some("cancelled".into()),
                    resumed_from_bytes,
                    false,
                    None,
                ));
            }

            // Fill sliding window up to `MAX_UPLOAD_PIPELINE_IN_FLIGHT` chunks (<= 512 KiB in flight),
            // opportunistically harvesting any already-arrived front ACKs so `acked_committed`
            // tracks server progress tightly without stalling the pipeline.
            while !eof && pending_acks.len() < MAX_UPLOAD_PIPELINE_IN_FLIGHT {
                if cancel_flag.load(Ordering::Acquire) {
                    break;
                }
                while let Some((_, front_pw)) = pending_acks.front_mut() {
                    let ready = std::future::poll_fn(|cx| {
                        match std::pin::Pin::new(&mut *front_pw).poll(cx) {
                            std::task::Poll::Ready(r) => std::task::Poll::Ready(Some(r)),
                            std::task::Poll::Pending => std::task::Poll::Ready(None),
                        }
                    })
                    .await;
                    let Some(ack_res) = ready else { break };
                    let (acked_chunk, _) = pending_acks.pop_front().unwrap();
                    match ack_res {
                        Ok(status) if status.status_code == StatusCode::Ok => {
                            acked_tail_window.push(&acked_chunk);
                            acked_committed += acked_chunk.len() as u64;
                            if acked_committed.saturating_sub(last_ckpt_offset)
                                >= RESUME_CHECKPOINT_INTERVAL_BYTES
                            {
                                if let Some(rec) =
                                    build_ckpt_record(acked_committed, &acked_tail_window)
                                {
                                    if let Some(prev) = bg_ckpt_task.take() {
                                        let _ = prev.await;
                                    }
                                    let st = Arc::clone(store);
                                    bg_ckpt_task = Some(tokio::task::spawn_blocking(move || {
                                        let _ = st.upsert_sftp_resume_checkpoint(&rec);
                                    }));
                                }
                                last_ckpt_offset = acked_committed;
                            }
                        }
                        Ok(status) => {
                            let err =
                                map_sftp_error("resumable raw upload ack", status.error_message);
                            drop(pending_acks);
                            let _ = tokio::time::timeout(
                                Duration::from_millis(500),
                                raw.close(raw_handle.clone()),
                            )
                            .await;
                            let (err, resumable) = finalize_raw_failure(
                                err,
                                acked_committed,
                                acked_tail_window.clone(),
                                bg_ckpt_task.take(),
                            )
                            .await;
                            emit_full(
                                target_remote,
                                acked_committed,
                                TransferStatus::Failed,
                                Some(err.to_string()),
                                resumed_from_bytes,
                                resumable,
                                resumable.then(|| ckpt_id.clone()),
                            );
                            return Err(err);
                        }
                        Err(e) => {
                            let err = map_sftp_error("resumable raw upload ack", e);
                            drop(pending_acks);
                            let _ = tokio::time::timeout(
                                Duration::from_millis(500),
                                raw.close(raw_handle.clone()),
                            )
                            .await;
                            let (err, resumable) = finalize_raw_failure(
                                err,
                                acked_committed,
                                acked_tail_window.clone(),
                                bg_ckpt_task.take(),
                            )
                            .await;
                            emit_full(
                                target_remote,
                                acked_committed,
                                TransferStatus::Failed,
                                Some(err.to_string()),
                                resumed_from_bytes,
                                resumable,
                                resumable.then(|| ckpt_id.clone()),
                            );
                            return Err(err);
                        }
                    }
                }
                let mut chunk = vec![0u8; write_chunk_len];
                let n = match local_f.read(&mut chunk).await {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => n,
                    Err(e) => {
                        let err = FlipError::Io(e);
                        drop(pending_acks);
                        let _ = tokio::time::timeout(
                            Duration::from_millis(500),
                            raw.close(raw_handle.clone()),
                        )
                        .await;
                        let (err, resumable) = finalize_raw_failure(
                            err,
                            acked_committed,
                            acked_tail_window.clone(),
                            bg_ckpt_task.take(),
                        )
                        .await;
                        emit_full(
                            target_remote,
                            acked_committed,
                            TransferStatus::Failed,
                            Some(err.to_string()),
                            resumed_from_bytes,
                            resumable,
                            resumable.then(|| ckpt_id.clone()),
                        );
                        return Err(err);
                    }
                };
                chunk.truncate(n);
                match raw.write_nowait(raw_handle.as_bytes(), write_offset, &chunk) {
                    Ok(pw) => {
                        write_offset += n as u64;
                        sent += n as u64;
                        pending_acks.push_back((chunk, pw));
                    }
                    Err(e) => {
                        let err = map_sftp_error("resumable raw upload write_nowait", e);
                        drop(pending_acks);
                        let _ = tokio::time::timeout(
                            Duration::from_millis(500),
                            raw.close(raw_handle.clone()),
                        )
                        .await;
                        let (err, resumable) = finalize_raw_failure(
                            err,
                            acked_committed,
                            acked_tail_window.clone(),
                            bg_ckpt_task.take(),
                        )
                        .await;
                        emit_full(
                            target_remote,
                            acked_committed,
                            TransferStatus::Failed,
                            Some(err.to_string()),
                            resumed_from_bytes,
                            resumable,
                            resumable.then(|| ckpt_id.clone()),
                        );
                        return Err(err);
                    }
                }
            }

            if cancel_flag.load(Ordering::Acquire) {
                continue;
            }

            let Some((acked_chunk, pw)) = pending_acks.pop_front() else {
                break;
            };

            match pw.await {
                Ok(status) if status.status_code == StatusCode::Ok => {
                    acked_tail_window.push(&acked_chunk);
                    acked_committed += acked_chunk.len() as u64;
                    if acked_committed.saturating_sub(last_ckpt_offset)
                        >= RESUME_CHECKPOINT_INTERVAL_BYTES
                    {
                        if let Some(rec) = build_ckpt_record(acked_committed, &acked_tail_window) {
                            if let Some(prev) = bg_ckpt_task.take() {
                                let _ = prev.await;
                            }
                            let st = Arc::clone(store);
                            bg_ckpt_task = Some(tokio::task::spawn_blocking(move || {
                                let _ = st.upsert_sftp_resume_checkpoint(&rec);
                            }));
                        }
                        last_ckpt_offset = acked_committed;
                    }
                    if last_emit.elapsed() >= Duration::from_millis(50) {
                        emit_full(
                            target_remote,
                            acked_committed,
                            TransferStatus::Running,
                            None,
                            resumed_from_bytes,
                            false,
                            None,
                        );
                        last_emit = Instant::now();
                    }
                }
                Ok(status) => {
                    let err = map_sftp_error("resumable raw upload ack", status.error_message);
                    drop(pending_acks);
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        raw.close(raw_handle.clone()),
                    )
                    .await;
                    let (err, resumable) = finalize_raw_failure(
                        err,
                        acked_committed,
                        acked_tail_window.clone(),
                        bg_ckpt_task.take(),
                    )
                    .await;
                    emit_full(
                        target_remote,
                        acked_committed,
                        TransferStatus::Failed,
                        Some(err.to_string()),
                        resumed_from_bytes,
                        resumable,
                        resumable.then(|| ckpt_id.clone()),
                    );
                    return Err(err);
                }
                Err(e) => {
                    let err = map_sftp_error("resumable raw upload ack", e);
                    drop(pending_acks);
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        raw.close(raw_handle.clone()),
                    )
                    .await;
                    let (err, resumable) = finalize_raw_failure(
                        err,
                        acked_committed,
                        acked_tail_window.clone(),
                        bg_ckpt_task.take(),
                    )
                    .await;
                    emit_full(
                        target_remote,
                        acked_committed,
                        TransferStatus::Failed,
                        Some(err.to_string()),
                        resumed_from_bytes,
                        resumable,
                        resumable.then(|| ckpt_id.clone()),
                    );
                    return Err(err);
                }
            }
        }

        if let Some(prev) = bg_ckpt_task.take() {
            let _ = prev.await;
        }
        if has_fsync {
            let _ = raw.fsync(raw_handle.clone()).await;
        }
        if let Err(e) = raw.close(raw_handle.clone()).await {
            let err = map_sftp_error("resumable raw upload close", e);
            let resumable =
                acked_committed >= RESUME_MIN_COMMIT_BYTES && acked_committed < total_bytes;
            if resumable {
                if let Some(rec) = build_ckpt_record(acked_committed, &acked_tail_window) {
                    let st = Arc::clone(store);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = st.upsert_sftp_resume_checkpoint(&rec);
                    })
                    .await;
                }
                emit_full(
                    target_remote,
                    acked_committed,
                    TransferStatus::Failed,
                    Some(err.to_string()),
                    resumed_from_bytes,
                    true,
                    Some(ckpt_id.clone()),
                );
            } else {
                let _ = sftp.remove_file(&tmp_path).await;
                let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                emit_full(
                    target_remote,
                    acked_committed,
                    TransferStatus::Failed,
                    Some(err.to_string()),
                    resumed_from_bytes,
                    false,
                    None,
                );
            }
            return Err(err);
        }
    } else {
        // Fallback path when no SSH handle is attached (e.g. MaxSessions=1 or synthetic SftpSession).
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut sent = resumed_from_bytes;
        let mut since_flush = 0u64;

        loop {
            if cancel_flag.load(Ordering::Acquire) {
                let _ = remote_f.close().await;
                if let Some(prev) = bg_ckpt_task.take() {
                    let _ = prev.await;
                }
                let _ = sftp.remove_file(&tmp_path).await;
                let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                return Ok(emit_full(
                    target_remote,
                    sent,
                    TransferStatus::Cancelled,
                    Some("cancelled".into()),
                    resumed_from_bytes,
                    false,
                    None,
                ));
            }

            let n = match local_f.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    let err = FlipError::Io(e);
                    let _ = remote_f.close().await;
                    if let Some(prev) = bg_ckpt_task.take() {
                        let _ = prev.await;
                    }
                    let resumable = acked_committed >= RESUME_MIN_COMMIT_BYTES;
                    if resumable {
                        if let Some(rec) = build_ckpt_record(acked_committed, &acked_tail_window) {
                            let st = Arc::clone(store);
                            let _ = tokio::task::spawn_blocking(move || {
                                let _ = st.upsert_sftp_resume_checkpoint(&rec);
                            })
                            .await;
                        }
                        emit_full(
                            target_remote,
                            acked_committed,
                            TransferStatus::Failed,
                            Some(err.to_string()),
                            resumed_from_bytes,
                            true,
                            Some(ckpt_id.clone()),
                        );
                    } else {
                        let _ = sftp.remove_file(&tmp_path).await;
                        let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                        emit_full(
                            target_remote,
                            acked_committed,
                            TransferStatus::Failed,
                            Some(err.to_string()),
                            resumed_from_bytes,
                            false,
                            None,
                        );
                    }
                    return Err(err);
                }
            };

            if let Err(e) = remote_f.write_all(&buf[..n]).await {
                let err = map_sftp_error("resumable upload write", e);
                let _ = tokio::time::timeout(Duration::from_millis(500), remote_f.close()).await;
                if let Some(prev) = bg_ckpt_task.take() {
                    let _ = prev.await;
                }
                let resumable = acked_committed >= RESUME_MIN_COMMIT_BYTES;
                if resumable {
                    if let Some(rec) = build_ckpt_record(acked_committed, &acked_tail_window) {
                        let st = Arc::clone(store);
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = st.upsert_sftp_resume_checkpoint(&rec);
                        })
                        .await;
                    }
                    emit_full(
                        target_remote,
                        acked_committed,
                        TransferStatus::Failed,
                        Some(err.to_string()),
                        resumed_from_bytes,
                        true,
                        Some(ckpt_id.clone()),
                    );
                } else {
                    let _ = sftp.remove_file(&tmp_path).await;
                    let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                    emit_full(
                        target_remote,
                        acked_committed,
                        TransferStatus::Failed,
                        Some(err.to_string()),
                        resumed_from_bytes,
                        false,
                        None,
                    );
                }
                return Err(err);
            }

            tail_window.push(&buf[..n]);
            sent += n as u64;
            since_flush += n as u64;

            if since_flush >= RESUME_UPLOAD_ACK_FLUSH_BYTES {
                if let Err(e) = remote_f.flush().await {
                    let err = map_sftp_error("resumable upload flush", e);
                    let _ =
                        tokio::time::timeout(Duration::from_millis(500), remote_f.close()).await;
                    if let Some(prev) = bg_ckpt_task.take() {
                        let _ = prev.await;
                    }
                    let resumable = acked_committed >= RESUME_MIN_COMMIT_BYTES;
                    if resumable {
                        if let Some(rec) = build_ckpt_record(acked_committed, &acked_tail_window) {
                            let st = Arc::clone(store);
                            let _ = tokio::task::spawn_blocking(move || {
                                let _ = st.upsert_sftp_resume_checkpoint(&rec);
                            })
                            .await;
                        }
                        emit_full(
                            target_remote,
                            acked_committed,
                            TransferStatus::Failed,
                            Some(err.to_string()),
                            resumed_from_bytes,
                            true,
                            Some(ckpt_id.clone()),
                        );
                    } else {
                        let _ = sftp.remove_file(&tmp_path).await;
                        let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                        emit_full(
                            target_remote,
                            acked_committed,
                            TransferStatus::Failed,
                            Some(err.to_string()),
                            resumed_from_bytes,
                            false,
                            None,
                        );
                    }
                    return Err(err);
                }
                acked_committed = sent;
                acked_tail_window = tail_window.clone();
                since_flush = 0;
                if acked_committed.saturating_sub(last_ckpt_offset)
                    >= RESUME_CHECKPOINT_INTERVAL_BYTES
                {
                    if let Some(rec) = build_ckpt_record(acked_committed, &acked_tail_window) {
                        if let Some(prev) = bg_ckpt_task.take() {
                            let _ = prev.await;
                        }
                        let st = Arc::clone(store);
                        bg_ckpt_task = Some(tokio::task::spawn_blocking(move || {
                            let _ = st.upsert_sftp_resume_checkpoint(&rec);
                        }));
                    }
                    last_ckpt_offset = acked_committed;
                }
            }

            if last_emit.elapsed() >= Duration::from_millis(50) {
                emit_full(
                    target_remote,
                    sent,
                    TransferStatus::Running,
                    None,
                    resumed_from_bytes,
                    false,
                    None,
                );
                last_emit = Instant::now();
            }
        }

        if let Err(e) = remote_f.flush().await {
            let err = map_sftp_error("resumable upload final flush", e);
            let _ = tokio::time::timeout(Duration::from_millis(500), remote_f.close()).await;
            if let Some(prev) = bg_ckpt_task.take() {
                let _ = prev.await;
            }
            let resumable = acked_committed >= RESUME_MIN_COMMIT_BYTES;
            if resumable {
                if let Some(rec) = build_ckpt_record(acked_committed, &acked_tail_window) {
                    let st = Arc::clone(store);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = st.upsert_sftp_resume_checkpoint(&rec);
                    })
                    .await;
                }
                emit_full(
                    target_remote,
                    acked_committed,
                    TransferStatus::Failed,
                    Some(err.to_string()),
                    resumed_from_bytes,
                    true,
                    Some(ckpt_id.clone()),
                );
            } else {
                let _ = sftp.remove_file(&tmp_path).await;
                let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                emit_full(
                    target_remote,
                    acked_committed,
                    TransferStatus::Failed,
                    Some(err.to_string()),
                    resumed_from_bytes,
                    false,
                    None,
                );
            }
            return Err(err);
        }
        acked_committed = sent;
        acked_tail_window = tail_window.clone();
        if let Some(prev) = bg_ckpt_task.take() {
            let _ = prev.await;
        }

        let _ = remote_f.sync_all().await;
        if let Err(e) = remote_f.close().await {
            let err = map_sftp_error("resumable upload close", e);
            let resumable =
                acked_committed >= RESUME_MIN_COMMIT_BYTES && acked_committed < total_bytes;
            if resumable {
                if let Some(rec) = build_ckpt_record(acked_committed, &acked_tail_window) {
                    let st = Arc::clone(store);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = st.upsert_sftp_resume_checkpoint(&rec);
                    })
                    .await;
                }
                emit_full(
                    target_remote,
                    acked_committed,
                    TransferStatus::Failed,
                    Some(err.to_string()),
                    resumed_from_bytes,
                    true,
                    Some(ckpt_id.clone()),
                );
            } else {
                let _ = sftp.remove_file(&tmp_path).await;
                let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                emit_full(
                    target_remote,
                    acked_committed,
                    TransferStatus::Failed,
                    Some(err.to_string()),
                    resumed_from_bytes,
                    false,
                    None,
                );
            }
            return Err(err);
        }
    }
    let committed = acked_committed;

    // 6. Verify staged remote temp size == source_size before replacing
    let staged_meta = match sftp.metadata(&tmp_path).await {
        Ok(m) => m,
        Err(e) => {
            let err = map_sftp_error("resumable upload verify size", e);
            emit_full(
                target_remote,
                committed,
                TransferStatus::Failed,
                Some(err.to_string()),
                resumed_from_bytes,
                false,
                None,
            );
            return Err(err);
        }
    };
    if staged_meta.size != Some(total_bytes) {
        let _ = sftp.remove_file(&tmp_path).await;
        let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
        let err = FlipError::SshProtocol {
            stage: "sftp_verify".into(),
            message: format!(
                "Staged upload size mismatch (expected {total_bytes}B, remote has {:?}B); temp removed and original target left untouched",
                staged_meta.size
            ),
        };
        emit_full(
            target_remote,
            committed,
            TransferStatus::Failed,
            Some(err.to_string()),
            resumed_from_bytes,
            false,
            None,
        );
        return Err(err);
    }

    // 7. Preserve permissions & verify UID/GID ownership (identical to safe_write_remote_core)
    if let Some(ref orig) = orig_meta {
        if let Some(orig_perm) = orig.permissions {
            let mode = orig_perm & 0o7777;
            if let Err(e) = sftp
                .set_metadata(
                    &tmp_path,
                    FileAttributes {
                        permissions: Some(mode),
                        ..FileAttributes::empty()
                    },
                )
                .await
            {
                let _ = sftp.remove_file(&tmp_path).await;
                let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                let err = map_sftp_error("preserve permissions", e);
                emit_full(
                    target_remote,
                    committed,
                    TransferStatus::Failed,
                    Some(err.to_string()),
                    resumed_from_bytes,
                    false,
                    None,
                );
                return Err(err);
            }
        }
        let uid_mismatch =
            orig.uid.is_some() && staged_meta.uid.is_some() && orig.uid != staged_meta.uid;
        let gid_mismatch =
            orig.gid.is_some() && staged_meta.gid.is_some() && orig.gid != staged_meta.gid;
        if uid_mismatch || gid_mismatch {
            let _ = sftp
                .set_metadata(
                    &tmp_path,
                    FileAttributes {
                        uid: orig.uid,
                        gid: orig.gid,
                        ..FileAttributes::empty()
                    },
                )
                .await;
            let still_mismatched = match sftp.metadata(&tmp_path).await {
                Ok(after) => {
                    (orig.uid.is_some() && after.uid.is_some() && orig.uid != after.uid)
                        || (orig.gid.is_some() && after.gid.is_some() && orig.gid != after.gid)
                }
                Err(_) => true,
            };
            if still_mismatched {
                let allow_change = opts.allow_ownership_change
                    && opts.caller == SftpWriteCaller::InteractiveGui
                    && env != SftpWriteEnv::Prod;
                if !allow_change {
                    let _ = sftp.remove_file(&tmp_path).await;
                    let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                    let err = FlipError::PolicyDenied {
                        code: "SFTP_OWNERSHIP_PRESERVE_FAILED".into(),
                        stage: "sftp_metadata".into(),
                        message: format!(
                            "Unable to preserve original file ownership (uid={:?}, gid={:?}) on '{target_remote}'; temp file removed and original file left untouched.",
                            orig.uid, orig.gid
                        ),
                    };
                    emit_full(
                        target_remote,
                        committed,
                        TransferStatus::Failed,
                        Some(err.to_string()),
                        resumed_from_bytes,
                        false,
                        None,
                    );
                    return Err(err);
                }
            }
        }
    }

    // 8. Optional remote hidden auto-backup
    let remote_backup_path = if opts.create_remote_backup
        && let Some(ref orig) = orig_meta
    {
        match create_remote_hidden_backup(
            sftp,
            target_remote,
            orig.permissions,
            opts.max_remote_backups.max(1),
        )
        .await
        {
            Ok(bak) => Some(bak),
            Err(e) => {
                let _ = sftp.remove_file(&tmp_path).await;
                let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                emit_full(
                    target_remote,
                    committed,
                    TransferStatus::Failed,
                    Some(e.to_string()),
                    resumed_from_bytes,
                    false,
                    None,
                );
                return Err(e);
            }
        }
    } else {
        None
    };

    // 9. Atomic replace (preserving exact SFTP_REPLACE_OUTCOME_UNKNOWN & PROD/Unknown non-atomic rules)
    if orig_meta.is_none() {
        match sftp.rename(&tmp_path, target_remote).await {
            Ok(()) => {}
            Err(e) if is_uncertain_transport_error(&e) => {
                let err = FlipError::PolicyDenied {
                    code: "SFTP_REPLACE_OUTCOME_UNKNOWN".into(),
                    stage: "sftp_replace".into(),
                    message: format!(
                        "Connection interrupted during atomic rename of '{target_remote}' ({e}). Do NOT auto-retry; inspect remote file content first."
                    ),
                };
                emit_full(
                    target_remote,
                    committed,
                    TransferStatus::Failed,
                    Some(err.to_string()),
                    resumed_from_bytes,
                    false,
                    None,
                );
                return Err(err);
            }
            Err(e) => {
                let _ = sftp.remove_file(&tmp_path).await;
                let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                let err = map_sftp_error("atomic rename", e);
                emit_full(
                    target_remote,
                    committed,
                    TransferStatus::Failed,
                    Some(err.to_string()),
                    resumed_from_bytes,
                    false,
                    None,
                );
                return Err(err);
            }
        }
    } else {
        match sftp.posix_rename(&tmp_path, target_remote).await {
            Ok(true) => {}
            Ok(false) => {
                active.supports_posix_rename.store(false, Ordering::Release);
                let _ = sftp.remove_file(&tmp_path).await;
                let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                let res = handle_non_atomic_policy(
                    active,
                    &SafeWriteSource::LocalFile(local_path),
                    target_remote,
                    true,
                    env,
                    opts,
                    default_data_dir,
                    remote_backup_path.clone(),
                    Some(cancel_flag),
                    None,
                    "SFTP_ATOMIC_REPLACE_UNSUPPORTED",
                    "Remote SFTP server does not support atomic posix-rename@openssh.com.",
                )
                .await;
                match res {
                    Ok(Ok(_)) => {}
                    Ok(Err(sent)) => {
                        return Ok(emit_full(
                            target_remote,
                            sent,
                            TransferStatus::Cancelled,
                            Some("cancelled".into()),
                            0,
                            false,
                            None,
                        ));
                    }
                    Err(e) => {
                        if let Some(ref bak) = remote_backup_path {
                            let _ = sftp.remove_file(bak).await;
                        }
                        emit_full(
                            target_remote,
                            0,
                            TransferStatus::Failed,
                            Some(e.to_string()),
                            0,
                            false,
                            None,
                        );
                        return Err(e);
                    }
                }
            }
            Err(e) if is_op_unsupported_error(&e) => {
                active.supports_posix_rename.store(false, Ordering::Release);
                let _ = sftp.remove_file(&tmp_path).await;
                let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                let res = handle_non_atomic_policy(
                    active,
                    &SafeWriteSource::LocalFile(local_path),
                    target_remote,
                    true,
                    env,
                    opts,
                    default_data_dir,
                    remote_backup_path.clone(),
                    Some(cancel_flag),
                    None,
                    "SFTP_ATOMIC_REPLACE_UNSUPPORTED",
                    &format!("Remote server rejected posix-rename as unsupported: {e}"),
                )
                .await;
                match res {
                    Ok(Ok(_)) => {}
                    Ok(Err(sent)) => {
                        return Ok(emit_full(
                            target_remote,
                            sent,
                            TransferStatus::Cancelled,
                            Some("cancelled".into()),
                            0,
                            false,
                            None,
                        ));
                    }
                    Err(err) => {
                        if let Some(ref bak) = remote_backup_path {
                            let _ = sftp.remove_file(bak).await;
                        }
                        emit_full(
                            target_remote,
                            0,
                            TransferStatus::Failed,
                            Some(err.to_string()),
                            0,
                            false,
                            None,
                        );
                        return Err(err);
                    }
                }
            }
            Err(e) if is_uncertain_transport_error(&e) => {
                let err = FlipError::PolicyDenied {
                    code: "SFTP_REPLACE_OUTCOME_UNKNOWN".into(),
                    stage: "sftp_replace".into(),
                    message: format!(
                        "Connection interrupted during atomic posix_rename of '{target_remote}' ({e}). Do NOT auto-retry; re-read remote file to verify outcome."
                    ),
                };
                emit_full(
                    target_remote,
                    committed,
                    TransferStatus::Failed,
                    Some(err.to_string()),
                    resumed_from_bytes,
                    false,
                    None,
                );
                return Err(err);
            }
            Err(e) => {
                let _ = sftp.remove_file(&tmp_path).await;
                let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                if let Some(ref bak) = remote_backup_path {
                    let _ = sftp.remove_file(bak).await;
                }
                let err = map_sftp_error("posix_rename", e);
                emit_full(
                    target_remote,
                    committed,
                    TransferStatus::Failed,
                    Some(err.to_string()),
                    resumed_from_bytes,
                    false,
                    None,
                );
                return Err(err);
            }
        }
    }

    // Success -> clean up checkpoint record
    let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
    Ok(emit_full(
        target_remote,
        total_bytes,
        TransferStatus::Completed,
        None,
        resumed_from_bytes,
        false,
        None,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn resumable_download_large_file<F>(
    active: &ActiveSftp,
    store: &Arc<Store>,
    remote_path: &str,
    final_dest: &Path,
    total_bytes: u64,
    source_mtime: Option<u64>,
    conflict_policy: SftpConflictPolicy,
    #[cfg_attr(windows, allow(unused_variables))] orig_unix_mode: Option<u32>,
    cancel_flag: &Arc<AtomicBool>,
    emit_at: &F,
) -> FlipResult<SftpTransferProgress>
where
    F: Fn(
        &str,
        u64,
        TransferStatus,
        Option<String>,
        u64,
        bool,
        Option<String>,
    ) -> SftpTransferProgress,
{
    let sftp = &active.sftp;
    let local_path_str = final_dest.display().to_string();

    let emit_full = |bytes, status, error, offset, resumable, checkpoint| {
        emit_at(
            &local_path_str,
            bytes,
            status,
            error,
            offset,
            resumable,
            checkpoint,
        )
    };

    // 1. Compute remote source head 64 KiB SHA-256
    let head_len = (total_bytes as usize).min(RESUME_FINGERPRINT_WINDOW_BYTES);
    let source_head_bytes = match read_remote_slice(sftp, remote_path, 0, head_len).await {
        Ok(b) => b,
        Err(e) => {
            emit_full(
                0,
                TransferStatus::Failed,
                Some(e.to_string()),
                0,
                false,
                None,
            );
            return Err(e);
        }
    };
    let source_head_sha256 = sha256_hex_bytes(&source_head_bytes);

    // 2. Lookup & validate any existing unexpired SQLite checkpoint (7-point ownership + anti-tamper check)
    let now_secs = now_unix_secs();
    let mut resume_state: Option<(
        String,          // ckpt_id
        String,          // created_at
        PathBuf,         // part_path
        u64,             // offset
        Vec<u8>,         // verified tail window bytes
        tokio::fs::File, // local file positioned at offset
    )> = None;

    if let Ok(Some(ckpt)) = store.find_sftp_resume_checkpoint(
        active.info.host_id.as_deref(),
        "download",
        &local_path_str,
        remote_path,
    ) {
        let expired = ckpt
            .expires_at
            .parse::<u64>()
            .map(|exp| exp <= now_secs)
            .unwrap_or(true);
        let ckpt_part = PathBuf::from(&ckpt.temp_path);
        let mut valid_resume = false;
        let mut verified_tail_bytes = Vec::new();

        if !expired
            && ckpt.source_size == total_bytes
            && ckpt.source_mtime == source_mtime
            && ckpt.source_head_sha256 == source_head_sha256
            && ckpt.transferred_bytes >= RESUME_MIN_COMMIT_BYTES
            && ckpt.transferred_bytes < total_bytes
            && ckpt.tail_window_offset < ckpt.transferred_bytes
            && is_safe_local_part_path(&ckpt_part)
        {
            let tail_len = (ckpt.transferred_bytes - ckpt.tail_window_offset) as usize;
            if tail_len <= RESUME_FINGERPRINT_WINDOW_BYTES {
                // Validation 1: Remote source tail window matches checkpoint
                let remote_tail_ok =
                    match read_remote_slice(sftp, remote_path, ckpt.tail_window_offset, tail_len)
                        .await
                    {
                        Ok(bytes) if sha256_hex_bytes(&bytes) == ckpt.tail_window_sha256 => {
                            verified_tail_bytes = bytes;
                            true
                        }
                        _ => false,
                    };

                // Validation 2: Local temp part exists, is NOT a symlink/dir, size in range, head+tail match
                if remote_tail_ok
                    && let Ok(lmeta) = tokio::fs::symlink_metadata(&ckpt_part).await
                    && !lmeta.file_type().is_symlink()
                    && !lmeta.is_dir()
                    && ckpt.transferred_bytes <= lmeta.len()
                    && lmeta.len() <= total_bytes
                {
                    let l_head_ok = read_local_slice(&ckpt_part, 0, head_len)
                        .await
                        .map(|b| sha256_hex_bytes(&b) == source_head_sha256)
                        .unwrap_or(false);
                    let l_tail_ok = if l_head_ok {
                        read_local_slice(&ckpt_part, ckpt.tail_window_offset, tail_len)
                            .await
                            .map(|b| sha256_hex_bytes(&b) == ckpt.tail_window_sha256)
                            .unwrap_or(false)
                    } else {
                        false
                    };
                    if l_head_ok
                        && l_tail_ok
                        && let Ok(mut lf) = tokio::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(&ckpt_part)
                            .await
                        && lf.set_len(ckpt.transferred_bytes).await.is_ok()
                        && lf
                            .seek(SeekFrom::Start(ckpt.transferred_bytes))
                            .await
                            .is_ok()
                    {
                        valid_resume = true;
                        resume_state = Some((
                            ckpt.id.clone(),
                            ckpt.created_at.clone(),
                            ckpt_part.clone(),
                            ckpt.transferred_bytes,
                            verified_tail_bytes,
                            lf,
                        ));
                    }
                }
            }
        }

        if !valid_resume {
            if is_safe_local_part_path(&ckpt_part) {
                let _ = tokio::fs::remove_file(&ckpt_part).await;
            }
            let _ = store.delete_sftp_resume_checkpoint(&ckpt.id);
        }
    }

    // 3. Open remote source and seek if resuming (fallback cleanly to 0 if server rejects seek)
    let mut remote_f = match sftp.open(remote_path).await {
        Ok(f) => f,
        Err(e) => {
            let err = map_sftp_error("download open", e);
            emit_full(
                0,
                TransferStatus::Failed,
                Some(err.to_string()),
                0,
                false,
                None,
            );
            return Err(err);
        }
    };

    if let Some((_, _, ref tp, off, _, _)) = resume_state
        && remote_f.seek(SeekFrom::Start(off)).await.is_err()
    {
        // Remote server did not accept seek: invalidate and start clean from 0
        let _ = tokio::fs::remove_file(tp).await;
        if let Some((cid, _, _, _, _, _)) = resume_state.take() {
            let _ = store.delete_sftp_resume_checkpoint(&cid);
        }
        let _ = remote_f.seek(SeekFrom::Start(0)).await;
    }

    let (ckpt_id, created_at, part_path, resumed_from_bytes, mut tail_window, mut local_f) =
        if let Some((cid, cat, pp, off, tbytes, lf)) = resume_state {
            let mut tw = TailWindow::new();
            tw.seed(tbytes);
            (cid, cat, pp, off, tw, lf)
        } else {
            let parent = final_dest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let base_name = final_dest
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("download");
            let short_id = short_random_suffix();
            let pp = parent.join(format!(".{base_name}.flip-part-{short_id}"));
            let std_file = match create_local_exclusive_0600(&pp) {
                Ok(f) => f,
                Err(e) => {
                    let _ = remote_f.close().await;
                    emit_full(
                        0,
                        TransferStatus::Failed,
                        Some(e.to_string()),
                        0,
                        false,
                        None,
                    );
                    return Err(e);
                }
            };
            (
                new_uuid_v7(),
                now_secs.to_string(),
                pp,
                0u64,
                TailWindow::new(),
                tokio::fs::File::from_std(std_file),
            )
        };

    let build_dl_ckpt_record =
        |committed: u64, tw: &TailWindow| -> Option<SftpResumeCheckpointRecord> {
            if committed < RESUME_MIN_COMMIT_BYTES || tw.len() == 0 {
                return None;
            }
            let now_u = now_unix_secs();
            Some(SftpResumeCheckpointRecord {
                id: ckpt_id.clone(),
                host_id: active.info.host_id.clone(),
                direction: "download".into(),
                local_path: local_path_str.clone(),
                remote_path: remote_path.to_string(),
                temp_path: part_path.display().to_string(),
                source_size: total_bytes,
                source_mtime,
                source_head_sha256: source_head_sha256.clone(),
                transferred_bytes: committed,
                tail_window_offset: committed.saturating_sub(tw.len() as u64),
                tail_window_sha256: tw.sha256_hex(),
                conflict_policy: conflict_policy_to_str(conflict_policy).into(),
                created_at: created_at.clone(),
                updated_at: now_u.to_string(),
                expires_at: (now_u + RESUME_TTL_SECS).to_string(),
            })
        };
    let mut bg_dl_ckpt_task: Option<tokio::task::JoinHandle<()>> = None;

    emit_full(
        resumed_from_bytes,
        TransferStatus::Running,
        None,
        resumed_from_bytes,
        false,
        None,
    );

    // 4. Stream chunks from offset to EOF using 16-in-flight `RawSftpSlidingReader` when available
    // (fallback to sequential `SftpSession` reads on `MaxSessions=1` servers), periodically flushing
    // & offloading checkpoint SQLite writes to `spawn_blocking` (deferring `sync_all()` to error/commit).
    let mut fallback_remote_f = Some(remote_f);
    let mut sliding_reader = if let Some(raw_meta) = active.get_or_open_raw_sftp().await {
        match RawSftpSlidingReader::open(
            raw_meta.raw,
            remote_path,
            resumed_from_bytes,
            Some(total_bytes),
            raw_meta.read_chunk_len,
            false,
        )
        .await
        {
            Ok(reader) => {
                if let Some(rf) = fallback_remote_f.take() {
                    let _ = rf.close().await;
                }
                Some(reader)
            }
            Err(_) => {
                active.invalidate_raw_sftp().await;
                None
            }
        }
    } else {
        None
    };
    let mut buf = if sliding_reader.is_none() {
        vec![0u8; STREAM_CHUNK_BYTES]
    } else {
        Vec::new()
    };
    let mut received = resumed_from_bytes;
    let mut since_ckpt = 0u64;
    let mut last_emit = Instant::now();

    loop {
        if cancel_flag.load(Ordering::Acquire) {
            drop(local_f);
            if let Some(reader) = sliding_reader.take() {
                reader.close().await;
            }
            if let Some(rf) = fallback_remote_f.take() {
                let _ = rf.close().await;
            }
            if let Some(prev) = bg_dl_ckpt_task.take() {
                let _ = prev.await;
            }
            let _ = tokio::fs::remove_file(&part_path).await;
            let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
            return Ok(emit_full(
                received,
                TransferStatus::Cancelled,
                Some("cancelled".into()),
                resumed_from_bytes,
                false,
                None,
            ));
        }

        let chunk_res: FlipResult<Option<Vec<u8>>> = if let Some(ref mut reader) = sliding_reader {
            reader.next_chunk().await
        } else {
            let rf = fallback_remote_f.as_mut().unwrap();
            match rf.read(&mut buf).await {
                Ok(0) => Ok(None),
                Ok(n) => Ok(Some(buf[..n].to_vec())),
                Err(e) => Err(map_sftp_error("resumable download read", e)),
            }
        };

        let chunk = match chunk_res {
            Ok(None) => break,
            Ok(Some(c)) => c,
            Err(err) => {
                if sliding_reader.is_some() {
                    active.invalidate_raw_sftp().await;
                }
                let _ = local_f.flush().await;
                let _ = local_f.sync_all().await;
                drop(local_f);
                if let Some(reader) = sliding_reader.take() {
                    reader.close().await;
                }
                if let Some(rf) = fallback_remote_f.take() {
                    let _ = rf.close().await;
                }
                if let Some(prev) = bg_dl_ckpt_task.take() {
                    let _ = prev.await;
                }
                let resumable = received >= RESUME_MIN_COMMIT_BYTES;
                if resumable {
                    if let Some(rec) = build_dl_ckpt_record(received, &tail_window) {
                        let st = Arc::clone(store);
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = st.upsert_sftp_resume_checkpoint(&rec);
                        })
                        .await;
                    }
                    emit_full(
                        received,
                        TransferStatus::Failed,
                        Some(err.to_string()),
                        resumed_from_bytes,
                        true,
                        Some(ckpt_id.clone()),
                    );
                } else {
                    let _ = tokio::fs::remove_file(&part_path).await;
                    let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                    emit_full(
                        received,
                        TransferStatus::Failed,
                        Some(err.to_string()),
                        resumed_from_bytes,
                        false,
                        None,
                    );
                }
                return Err(err);
            }
        };

        if let Err(e) = local_f.write_all(&chunk).await {
            let err = FlipError::Io(e);
            let _ = local_f.flush().await;
            let _ = local_f.sync_all().await;
            drop(local_f);
            if let Some(reader) = sliding_reader.take() {
                reader.close().await;
            }
            if let Some(rf) = fallback_remote_f.take() {
                let _ = rf.close().await;
            }
            if let Some(prev) = bg_dl_ckpt_task.take() {
                let _ = prev.await;
            }
            let resumable = received >= RESUME_MIN_COMMIT_BYTES;
            if resumable {
                if let Some(rec) = build_dl_ckpt_record(received, &tail_window) {
                    let st = Arc::clone(store);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = st.upsert_sftp_resume_checkpoint(&rec);
                    })
                    .await;
                }
                emit_full(
                    received,
                    TransferStatus::Failed,
                    Some(err.to_string()),
                    resumed_from_bytes,
                    true,
                    Some(ckpt_id.clone()),
                );
            } else {
                let _ = tokio::fs::remove_file(&part_path).await;
                let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
                emit_full(
                    received,
                    TransferStatus::Failed,
                    Some(err.to_string()),
                    resumed_from_bytes,
                    false,
                    None,
                );
            }
            return Err(err);
        }

        let n = chunk.len();
        tail_window.push(&chunk);
        received += n as u64;
        since_ckpt += n as u64;

        if since_ckpt >= RESUME_CHECKPOINT_INTERVAL_BYTES {
            let _ = local_f.flush().await;
            if let Some(rec) = build_dl_ckpt_record(received, &tail_window) {
                if let Some(prev) = bg_dl_ckpt_task.take() {
                    let _ = prev.await;
                }
                let st = Arc::clone(store);
                bg_dl_ckpt_task = Some(tokio::task::spawn_blocking(move || {
                    let _ = st.upsert_sftp_resume_checkpoint(&rec);
                }));
            }
            since_ckpt = 0;
        }

        if last_emit.elapsed() >= Duration::from_millis(50) {
            emit_full(
                received,
                TransferStatus::Running,
                None,
                resumed_from_bytes,
                false,
                None,
            );
            last_emit = Instant::now();
        }
    }

    if let Some(prev) = bg_dl_ckpt_task.take() {
        let _ = prev.await;
    }
    if let Err(e) = async {
        local_f.flush().await?;
        local_f.sync_all().await
    }
    .await
    {
        drop(local_f);
        if let Some(reader) = sliding_reader.take() {
            reader.close().await;
        }
        if let Some(rf) = fallback_remote_f.take() {
            let _ = rf.close().await;
        }
        let _ = tokio::fs::remove_file(&part_path).await;
        let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
        let err = FlipError::Io(e);
        emit_full(
            received,
            TransferStatus::Failed,
            Some(err.to_string()),
            resumed_from_bytes,
            false,
            None,
        );
        return Err(err);
    }
    drop(local_f);
    if let Some(reader) = sliding_reader.take() {
        reader.close().await;
    }
    if let Some(rf) = fallback_remote_f.take() {
        let _ = rf.close().await;
    }

    // 5. Guard against premature EOF (e.g. broken SSH stream returning Ok(0) before total_bytes)
    let part_meta = match tokio::fs::metadata(&part_path).await {
        Ok(m) => m,
        Err(e) => {
            let err = FlipError::Io(e);
            emit_full(
                received,
                TransferStatus::Failed,
                Some(err.to_string()),
                resumed_from_bytes,
                false,
                None,
            );
            return Err(err);
        }
    };
    if part_meta.len() != total_bytes {
        let err = FlipError::SshProtocol {
            stage: "sftp_download".into(),
            message: format!(
                "Download stream ended prematurely ({} / {total_bytes} bytes); partial staging preserved for resume",
                part_meta.len()
            ),
        };
        let resumable = received >= RESUME_MIN_COMMIT_BYTES && part_meta.len() < total_bytes;
        if resumable {
            if let Some(rec) = build_dl_ckpt_record(received, &tail_window) {
                let st = Arc::clone(store);
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = st.upsert_sftp_resume_checkpoint(&rec);
                })
                .await;
            }
            emit_full(
                received,
                TransferStatus::Failed,
                Some(err.to_string()),
                resumed_from_bytes,
                true,
                Some(ckpt_id.clone()),
            );
        } else {
            let _ = tokio::fs::remove_file(&part_path).await;
            let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
            emit_full(
                received,
                TransferStatus::Failed,
                Some(err.to_string()),
                resumed_from_bytes,
                false,
                None,
            );
        }
        return Err(err);
    }

    let result = async {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                &part_path,
                fs::Permissions::from_mode(orig_unix_mode.unwrap_or(0o644)),
            )?;
        }
        commit_download(&part_path, final_dest, conflict_policy).await
    }
    .await;
    let _ = store.delete_sftp_resume_checkpoint(&ckpt_id);
    match result {
        Ok(Some(path)) => Ok(emit_at(
            &path.to_string_lossy(),
            total_bytes,
            TransferStatus::Completed,
            None,
            resumed_from_bytes,
            false,
            None,
        )),
        Ok(None) => Ok(emit_full(
            0,
            TransferStatus::Skipped,
            None,
            resumed_from_bytes,
            false,
            None,
        )),
        Err(err) => {
            let _ = tokio::fs::remove_file(&part_path).await;
            emit_full(
                received,
                TransferStatus::Failed,
                Some(err.to_string()),
                resumed_from_bytes,
                false,
                None,
            );
            Err(err)
        }
    }
}
