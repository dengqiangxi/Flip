#[allow(unused_imports)]
use super::*;

impl SessionManager {
    // =========================================================================
    // SSH Session (with interactive prompts, connection logs, and auto-reconnect)
    // =========================================================================

    pub fn create_ssh_session(
        &self,
        store: Arc<Store>,
        req: SshConnectRequest,
    ) -> FlipResult<SessionInfo> {
        let resolved = resolve_connect_target(&store, &req)?;
        if req.tmux_attach.is_some()
            && let Some(ref hid) = resolved.host_id
        {
            crate::tmux::ensure_host_allows_tmux_attach(&store, hid)?;
        }
        let session_id = new_uuid_v7();
        let cols = req.cols.clamp(2, 1000);
        let rows = req.rows.clamp(1, 500);

        let initial_tmux_binding =
            req.tmux_attach
                .as_ref()
                .map(|ta| crate::tmux::TmuxSessionBinding {
                    session_name: ta.session_name.clone(),
                    session_id: ta.session_id.clone(),
                    socket_name: ta.socket_name.clone(),
                    read_only: ta.read_only,
                    identity: ta.expected_identity.clone(),
                    post_exit_state: crate::tmux::TmuxPostExitState::Active,
                    post_exit_detail: None,
                    tmux_version: ta.tmux_version.map(|(ma, mi)| format!("tmux {ma}.{mi}")),
                });

        let initial_si_status = if req.tmux_attach.is_some() {
            ShellIntegrationStatus::Disabled
        } else if resolved.enable_shell_integration {
            ShellIntegrationStatus::Injecting
        } else {
            ShellIntegrationStatus::Disabled
        };

        let info = SessionInfo {
            session_id: session_id.clone(),
            kind: SessionKind::Ssh,
            title: resolved.label.clone(),
            shell: format!("{}:{}", resolved.address, resolved.port),
            cwd: None,
            host_id: resolved.host_id.clone(),
            state: SessionState::Starting,
            connection_stage: Some(ConnectionStage::Resolving),
            exit_code: None,
            error: None,
            error_payload: None,
            negotiated_kex: None,
            auto_reconnect: resolved.auto_reconnect,
            reconnect_attempt: 0,
            cols,
            rows,
            pid: None,
            shell_integration_status: initial_si_status,
            recording_log_id: None,
            owner_window: None,
            private_mode: req.private_mode,
            program_status: None,
            program_status_message: None,
            program_status_updated_at_ms: None,
            tmux_binding: initial_tmux_binding,
            ssh_conn_epoch: 0,
            created_at: now_iso_utc(),
        };

        let buffer = Arc::new(SessionBuffer::new(DEFAULT_RING_CAPACITY));
        let (input_tx, input_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (resize_tx, resize_rx) = mpsc::unbounded_channel::<(u16, u16)>();
        let cancel = Arc::new(Notify::new());
        let detach_request = Arc::new(Notify::new());
        let generation = Arc::new(AtomicU64::new(1));
        let ssh_conn_epoch = Arc::new(AtomicU64::new(0));
        let mut osc_tracker = CoreOscTracker::new(
            session_id.clone(),
            resolved.host_id.clone(),
            initial_si_status,
        );
        osc_tracker.set_private_mode(req.private_mode);
        osc_tracker.set_custom_lenses_source(Arc::clone(&self.custom_lenses));
        let prompt_input_dirty = osc_tracker.prompt_dirty_flag();
        let osc_post_tx = spawn_osc_post_worker();

        let rt = Arc::new(SessionRuntime {
            info: Mutex::new(info.clone()),
            buffer,
            transport: SessionTransport::Ssh {
                resize_tx: Mutex::new(resize_tx),
                cancel: Mutex::new(Arc::clone(&cancel)),
                detach_request,
                generation: Arc::clone(&generation),
                ssh_conn_epoch,
                aux_sftp: Arc::new(tokio::sync::Mutex::new(None)),
                aux_sftp_raw_slot: Arc::new(Mutex::new(None)),
                aux_sftp_unsupported_epoch: Arc::new(AtomicU64::new(0)),
                request: Mutex::new(req),
                ssh_handle: Mutex::new(None),
                connected_identity_hash: Mutex::new(None),
                chain_guard: Mutex::new(None),
                pool_lease: Mutex::new(None),
            },
            input_tx: Mutex::new(input_tx),
            input_queued_bytes: Arc::new(AtomicUsize::new(0)),
            inflight_bytes: Arc::new(AtomicUsize::new(0)),
            ack_notify: Arc::new(Notify::new()),
            attached_flag: Arc::new(AtomicBool::new(false)),
            attach_seq: AtomicU64::new(0),
            owner_window: Mutex::new(None),
            shutdown: Arc::new(Notify::new()),
            logs: Mutex::new(VecDeque::new()),
            osc_tracker: Mutex::new(osc_tracker),
            prompt_input_dirty,
            osc_post_tx,
            status_notify: Arc::new(Notify::new()),
            recorder: Mutex::new(None),
            shell_persistence: self.shell_persistence.clone(),
            store: Some(Arc::clone(&store)),
            metrics: Arc::new(SessionMetrics::default()),
            trzsz_detector: Mutex::new(TrzszDetector::new()),
            trzsz_active: Mutex::new(None),
            trzsz_hub: Arc::clone(&self.trzsz_hub),
        });

        self.sessions
            .lock()
            .unwrap()
            .insert(session_id.clone(), Arc::clone(&rt));

        let is_private = rt.info.lock().unwrap().private_mode;
        if !is_private
            && let Ok(cfg) = store.get_settings()
            && cfg.recording.enabled
            && self.data_dir.lock().unwrap().is_some()
        {
            let _ = self.start_recording(&session_id, None, None);
        }

        self.spawn_ssh_task(
            store,
            Arc::clone(&rt),
            input_rx,
            resize_rx,
            cancel,
            1,
            false,
        );
        Ok(rt.info.lock().unwrap().clone())
    }

    pub fn reconnect_ssh_session(
        &self,
        store: Arc<Store>,
        session_id: &str,
    ) -> FlipResult<SessionInfo> {
        self.reconnect_ssh_session_with_options(store, session_id, false)
    }

    /// Reconnect an SSH session in-place. When `non_interactive_recovery` is `true`, the initial
    /// recovery attempt uses a non-interactive prompt requester so password/2FA/host-key prompts
    /// fail fast with `RECOVERY_NEEDS_MANUAL_AUTH` instead of popping overlapping auth modals.
    pub fn reconnect_ssh_session_with_options(
        &self,
        store: Arc<Store>,
        session_id: &str,
        non_interactive_recovery: bool,
    ) -> FlipResult<SessionInfo> {
        let rt = self.get_runtime(session_id)?;
        let (input_rx, resize_rx, my_cancel, my_gen, stale_handle) = {
            let (new_in_tx, new_in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
            *rt.input_tx.lock().unwrap() = new_in_tx;
            rt.input_queued_bytes.store(0, Ordering::Release);

            match &rt.transport {
                SessionTransport::Ssh {
                    resize_tx,
                    cancel,
                    generation,
                    request,
                    ssh_handle,
                    pool_lease,
                    connected_identity_hash,
                    chain_guard,
                    ..
                } => {
                    let my_gen = generation.fetch_add(1, Ordering::AcqRel) + 1;
                    let fresh_cancel = Arc::new(Notify::new());
                    let old_cancel = {
                        let mut guard = cancel.lock().unwrap();
                        std::mem::replace(&mut *guard, Arc::clone(&fresh_cancel))
                    };
                    old_cancel.notify_waiters();
                    let mut stale_handle = ssh_handle.lock().unwrap().take();
                    *connected_identity_hash.lock().unwrap() = None;
                    if let Some(lease) = pool_lease.lock().unwrap().take() {
                        // The previous generation closes its own channel. Other sessions
                        // still own the pooled transport and any jump-host chain.
                        lease.release_now();
                        *chain_guard.lock().unwrap() = None;
                        stale_handle = None;
                    } else if let Some(cg) = chain_guard.lock().unwrap().take() {
                        cg.teardown_now();
                    }
                    invalidate_ssh_conn_epoch_and_aux_sftp(&rt);
                    let (new_resize_tx, new_resize_rx) = mpsc::unbounded_channel::<(u16, u16)>();
                    *resize_tx.lock().unwrap() = new_resize_tx;
                    let (cols, rows, is_private) = {
                        let mut info = rt.info.lock().unwrap();
                        info.state = SessionState::Starting;
                        info.connection_stage = Some(ConnectionStage::Resolving);
                        info.error = None;
                        info.error_payload = None;
                        info.exit_code = None;
                        info.reconnect_attempt = 0;
                        (info.cols, info.rows, info.private_mode)
                    };
                    {
                        let mut req = request.lock().unwrap();
                        req.cols = cols;
                        req.rows = rows;
                        req.private_mode = is_private;
                        // Reconnecting an existing tmux tab NEVER silently creates a missing session
                        // and ALWAYS enforces Strong frozen identity (CR P1-05).
                        if let Some(ref mut ta) = req.tmux_attach {
                            ta.create_if_missing = false;
                            ta.intent = if non_interactive_recovery {
                                crate::tmux::TmuxAttachIntent::AutoReconnect
                            } else {
                                crate::tmux::TmuxAttachIntent::WorkspaceRestore
                            };
                        }
                    }
                    (new_in_rx, new_resize_rx, fresh_cancel, my_gen, stale_handle)
                }
                SessionTransport::Local { .. } | SessionTransport::Serial { .. } => {
                    return Err(FlipError::InvalidArgument(
                        "reconnect_ssh_session only applies to SSH sessions".into(),
                    ));
                }
            }
        };

        if let Some(h) = stale_handle {
            tokio::spawn(async move {
                let _ = tokio::time::timeout(
                    Duration::from_millis(500),
                    h.disconnect(russh::Disconnect::ByApplication, "reconnecting", "en"),
                )
                .await;
            });
        }

        self.spawn_ssh_task(
            store,
            Arc::clone(&rt),
            input_rx,
            resize_rx,
            my_cancel,
            my_gen,
            non_interactive_recovery,
        );
        Ok(rt.info.lock().unwrap().clone())
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_ssh_task(
        &self,
        store: Arc<Store>,
        rt: Arc<SessionRuntime>,
        mut input_rx: mpsc::UnboundedReceiver<Vec<u8>>,
        mut resize_rx: mpsc::UnboundedReceiver<(u16, u16)>,
        cancel: Arc<Notify>,
        my_gen: u64,
        non_interactive_recovery: bool,
    ) {
        let events_tx = self.events_tx.clone();
        let logs_tx = self.logs_tx.clone();
        let prompts_tx = self.prompts_tx.clone();
        let shell_events_tx = self.shell_events_tx.clone();
        let pending_prompts = Arc::clone(&self.pending_prompts);
        let base_delay_ms = self.reconnect_base_delay_ms.load(Ordering::Acquire);
        let ssh_data_dir = self.data_dir.lock().unwrap().clone();
        let sup_data_dir = ssh_data_dir.clone();
        let ssh_pool = self.transport_pool();

        let sup_rt = Arc::clone(&rt);
        let sup_events = events_tx.clone();

        tokio::spawn(async move {
            let worker = tokio::spawn(async move {
                let session_id = rt.info.lock().unwrap().session_id.clone();
                let generation = match &rt.transport {
                    SessionTransport::Ssh { generation, .. } => Arc::clone(generation),
                    _ => return,
                };
                let is_superseded = || generation.load(Ordering::Acquire) != my_gen;

                let mut attempt: u32 = 0;
                let mut use_non_interactive = non_interactive_recovery;

                loop {
                    if is_superseded() || rt.info.lock().unwrap().state == SessionState::Closed {
                        return;
                    }

                    // Drain any stale queued input before establishing a fresh SSH connection (§6.3)
                    while let Ok(stale) = input_rx.try_recv() {
                        rt.input_queued_bytes
                            .fetch_sub(stale.len(), Ordering::AcqRel);
                    }

                    let req = match &rt.transport {
                        SessionTransport::Ssh { request, .. } => request.lock().unwrap().clone(),
                        _ => return,
                    };
                    let (cols, rows) = {
                        let info = rt.info.lock().unwrap();
                        (info.cols, info.rows)
                    };

                    let target = match resolve_connect_target(&store, &req) {
                        Ok(t) => t,
                        Err(e) => {
                            let payload = e.to_payload();
                            emit_state_event(
                                &events_tx,
                                &rt,
                                SessionState::Failed,
                                Some(ConnectionStage::Failed),
                                None,
                                Some(e.to_string()),
                                Some(payload),
                            );
                            return;
                        }
                    };
                    let auto_reconnect = target.auto_reconnect;

                    let log_rt = Arc::clone(&rt);
                    let log_tx = logs_tx.clone();
                    let sid_log = session_id.clone();
                    let emit_log = Arc::new(move |entry: ConnectionLogEntry| {
                        {
                            let mut q = log_rt.logs.lock().unwrap();
                            if q.len() >= MAX_CONNECTION_LOGS {
                                q.pop_front();
                            }
                            q.push_back(entry.clone());
                        }
                        let _ = log_tx.send(SessionLogEvent {
                            session_id: sid_log.clone(),
                            entry,
                        });
                    });

                    let st_rt = Arc::clone(&rt);
                    let st_events = events_tx.clone();
                    let st_gen = Arc::clone(&generation);
                    let emit_stage = Arc::new(move |stage: ConnectionStage| {
                        if st_gen.load(Ordering::Acquire) != my_gen {
                            return;
                        }
                        let cur_state = st_rt.info.lock().unwrap().state;
                        if cur_state != SessionState::Closed {
                            emit_state_event(
                                &st_events,
                                &st_rt,
                                cur_state,
                                Some(stage),
                                None,
                                None,
                                None,
                            );
                        }
                    });

                    let request_prompt: PromptRequester = if use_non_interactive {
                        make_non_interactive_prompt_requester()
                    } else {
                        let pm_map = Arc::clone(&pending_prompts);
                        let pm_tx = prompts_tx.clone();
                        let sid_pm = session_id.clone();
                        Arc::new(
                            move |prompt_req: AuthPromptRequest,
                                  responder: oneshot::Sender<AuthPromptResponse>| {
                                pm_map.lock().unwrap().insert(
                                    prompt_req.request_id.clone(),
                                    (sid_pm.clone(), responder),
                                );
                                let _ = pm_tx.send(prompt_req);
                                Ok(())
                            },
                        )
                    };

                    let ctx = Arc::new(SshConnectContext {
                        session_id: session_id.clone(),
                        store: Arc::clone(&store),
                        request_prompt,
                        emit_log: emit_log.clone(),
                        emit_stage,
                        cancel: Arc::clone(&cancel),
                    });

                    match open_ssh_shell_connection_with_pool(
                        ctx,
                        target,
                        cols,
                        rows,
                        Some(&ssh_pool),
                    )
                    .await
                    {
                        Ok(connected) => {
                            let active_lease = connected.pool_lease.clone();
                            if is_superseded()
                                || rt.info.lock().unwrap().state == SessionState::Closed
                            {
                                if let Some(l) = active_lease {
                                    l.release_now();
                                } else {
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(500),
                                        connected.handle.disconnect(
                                            russh::Disconnect::ByApplication,
                                            "superseded",
                                            "en",
                                        ),
                                    )
                                    .await;
                                }
                                return;
                            }
                            attempt = 0;
                            use_non_interactive = false;
                            let handle = connected.handle;
                            let is_tmux_attached = connected.tmux_binding.is_some();
                            if let SessionTransport::Ssh {
                                ssh_handle,
                                connected_identity_hash,
                                chain_guard,
                                pool_lease,
                                request,
                                ..
                            } = &rt.transport
                            {
                                *ssh_handle.lock().unwrap() = Some(Arc::clone(&handle));
                                *connected_identity_hash.lock().unwrap() =
                                    connected.target.connection_identity_hash.clone();
                                *chain_guard.lock().unwrap() = connected.chain_guard.clone();
                                *pool_lease.lock().unwrap() = active_lease.clone();
                                bind_new_ssh_conn_epoch(&rt);
                                // Freeze verified tmux identity onto `request` for future reconnects,
                                // switch intent to AutoReconnect, and disable `create_if_missing` (CR P1-05).
                                if let Some(ref binding) = connected.tmux_binding
                                    && let Some(ref mut ta) = request.lock().unwrap().tmux_attach
                                {
                                    ta.session_name = binding.session_name.clone();
                                    if binding.session_id.is_some() {
                                        ta.session_id = binding.session_id.clone();
                                    }
                                    if binding.socket_name.is_some() {
                                        ta.socket_name = binding.socket_name.clone();
                                    }
                                    if binding.identity.is_some() {
                                        ta.expected_identity = binding.identity.clone();
                                    }
                                    ta.create_if_missing = false;
                                    ta.intent = crate::tmux::TmuxAttachIntent::AutoReconnect;
                                }
                            }

                            // Determine remote shell integration plan (exec-probe-first, §6.5).
                            // Always skipped when attached to remote tmux (v0.6.0 P1-2).
                            let mut pending_bootstrap: Option<(String, String)> = None;
                            let mut init_si_status = ShellIntegrationStatus::Disabled;
                            if !is_tmux_attached && connected.target.enable_shell_integration {
                                if let Some(ref sh) = connected.probed_remote_shell {
                                    if let Some(oneliner) = remote_bootstrap_oneliner(sh) {
                                        pending_bootstrap = Some((sh.clone(), oneliner));
                                        init_si_status = ShellIntegrationStatus::Injecting;
                                    } else {
                                        init_si_status = ShellIntegrationStatus::Unsupported;
                                    }
                                } else {
                                    init_si_status = ShellIntegrationStatus::Unsupported;
                                }
                            }

                            {
                                let mut tracker = lock_osc_tracker(&rt);
                                tracker.status = init_si_status;
                                if let Some(ref sh) = connected.probed_remote_shell {
                                    tracker.current_shell = Some(sh.clone());
                                }
                            }

                            {
                                let mut info = rt.info.lock().unwrap();
                                info.title = connected.target.label.clone();
                                info.shell = format!(
                                    "{}:{}",
                                    connected.target.address, connected.target.port
                                );
                                info.negotiated_kex = connected.negotiated_kex.clone();
                                info.reconnect_attempt = 0;
                                info.shell_integration_status = init_si_status;
                                info.error = None;
                                info.error_payload = None;
                                if let Some(ref binding) = connected.tmux_binding {
                                    info.tmux_binding = Some(binding.clone());
                                }
                            }
                            if !connected.early_output.is_empty() {
                                push_batched_output(&rt, &shell_events_tx, &connected.early_output)
                                    .await;
                            }
                            emit_state_event(
                                &events_tx,
                                &rt,
                                SessionState::Running,
                                Some(ConnectionStage::Connected),
                                None,
                                None,
                                None,
                            );

                            // If initial `AttachOrCreate` created a fresh tmux session without a
                            // prior identity snapshot, capture and freeze its identity right after
                            // startup so later sleep/disconnect recovery can verify it strictly.
                            if let Some(ref binding) = connected.tmux_binding
                                && binding.identity.is_none()
                                && let Some(ref frozen_conn_hash) =
                                    connected.target.connection_identity_hash
                            {
                                let probe_handle = Arc::clone(&handle);
                                let probe_rt = Arc::clone(&rt);
                                let probe_events = events_tx.clone();
                                let probe_conn_hash = frozen_conn_hash.clone();
                                let probe_name = binding.session_name.clone();
                                let probe_sock = binding.socket_name.clone();
                                let probe_bin = connected
                                    .target
                                    .host_tmux_config
                                    .as_ref()
                                    .and_then(|c| c.binary_path.clone());
                                tokio::spawn(async move {
                                    tokio::time::sleep(Duration::from_millis(250)).await;
                                    if probe_handle.is_closed() {
                                        return;
                                    }
                                    if let crate::tmux::TmuxIdentityProbeResult::Found {
                                        identity,
                                        version,
                                        version_raw,
                                        ..
                                    } = crate::tmux::probe_tmux_by_name_on_handle(
                                        &probe_handle,
                                        probe_bin.as_deref(),
                                        probe_sock.as_deref(),
                                        &probe_name,
                                        &probe_conn_hash,
                                        crate::tmux::DEFAULT_TMUX_IDENTITY_PROBE_TIMEOUT,
                                    )
                                    .await
                                    {
                                        {
                                            let mut info = probe_rt.info.lock().unwrap();
                                            if let Some(ref mut b) = info.tmux_binding {
                                                b.session_id = Some(identity.session_id.clone());
                                                b.session_name = identity.session_name.clone();
                                                b.identity = Some(identity.clone());
                                                if version_raw.is_some() {
                                                    b.tmux_version = version_raw;
                                                }
                                            }
                                        }
                                        if let SessionTransport::Ssh { request, .. } =
                                            &probe_rt.transport
                                            && let Some(ref mut ta) =
                                                request.lock().unwrap().tmux_attach
                                        {
                                            ta.session_id = Some(identity.session_id.clone());
                                            ta.session_name = identity.session_name.clone();
                                            ta.expected_identity = Some(identity);
                                            ta.tmux_version = version;
                                            ta.create_if_missing = false;
                                            ta.intent =
                                                crate::tmux::TmuxAttachIntent::AutoReconnect;
                                        }
                                        let cur_state = probe_rt.info.lock().unwrap().state;
                                        if cur_state == SessionState::Running {
                                            emit_state_event(
                                                &probe_events,
                                                &probe_rt,
                                                SessionState::Running,
                                                Some(ConnectionStage::Connected),
                                                None,
                                                None,
                                                None,
                                            );
                                        }
                                    }
                                });
                            }

                            if !is_tmux_attached
                                && init_si_status == ShellIntegrationStatus::Unsupported
                            {
                                emit_shell_event(
                                    &shell_events_tx,
                                    &rt,
                                    ShellEvent::IntegrationStatus {
                                        status: ShellIntegrationStatus::Unsupported,
                                        shell: connected.probed_remote_shell.clone(),
                                        hint: Some(
                                            "Remote exec probe unavailable or unsupported shell (e.g. bastion/restricted host); injected 0 bytes."
                                                .into(),
                                        ),
                                    },
                                );
                            }

                            let mut pending_startup_snippet: Option<String> = if is_tmux_attached {
                                None
                            } else {
                                connected
                                    .target
                                    .startup_snippet_id
                                    .as_deref()
                                    .and_then(|sid| store.get_snippet(sid).ok().flatten())
                                    .map(|s| s.script)
                            };

                            if pending_startup_snippet.is_some()
                                && let Some(ref hid) = connected.target.host_id
                                && let Ok(gov) = store.resolve_host_governance(hid)
                                && gov.protection_mode.is_protected()
                            {
                                pending_startup_snippet = None;
                                emit_log(ConnectionLogEntry {
                                    ts: now_iso_utc(),
                                    stage: ConnectionStage::Connected,
                                    level: "warn".into(),
                                    message: format!(
                                        "Startup snippet automatically skipped because host protection mode is '{}'",
                                        gov.protection_mode.as_str()
                                    ),
                                });
                            }

                            let connected_at = tokio::time::Instant::now();
                            let max_bootstrap_wait = connected_at + Duration::from_millis(5000);
                            let mut bootstrap_inject_at: Option<tokio::time::Instant> =
                                pending_bootstrap.as_ref().map(|_| max_bootstrap_wait);
                            let mut bootstrap_verify_deadline: Option<tokio::time::Instant> = None;
                            let mut bootstrap_shell_name: Option<String> = None;
                            let mut startup_snippet_at: Option<tokio::time::Instant> =
                                if pending_startup_snippet.is_some() && pending_bootstrap.is_none()
                                {
                                    Some(connected_at + Duration::from_millis(900))
                                } else {
                                    None
                                };
                            let mut init_probe_buf: Vec<u8> = Vec::with_capacity(4096);
                            let mut init_probe_tail: Vec<u8> = Vec::with_capacity(32);
                            let mut saw_bracketed_paste = false;
                            let mut suppress_bootstrap_echo = false;
                            let mut suppress_bootstrap_deadline: Option<tokio::time::Instant> =
                                None;
                            let mut suppress_bootstrap_buf: Vec<u8> = Vec::new();
                            let mut suppress_bootstrap_tail: Vec<u8> = Vec::with_capacity(32);
                            let mut suppress_bootstrap_overflowed = false;

                            let detach_request = match &rt.transport {
                                SessionTransport::Ssh { detach_request, .. } => {
                                    Arc::clone(detach_request)
                                }
                                _ => Arc::new(Notify::new()),
                            };
                            let (mut ch_read, ch_write) = connected.channel.split();
                            let ch_write = Arc::new(ch_write);
                            let (ssh_write_tx, mut ssh_write_rx) =
                                mpsc::unbounded_channel::<Vec<u8>>();
                            let (ssh_write_err_tx, mut ssh_write_err_rx) = oneshot::channel::<()>();
                            let writer_ch = Arc::clone(&ch_write);
                            let writer_rt = Arc::clone(&rt);
                            let ssh_writer_task = tokio::spawn(async move {
                                while let Some(in_bytes) = ssh_write_rx.recv().await {
                                    let len = in_bytes.len();
                                    let mut offset = 0;
                                    let mut write_err = false;
                                    while offset < len {
                                        let end = (offset + INPUT_WRITE_CHUNK_BYTES).min(len);
                                        if writer_ch.data(&in_bytes[offset..end]).await.is_err() {
                                            write_err = true;
                                            break;
                                        }
                                        offset = end;
                                    }
                                    writer_rt
                                        .input_queued_bytes
                                        .fetch_sub(len, Ordering::AcqRel);
                                    writer_rt
                                        .metrics
                                        .bytes_in
                                        .fetch_add(len as u64, Ordering::Relaxed);
                                    if write_err {
                                        let _ = ssh_write_err_tx.send(());
                                        break;
                                    }
                                }
                            });

                            let mut remote_exit_code: Option<i32> = None;
                            let mut remote_exit_signal: Option<String> = None;
                            let mut saw_eof = false;
                            let mut eof_grace_deadline: Option<tokio::time::Instant> = None;
                            let mut unexpected_drop = false;
                            let mut backpressured = false;
                            let mut out_coalescer = SshOutputCoalescer::new();

                            loop {
                                let is_attached = rt.attached_flag.load(Ordering::Acquire);
                                let inflight = rt.inflight_bytes.load(Ordering::Acquire);
                                if !backpressured {
                                    if is_attached && inflight >= BACKPRESSURE_HIGH_WATER {
                                        backpressured = true;
                                        rt.metrics
                                            .backpressure_pauses
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                } else if !is_attached || inflight <= BACKPRESSURE_LOW_WATER {
                                    backpressured = false;
                                }

                                let ack_fut = rt.ack_notify.notified();
                                tokio::pin!(ack_fut);
                                if backpressured {
                                    // Register notification waiter before re-checking watermarks
                                    // so an intervening ack/detach can never miss a wakeup.
                                    ack_fut.as_mut().enable();
                                    if !rt.attached_flag.load(Ordering::Acquire)
                                        || rt.inflight_bytes.load(Ordering::Acquire)
                                            <= BACKPRESSURE_LOW_WATER
                                    {
                                        backpressured = false;
                                    }
                                }

                                let next_timer = [
                                    bootstrap_inject_at,
                                    suppress_bootstrap_deadline,
                                    bootstrap_verify_deadline,
                                    startup_snippet_at,
                                    eof_grace_deadline,
                                    out_coalescer.deadline(),
                                ]
                                .into_iter()
                                .flatten()
                                .min();

                                tokio::select! {
                                    _ = detach_request.notified(), if is_tmux_attached => {
                                        // Graceful local detach: close ONLY the PTY channel so remote tmux
                                        // keeps running, allow brief SIGHUP propagation (e.g. destroy-unattached),
                                        // then proceed to pre-disconnect liveness probe!
                                        let _ = tokio::time::timeout(Duration::from_millis(500), ch_write.close()).await;
                                        tokio::time::sleep(Duration::from_millis(80)).await;
                                        break;
                                    }
                                    _ = rt.shutdown.notified() => {
                                        ssh_writer_task.abort();
                                        let mut taken_lease = None;
                                        if !is_superseded()
                                            && let SessionTransport::Ssh {
                                                ssh_handle,
                                                chain_guard,
                                                pool_lease,
                                                ..
                                            } = &rt.transport
                                        {
                                            *ssh_handle.lock().unwrap() = None;
                                            taken_lease = pool_lease.lock().unwrap().take();
                                            if taken_lease.is_some() {
                                                *chain_guard.lock().unwrap() = None;
                                            } else if let Some(cg) = chain_guard.lock().unwrap().take() {
                                                cg.teardown_now();
                                            }
                                            invalidate_ssh_conn_epoch_and_aux_sftp(&rt);
                                        }
                                        let _ = tokio::time::timeout(Duration::from_millis(500), ch_write.close()).await;
                                        if let Some(l) = taken_lease.or_else(|| active_lease.clone()) {
                                            l.release_now();
                                        } else {
                                            let _ = tokio::time::timeout(
                                                Duration::from_millis(500),
                                                handle.disconnect(russh::Disconnect::ByApplication, "closed by user", "en"),
                                            ).await;
                                        }
                                        return;
                                    }
                                    _ = cancel.notified() => {
                                        ssh_writer_task.abort();
                                        // Superseded by reconnect or zombie force-disconnect: do not mutate newer generation's handle or emit Exited.
                                        let _ = tokio::time::timeout(Duration::from_millis(500), ch_write.close()).await;
                                        if let Some(ref l) = active_lease {
                                            l.release_now();
                                        } else {
                                            let _ = tokio::time::timeout(
                                                Duration::from_millis(500),
                                                handle.disconnect(russh::Disconnect::ByApplication, "superseded by reconnect", "en"),
                                            ).await;
                                        }
                                        return;
                                    }
                                    Ok(()) = &mut ssh_write_err_rx => {
                                        unexpected_drop = true;
                                        break;
                                    }
                                    _ = &mut ack_fut, if backpressured => {
                                        if !rt.attached_flag.load(Ordering::Acquire)
                                            || rt.inflight_bytes.load(Ordering::Acquire)
                                                <= BACKPRESSURE_LOW_WATER
                                        {
                                            backpressured = false;
                                        }
                                    }
                                    _ = async {
                                        if let Some(deadline) = next_timer {
                                            tokio::time::sleep_until(deadline).await;
                                        } else {
                                            std::future::pending::<()>().await;
                                        }
                                    } => {
                                        let now = tokio::time::Instant::now();
                                        out_coalescer
                                            .flush_if_due(&rt, &shell_events_tx, now)
                                            .await;
                                        if bootstrap_inject_at.is_some_and(|t| now >= t) {
                                            bootstrap_inject_at = None;
                                            if let Some((sh, payload)) = pending_bootstrap.take() {
                                                let already_active =
                                                    lock_osc_tracker(&rt).is_active();
                                                if already_active {
                                                    if pending_startup_snippet.is_some() {
                                                        startup_snippet_at = Some(
                                                            tokio::time::Instant::now()
                                                                + Duration::from_millis(120),
                                                        );
                                                    }
                                                } else if !saw_bracketed_paste
                                                    && !remote_bootstrap_prompt_ready(&init_probe_buf)
                                                {
                                                    lock_osc_tracker(&rt).status =
                                                        ShellIntegrationStatus::Unsupported;
                                                    rt.info.lock().unwrap().shell_integration_status =
                                                        ShellIntegrationStatus::Unsupported;
                                                    emit_shell_event(
                                                        &shell_events_tx,
                                                        &rt,
                                                        ShellEvent::IntegrationStatus {
                                                            status: ShellIntegrationStatus::Unsupported,
                                                            shell: Some(sh.clone()),
                                                            hint: Some(
                                                                "Remote shell prompt did not settle within 5s; skipped shell integration injection to avoid echoing bootstrap into startup output."
                                                                    .into(),
                                                            ),
                                                        },
                                                    );
                                                    emit_log(ConnectionLogEntry {
                                                        ts: now_iso_utc(),
                                                        stage: ConnectionStage::Connected,
                                                        level: "info".into(),
                                                        message: format!(
                                                            "Skipped remote shell integration injection ({sh}): prompt not ready within 5s"
                                                        ),
                                                    });
                                                } else {
                                                    bootstrap_shell_name = Some(sh.clone());
                                                    suppress_bootstrap_echo = true;
                                                    suppress_bootstrap_buf.clear();
                                                    suppress_bootstrap_tail.clear();
                                                    suppress_bootstrap_overflowed = false;
                                                    suppress_bootstrap_deadline = Some(
                                                        tokio::time::Instant::now()
                                                            + Duration::from_millis(2500),
                                                    );
                                                    if saw_bracketed_paste {
                                                        let mut wrapped =
                                                            Vec::with_capacity(payload.len() + 12);
                                                        wrapped.extend_from_slice(b"\x1b[200~");
                                                        wrapped.extend_from_slice(payload.as_bytes());
                                                        wrapped.extend_from_slice(b"\x1b[201~");
                                                        let _ = ch_write.data(&wrapped[..]).await;
                                                        tokio::time::sleep(Duration::from_millis(50))
                                                            .await;
                                                        let _ = ch_write.data(&b"\r"[..]).await;
                                                    } else {
                                                        let line = format!("{payload}\n");
                                                        let _ = ch_write.data(line.as_bytes()).await;
                                                    }
                                                    emit_log(ConnectionLogEntry {
                                                        ts: now_iso_utc(),
                                                        stage: ConnectionStage::Connected,
                                                        level: "info".into(),
                                                        message: format!(
                                                            "Injected remote shell integration ({sh}, {}B, bracketed_paste={saw_bracketed_paste})",
                                                            payload.len()
                                                        ),
                                                    });
                                                    bootstrap_verify_deadline = Some(
                                                        tokio::time::Instant::now()
                                                            + Duration::from_secs(4),
                                                    );
                                                    if pending_startup_snippet.is_some() {
                                                        startup_snippet_at = Some(
                                                            tokio::time::Instant::now()
                                                                + Duration::from_millis(450),
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                        if suppress_bootstrap_deadline.is_some_and(|t| now >= t) {
                                            suppress_bootstrap_deadline = None;
                                            if suppress_bootstrap_echo {
                                                suppress_bootstrap_echo = false;
                                                let buffered =
                                                    std::mem::take(&mut suppress_bootstrap_buf);
                                                suppress_bootstrap_tail.clear();
                                                let overflowed = suppress_bootstrap_overflowed;
                                                suppress_bootstrap_overflowed = false;
                                                if !buffered.is_empty() {
                                                    ingest_osc_only(&rt, &shell_events_tx, &buffered).await;
                                                }
                                                if !buffered.is_empty()
                                                    && !overflowed
                                                    && !looks_like_bootstrap_echo(&buffered)
                                                {
                                                    out_coalescer
                                                        .push_now(
                                                            &rt,
                                                            &shell_events_tx,
                                                            &buffered,
                                                        )
                                                        .await;
                                                }
                                            }
                                        }
                                        if bootstrap_verify_deadline.is_some_and(|t| now >= t) {
                                            bootstrap_verify_deadline = None;
                                            let is_active = lock_osc_tracker(&rt).is_active();
                                            if !is_active {
                                                lock_osc_tracker(&rt).status =
                                                    ShellIntegrationStatus::Unsupported;
                                                rt.info.lock().unwrap().shell_integration_status =
                                                    ShellIntegrationStatus::Unsupported;
                                                emit_shell_event(
                                                    &shell_events_tx,
                                                    &rt,
                                                    ShellEvent::IntegrationStatus {
                                                        status: ShellIntegrationStatus::Unsupported,
                                                        shell: bootstrap_shell_name.clone(),
                                                        hint: Some(
                                                            "Remote shell did not confirm OSC 133 within 3s; continuing in standard terminal mode."
                                                                .into(),
                                                        ),
                                                    },
                                                );
                                            }
                                        }
                                        if eof_grace_deadline.is_some_and(|t| now >= t) {
                                            break;
                                        }
                                        if startup_snippet_at.is_some_and(|t| now >= t) {
                                            startup_snippet_at = None;
                                            if let Some(script) = pending_startup_snippet.take() {
                                                let blocked_now = connected
                                                    .target
                                                    .host_id
                                                    .as_deref()
                                                    .and_then(|hid| store.resolve_host_governance(hid).ok())
                                                    .is_some_and(|g| g.protection_mode.is_protected());
                                                if blocked_now {
                                                    emit_log(ConnectionLogEntry {
                                                        ts: now_iso_utc(),
                                                        stage: ConnectionStage::Connected,
                                                        level: "warn".into(),
                                                        message: "Startup snippet automatically skipped due to active host protection mode".into(),
                                                    });
                                                } else {
                                                    let mut to_send = script;
                                                    if !to_send.ends_with('\n') {
                                                        to_send.push('\n');
                                                    }
                                                    let _ = ch_write.data(to_send.as_bytes()).await;
                                                }
                                            }
                                        }
                                    }
                                    Some(in_bytes) = input_rx.recv() => {
                                        if !in_bytes.is_empty() && pending_bootstrap.is_some() {
                                            // User started typing before bootstrap injected: abort injection so
                                            // we never splice `eval ...` into the user's command line.
                                            let cancelled_shell =
                                                pending_bootstrap.take().map(|(sh, _)| sh);
                                            bootstrap_inject_at = None;
                                            if !lock_osc_tracker(&rt).is_active() {
                                                lock_osc_tracker(&rt).status =
                                                    ShellIntegrationStatus::Unsupported;
                                                rt.info.lock().unwrap().shell_integration_status =
                                                    ShellIntegrationStatus::Unsupported;
                                                emit_shell_event(
                                                    &shell_events_tx,
                                                    &rt,
                                                    ShellEvent::IntegrationStatus {
                                                        status: ShellIntegrationStatus::Unsupported,
                                                        shell: cancelled_shell,
                                                        hint: Some(
                                                            "Skipped remote shell integration injection because user input started before prompt settled."
                                                                .into(),
                                                        ),
                                                    },
                                                );
                                            }
                                        }
                                        // Hand off to decoupled SSH writer task so large pastes never
                                        // stall channel reads or control signals.
                                        if ssh_write_tx.send(in_bytes).is_err() {
                                            unexpected_drop = true;
                                            break;
                                        }
                                    }
                                    Some((new_cols, new_rows)) = resize_rx.recv() => {
                                        let _ = ch_write.window_change(new_cols as u32, new_rows as u32, 0, 0).await;
                                    }
                                    msg = ch_read.wait(), if !backpressured => {
                                        match msg {
                                            Some(ChannelMsg::Data { data }) => {
                                                let bytes = data.as_ref();
                                                if pending_bootstrap.is_some() {
                                                    let mut scan = Vec::with_capacity(
                                                        init_probe_tail.len() + bytes.len(),
                                                    );
                                                    scan.extend_from_slice(&init_probe_tail);
                                                    scan.extend_from_slice(bytes);
                                                    if scan.windows(8).any(|w| w == b"\x1b[?2004h") {
                                                        saw_bracketed_paste = true;
                                                    }
                                                    init_probe_tail.clear();
                                                    let tail_keep = scan.len().min(16);
                                                    init_probe_tail.extend_from_slice(
                                                        &scan[scan.len() - tail_keep..],
                                                    );
                                                    const MAX_INIT_PROBE: usize = 32 * 1024;
                                                    if init_probe_buf.len() < MAX_INIT_PROBE {
                                                        let take = (MAX_INIT_PROBE
                                                            - init_probe_buf.len())
                                                            .min(bytes.len());
                                                        init_probe_buf
                                                            .extend_from_slice(&bytes[..take]);
                                                    } else if bytes.len() <= MAX_INIT_PROBE {
                                                        let drop_n = bytes.len();
                                                        init_probe_buf.drain(..drop_n);
                                                        init_probe_buf.extend_from_slice(bytes);
                                                    } else {
                                                        init_probe_buf.clear();
                                                        init_probe_buf.extend_from_slice(
                                                            &bytes[bytes.len() - MAX_INIT_PROBE..],
                                                        );
                                                    }
                                                    if saw_bracketed_paste
                                                        || remote_bootstrap_prompt_ready(
                                                            &init_probe_buf,
                                                        )
                                                    {
                                                        let settle_ms = if saw_bracketed_paste {
                                                            120
                                                        } else {
                                                            220
                                                        };
                                                        let idle_target = (tokio::time::Instant::now()
                                                            + Duration::from_millis(settle_ms))
                                                            .min(max_bootstrap_wait);
                                                        bootstrap_inject_at = Some(idle_target);
                                                    }
                                                } else if pending_startup_snippet.is_some()
                                                    && startup_snippet_at.is_some()
                                                    && bootstrap_verify_deadline.is_none()
                                                {
                                                    let quick = (tokio::time::Instant::now()
                                                        + Duration::from_millis(180))
                                                        .min(connected_at + Duration::from_millis(900));
                                                    startup_snippet_at = Some(quick);
                                                }

                                                if suppress_bootstrap_echo {
                                                    const MAX_SUPPRESS_BUF: usize = 128 * 1024;
                                                    let sentinel_after = if !suppress_bootstrap_overflowed
                                                        && suppress_bootstrap_buf.len() + bytes.len()
                                                            <= MAX_SUPPRESS_BUF
                                                    {
                                                        suppress_bootstrap_buf
                                                            .extend_from_slice(bytes);
                                                        find_bootstrap_osc_sentinel(
                                                            &suppress_bootstrap_buf,
                                                        )
                                                        .map(|end_pos| {
                                                            let prefix = suppress_bootstrap_buf
                                                                [..end_pos]
                                                                .to_vec();
                                                            let rest = suppress_bootstrap_buf
                                                                [end_pos..]
                                                                .to_vec();
                                                            (prefix, rest)
                                                        })
                                                    } else {
                                                        if !suppress_bootstrap_overflowed {
                                                            let room = MAX_SUPPRESS_BUF
                                                                .saturating_sub(
                                                                    suppress_bootstrap_buf.len(),
                                                                );
                                                            if room > 0 {
                                                                suppress_bootstrap_buf
                                                                    .extend_from_slice(
                                                                        &bytes[..room.min(bytes.len())],
                                                                    );
                                                            }
                                                            suppress_bootstrap_overflowed = true;
                                                        }
                                                        let mut window = Vec::with_capacity(
                                                            suppress_bootstrap_tail.len()
                                                                + bytes.len(),
                                                        );
                                                        window.extend_from_slice(
                                                            &suppress_bootstrap_tail,
                                                        );
                                                        window.extend_from_slice(bytes);
                                                        let found =
                                                            find_bootstrap_osc_sentinel(&window).map(
                                                                |end_pos| {
                                                                    let mut prefix =
                                                                        std::mem::take(
                                                                            &mut suppress_bootstrap_buf,
                                                                        );
                                                                    prefix.extend_from_slice(
                                                                        &window[..end_pos],
                                                                    );
                                                                    let rest =
                                                                        window[end_pos..].to_vec();
                                                                    (prefix, rest)
                                                                },
                                                            );
                                                        suppress_bootstrap_tail.clear();
                                                        let keep = window.len().min(16);
                                                        suppress_bootstrap_tail.extend_from_slice(
                                                            &window[window.len() - keep..],
                                                        );
                                                        found
                                                    };

                                                    if let Some((prefix, rest)) = sentinel_after {
                                                        ingest_osc_only(
                                                            &rt,
                                                            &shell_events_tx,
                                                            &prefix,
                                                        ).await;
                                                        let mut clean =
                                                            Vec::with_capacity(5 + rest.len());
                                                        // Overwrite the initial pre-bootstrap prompt cleanly in place
                                                        clean.extend_from_slice(b"\r\x1b[2K");
                                                        clean.extend_from_slice(&rest);
                                                        suppress_bootstrap_echo = false;
                                                        suppress_bootstrap_deadline = None;
                                                        suppress_bootstrap_buf.clear();
                                                        suppress_bootstrap_tail.clear();
                                                        suppress_bootstrap_overflowed = false;
                                                        out_coalescer
                                                            .push_now(&rt, &shell_events_tx, &clean)
                                                            .await;
                                                    } else if !suppress_bootstrap_overflowed {
                                                        suppress_bootstrap_tail.clear();
                                                        let keep = suppress_bootstrap_buf
                                                            .len()
                                                            .min(16);
                                                        suppress_bootstrap_tail.extend_from_slice(
                                                            &suppress_bootstrap_buf
                                                                [suppress_bootstrap_buf.len()
                                                                    - keep..],
                                                        );
                                                    }
                                                } else if pending_bootstrap.is_none()
                                                    && bootstrap_verify_deadline.is_none()
                                                {
                                                    // Steady state: batch bursts into ~8ms frames
                                                    // (first packet after idle still goes out immediately).
                                                    out_coalescer
                                                        .push(&rt, &shell_events_tx, bytes)
                                                        .await;
                                                } else {
                                                    // Bootstrap / OSC 133 verification phase: deliver unbatched so the
                                                    // tracker checks below observe these bytes immediately.
                                                    out_coalescer
                                                        .push_now(&rt, &shell_events_tx, bytes)
                                                        .await;
                                                    if pending_bootstrap.is_some()
                                                        && lock_osc_tracker(&rt).is_active()
                                                    {
                                                        // Remote shell already has OSC 133 active natively; skip injection.
                                                        pending_bootstrap = None;
                                                        bootstrap_inject_at = None;
                                                        if pending_startup_snippet.is_some() {
                                                            startup_snippet_at = Some(
                                                                tokio::time::Instant::now()
                                                                    + Duration::from_millis(120),
                                                            );
                                                        }
                                                    }
                                                }

                                                if bootstrap_verify_deadline.is_some()
                                                    && lock_osc_tracker(&rt).is_active()
                                                {
                                                    bootstrap_verify_deadline = None;
                                                    if pending_startup_snippet.is_some() {
                                                        startup_snippet_at = Some(
                                                            tokio::time::Instant::now()
                                                                + Duration::from_millis(120),
                                                        );
                                                    }
                                                }
                                            }
                                            Some(ChannelMsg::ExtendedData { data, .. }) => {
                                                // Same coalescer as stdout so stdout/stderr ordering is preserved.
                                                if pending_bootstrap.is_none()
                                                    && !suppress_bootstrap_echo
                                                    && bootstrap_verify_deadline.is_none()
                                                {
                                                    out_coalescer
                                                        .push(&rt, &shell_events_tx, data.as_ref())
                                                        .await;
                                                } else {
                                                    out_coalescer
                                                        .push_now(&rt, &shell_events_tx, data.as_ref())
                                                        .await;
                                                }
                                            }
                                            Some(ChannelMsg::ExitStatus { exit_status }) => {
                                                remote_exit_code = Some(exit_status as i32);
                                                if saw_eof {
                                                    // Shorten remaining EOF grace now that ExitStatus arrived
                                                    eof_grace_deadline = Some(
                                                        tokio::time::Instant::now()
                                                            + Duration::from_millis(120),
                                                    );
                                                }
                                            }
                                            Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                                                remote_exit_signal = Some(format!("{signal_name:?}"));
                                                if saw_eof {
                                                    eof_grace_deadline = Some(
                                                        tokio::time::Instant::now()
                                                            + Duration::from_millis(120),
                                                    );
                                                }
                                            }
                                            Some(ChannelMsg::Eof) => {
                                                // RFC 4254 §5.3: EOF does NOT close the channel; keep
                                                // draining briefly for ExitStatus / ExitSignal / Close (P1-3).
                                                saw_eof = true;
                                                if eof_grace_deadline.is_none() {
                                                    eof_grace_deadline = Some(
                                                        tokio::time::Instant::now()
                                                            + Duration::from_secs(2),
                                                    );
                                                }
                                            }
                                            Some(ChannelMsg::Close) => {
                                                break;
                                            }
                                            None => {
                                                if remote_exit_code.is_none()
                                                    && remote_exit_signal.is_none()
                                                {
                                                    unexpected_drop = true;
                                                }
                                                break;
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }

                            drop(ssh_write_tx);
                            ssh_writer_task.abort();

                            if is_superseded() {
                                if let Some(ref l) = active_lease {
                                    l.release_now();
                                } else {
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(500),
                                        handle.disconnect(
                                            russh::Disconnect::ByApplication,
                                            "superseded",
                                            "en",
                                        ),
                                    )
                                    .await;
                                }
                                return;
                            }

                            // Deliver the tail of any coalesced output before teardown / reset sequence.
                            out_coalescer.flush(&rt, &shell_events_tx).await;

                            let mut deferred_chain_guard = None;
                            let mut deferred_pool_lease = None;
                            if let SessionTransport::Ssh {
                                ssh_handle,
                                connected_identity_hash,
                                chain_guard,
                                pool_lease,
                                ..
                            } = &rt.transport
                            {
                                *ssh_handle.lock().unwrap() = None;
                                *connected_identity_hash.lock().unwrap() = None;
                                deferred_pool_lease = pool_lease.lock().unwrap().take();
                                if deferred_pool_lease.is_some() {
                                    *chain_guard.lock().unwrap() = None;
                                } else {
                                    // Detach guard now so external callers cannot reuse it, but defer
                                    // tearing down jump tunnels until after pre-disconnect tmux liveness
                                    // probing finishes (otherwise the probe on `handle` always fails).
                                    deferred_chain_guard = chain_guard.lock().unwrap().take();
                                }
                                invalidate_ssh_conn_epoch_and_aux_sftp(&rt);
                            }

                            // Pre-disconnect remote tmux liveness check (v0.6.0 Rev.2 P1-3):
                            // Never claim "still running" from exit_code == 0 alone; reuse the
                            // still-open SSH handle for a bounded 2s probe before disconnecting!
                            if is_tmux_attached
                                && !unexpected_drop
                                && !is_superseded()
                                && rt.info.lock().unwrap().state != SessionState::Closed
                            {
                                let current_binding = rt.info.lock().unwrap().tmux_binding.clone();
                                if let Some(mut binding) = current_binding {
                                    let conn_hash = connected
                                        .target
                                        .connection_identity_hash
                                        .clone()
                                        .unwrap_or_default();
                                    let eff_bin = connected
                                        .target
                                        .host_tmux_config
                                        .as_ref()
                                        .and_then(|c| c.binary_path.as_deref());
                                    let probe_res = if handle.is_closed() {
                                        crate::tmux::TmuxIdentityProbeResult::Unknown(
                                            "SSH transport already closed by peer".into(),
                                        )
                                    } else if let Some(ref sid) = binding.session_id {
                                        crate::tmux::probe_tmux_identity_on_handle(
                                            &handle,
                                            eff_bin,
                                            binding.socket_name.as_deref(),
                                            sid,
                                            &conn_hash,
                                            Duration::from_secs(2),
                                        )
                                        .await
                                    } else {
                                        crate::tmux::probe_tmux_by_name_on_handle(
                                            &handle,
                                            eff_bin,
                                            binding.socket_name.as_deref(),
                                            &binding.session_name,
                                            &conn_hash,
                                            Duration::from_secs(2),
                                        )
                                        .await
                                    };

                                    match probe_res {
                                        crate::tmux::TmuxIdentityProbeResult::Found {
                                            identity: live,
                                            ..
                                        } => {
                                            let identity_ok = match binding.identity.as_ref() {
                                                Some(exp)
                                                    if exp.identity_strength
                                                        == crate::tmux::TmuxIdentityStrength::Strong =>
                                                {
                                                    exp.matches_live(&live)
                                                }
                                                Some(exp) => {
                                                    exp.session_id == live.session_id
                                                        && exp.session_created == live.session_created
                                                }
                                                None => true,
                                            };
                                            if identity_ok {
                                                binding.post_exit_state =
                                                    crate::tmux::TmuxPostExitState::DetachedAlive;
                                                binding.post_exit_detail = Some(
                                                    "Verified remote tmux session is still running in background."
                                                        .into(),
                                                );
                                                binding.session_id = Some(live.session_id.clone());
                                                binding.session_name = live.session_name.clone();
                                                binding.identity = Some(live);
                                            } else {
                                                binding.post_exit_state =
                                                    crate::tmux::TmuxPostExitState::SessionEnded;
                                                binding.post_exit_detail = Some(
                                                    "Original remote tmux session ended (different session identity observed)."
                                                        .into(),
                                                );
                                            }
                                        }
                                        crate::tmux::TmuxIdentityProbeResult::NotFound => {
                                            binding.post_exit_state =
                                                crate::tmux::TmuxPostExitState::SessionEnded;
                                            binding.post_exit_detail = Some(
                                                "Remote tmux session ended (last window exited or destroy-unattached enabled)."
                                                    .into(),
                                            );
                                        }
                                        crate::tmux::TmuxIdentityProbeResult::NotInstalled => {
                                            binding.post_exit_state =
                                                crate::tmux::TmuxPostExitState::Unknown;
                                            binding.post_exit_detail = Some(
                                                "tmux binary was not found during post-exit verification."
                                                    .into(),
                                            );
                                        }
                                        crate::tmux::TmuxIdentityProbeResult::Unknown(reason) => {
                                            binding.post_exit_state =
                                                crate::tmux::TmuxPostExitState::Unknown;
                                            binding.post_exit_detail = Some(reason);
                                        }
                                    }
                                    rt.info.lock().unwrap().tmux_binding = Some(binding);
                                }
                            }

                            // Emit terminal state reset sequence on disconnect (§6.4)
                            push_batched_output(&rt, &shell_events_tx, DISCONNECT_RESET_SEQ).await;
                            let _ =
                                tokio::time::timeout(Duration::from_millis(500), ch_write.close())
                                    .await;
                            if let Some(l) =
                                deferred_pool_lease.take().or_else(|| active_lease.clone())
                            {
                                if unexpected_drop {
                                    l.invalidate_transport();
                                }
                                l.release_now();
                            } else {
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(800),
                                    handle.disconnect(
                                        russh::Disconnect::ByApplication,
                                        "session ended",
                                        "en",
                                    ),
                                )
                                .await;
                                if let Some(cg) = deferred_chain_guard.take() {
                                    cg.teardown_now();
                                }
                            }

                            if is_superseded()
                                || rt.info.lock().unwrap().state == SessionState::Closed
                            {
                                return;
                            }

                            if !unexpected_drop {
                                finalize_session_recorder(
                                    &rt,
                                    Some(&store),
                                    ssh_data_dir.as_ref(),
                                    remote_exit_code,
                                );
                                emit_log(ConnectionLogEntry {
                                    ts: now_iso_utc(),
                                    stage: ConnectionStage::Disconnected,
                                    level: "info".into(),
                                    message: format!(
                                        "Remote shell exited (code={})",
                                        remote_exit_code.unwrap_or(0)
                                    ),
                                });
                                emit_state_event(
                                    &events_tx,
                                    &rt,
                                    SessionState::Exited,
                                    Some(ConnectionStage::Disconnected),
                                    remote_exit_code,
                                    None,
                                    None,
                                );
                                return;
                            }

                            // Unexpected network drop -> check auto-reconnect policy (§6.3 + CR P1-05).
                            // Both legacy tmux (< 2.1, WeakLegacyTmux) and AttachOrCreate sessions
                            // whose identity was not yet frozen cannot prove session continuity across
                            // disconnects, so disable unattended auto-reconnect and ask user to re-pick.
                            let tmux_identity_state = rt
                                .info
                                .lock()
                                .unwrap()
                                .tmux_binding
                                .as_ref()
                                .map(|b| b.identity.as_ref().map(|i| i.identity_strength));
                            if is_tmux_attached
                                && !matches!(
                                    tmux_identity_state,
                                    Some(Some(crate::tmux::TmuxIdentityStrength::Strong))
                                )
                            {
                                let (code, msg) = if matches!(tmux_identity_state, Some(None)) {
                                    (
                                        "TMUX_AUTO_RECONNECT_REQUIRES_STRONG_IDENTITY",
                                        "Connection dropped before remote tmux session identity could be frozen; automatic reconnect is disabled to avoid attaching to a different session. Please re-select from the tmux drawer.",
                                    )
                                } else {
                                    (
                                        "TMUX_LEGACY_MANUAL_REATTACH_REQUIRED",
                                        "Connection dropped. Legacy remote tmux (< 2.1) lacks strong server identity; please re-select the session manually from the tmux drawer.",
                                    )
                                };
                                let legacy_err = FlipError::PolicyDenied {
                                    code: code.into(),
                                    stage: "tmux_reconnect".into(),
                                    message: msg.into(),
                                };
                                finalize_session_recorder(
                                    &rt,
                                    Some(&store),
                                    ssh_data_dir.as_ref(),
                                    None,
                                );
                                let payload = legacy_err.to_payload();
                                emit_log(ConnectionLogEntry {
                                    ts: now_iso_utc(),
                                    stage: ConnectionStage::Failed,
                                    level: "warn".into(),
                                    message: legacy_err.to_string(),
                                });
                                emit_state_event(
                                    &events_tx,
                                    &rt,
                                    SessionState::Failed,
                                    Some(ConnectionStage::Failed),
                                    None,
                                    Some(legacy_err.to_string()),
                                    Some(payload),
                                );
                                return;
                            }

                            let net_err = FlipError::SshNetwork {
                                stage: "connected".into(),
                                message: "SSH connection dropped unexpectedly".into(),
                            };
                            if !auto_reconnect || attempt >= MAX_AUTO_RECONNECT_ATTEMPTS {
                                finalize_session_recorder(
                                    &rt,
                                    Some(&store),
                                    ssh_data_dir.as_ref(),
                                    None,
                                );
                                let payload = net_err.to_payload();
                                emit_log(ConnectionLogEntry {
                                    ts: now_iso_utc(),
                                    stage: ConnectionStage::Failed,
                                    level: "error".into(),
                                    message: net_err.to_string(),
                                });
                                emit_state_event(
                                    &events_tx,
                                    &rt,
                                    SessionState::Failed,
                                    Some(ConnectionStage::Failed),
                                    None,
                                    Some(net_err.to_string()),
                                    Some(payload),
                                );
                                return;
                            }

                            attempt += 1;
                            let delay_ms = (base_delay_ms.saturating_mul(1u64 << (attempt - 1)))
                                .min(MAX_RECONNECT_BACKOFF_MS);
                            rt.info.lock().unwrap().reconnect_attempt = attempt;
                            emit_log(ConnectionLogEntry {
                                ts: now_iso_utc(),
                                stage: ConnectionStage::Reconnecting,
                                level: "warn".into(),
                                message: format!(
                                    "Connection dropped — reconnecting in {}ms (attempt {attempt}/{MAX_AUTO_RECONNECT_ATTEMPTS})",
                                    delay_ms
                                ),
                            });
                            emit_state_event(
                                &events_tx,
                                &rt,
                                SessionState::Starting,
                                Some(ConnectionStage::Reconnecting),
                                None,
                                None,
                                None,
                            );

                            tokio::select! {
                                _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                                _ = rt.shutdown.notified() => return,
                                _ = cancel.notified() => return,
                            }
                        }
                        Err(err) => {
                            if is_superseded()
                                || rt.info.lock().unwrap().state == SessionState::Closed
                            {
                                return;
                            }

                            // Auto-reconnect ONLY on `Network` errors when configured (§6.3),
                            // and for tmux tabs ONLY when a Strong identity is already frozen (CR P1-05)!
                            let tmux_allows_auto_retry = match &req.tmux_attach {
                                None => true,
                                Some(ta) => ta.expected_identity.as_ref().is_some_and(|exp| {
                                    exp.identity_strength
                                        == crate::tmux::TmuxIdentityStrength::Strong
                                }),
                            };
                            if auto_reconnect
                                && tmux_allows_auto_retry
                                && err.is_auto_reconnectable()
                                && attempt < MAX_AUTO_RECONNECT_ATTEMPTS
                            {
                                if let SessionTransport::Ssh { request, .. } = &rt.transport
                                    && let Some(ref mut ta) = request.lock().unwrap().tmux_attach
                                {
                                    ta.create_if_missing = false;
                                    ta.intent = crate::tmux::TmuxAttachIntent::AutoReconnect;
                                }
                                attempt += 1;
                                let delay_ms = (base_delay_ms
                                    .saturating_mul(1u64 << (attempt - 1)))
                                .min(MAX_RECONNECT_BACKOFF_MS);
                                rt.info.lock().unwrap().reconnect_attempt = attempt;
                                emit_log(ConnectionLogEntry {
                                    ts: now_iso_utc(),
                                    stage: ConnectionStage::Reconnecting,
                                    level: "warn".into(),
                                    message: format!(
                                        "{err} — retrying in {}ms (attempt {attempt}/{MAX_AUTO_RECONNECT_ATTEMPTS})",
                                        delay_ms
                                    ),
                                });
                                emit_state_event(
                                    &events_tx,
                                    &rt,
                                    SessionState::Starting,
                                    Some(ConnectionStage::Reconnecting),
                                    None,
                                    Some(err.to_string()),
                                    Some(err.to_payload()),
                                );
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => continue,
                                    _ = rt.shutdown.notified() => return,
                                    _ = cancel.notified() => return,
                                }
                            }

                            finalize_session_recorder(
                                &rt,
                                Some(&store),
                                ssh_data_dir.as_ref(),
                                None,
                            );
                            let payload = err.to_payload();
                            emit_log(ConnectionLogEntry {
                                ts: now_iso_utc(),
                                stage: ConnectionStage::Failed,
                                level: "error".into(),
                                message: err.to_string(),
                            });
                            emit_state_event(
                                &events_tx,
                                &rt,
                                SessionState::Failed,
                                Some(ConnectionStage::Failed),
                                None,
                                Some(err.to_string()),
                                Some(payload),
                            );
                            return;
                        }
                    }
                }
            });

            // Panic isolation supervisor (§7.2)
            if let Err(join_err) = worker.await
                && sup_rt.info.lock().unwrap().state != SessionState::Closed
            {
                finalize_session_recorder(&sup_rt, None, sup_data_dir.as_ref(), None);
                let msg = format!("isolated SSH session task failure: {join_err}");
                tracing::error!(session_id = %sup_rt.info.lock().unwrap().session_id, error = %msg);
                let payload = FlipError::SshProtocol {
                    stage: "supervisor".into(),
                    message: msg.clone(),
                }
                .to_payload();
                emit_state_event(
                    &sup_events,
                    &sup_rt,
                    SessionState::Failed,
                    Some(ConnectionStage::Failed),
                    None,
                    Some(msg),
                    Some(payload),
                );
            }
        });
    }
}

/// Returns true once remote SSH output indicates the shell has finished startup banners (`Last login`,
/// MOTD, zsh `PROMPT_SP`) and reached an interactive prompt ready to receive shell-integration bootstrap.
pub(super) fn remote_bootstrap_prompt_ready(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    if buf.windows(8).any(|w| w == b"\x1b[?2004h") {
        return true;
    }
    let stripped = crate::mcp::strip_ansi_and_osc(&String::from_utf8_lossy(buf));
    let tail = stripped.rsplit('\n').next().unwrap_or("");
    let current_line = tail.rsplit('\r').next().unwrap_or("");
    let trimmed = current_line.trim_end();
    if trimmed.is_empty() {
        return false;
    }
    let ends_prompt_char = matches!(
        trimmed.chars().last(),
        Some('$' | '#' | '%' | '>' | '❯' | '➜' | 'λ' | '»')
    );
    ends_prompt_char || current_line.ends_with(' ')
}

/// Finds the byte offset immediately after the OSC 133;A prompt-start sentinel (BEL or ST terminated).
pub(super) fn find_bootstrap_osc_sentinel(buf: &[u8]) -> Option<usize> {
    const BEL: &[u8] = b"\x1b]133;A\x07";
    const ST: &[u8] = b"\x1b]133;A\x1b\\";
    let bel_end = buf
        .windows(BEL.len())
        .position(|w| w == BEL)
        .map(|pos| pos + BEL.len());
    let st_end = buf
        .windows(ST.len())
        .position(|w| w == ST)
        .map(|pos| pos + ST.len());
    match (bel_end, st_end) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Returns true when a timed-out suppression buffer looks like echoed shell-integration bootstrap
/// (even if syntax highlighters such as `zsh-syntax-highlighting` wrapped tokens in ANSI SGR codes).
pub(super) fn looks_like_bootstrap_echo(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    let stripped = crate::mcp::strip_ansi_and_osc(&String::from_utf8_lossy(buf));
    let has_eval_printf = stripped.contains("eval \"$(printf")
        || stripped.contains("eval $(printf")
        || (stripped.contains("printf %s '")
            && (stripped.contains("base64 -d")
                || stripped.contains("base64 -D")
                || stripped.contains("|source")));
    has_eval_printf
        || stripped.contains("W1sgLXogJF9G")
        || stripped.contains("WyAt")
        || stripped.contains("aWYg")
        || stripped.contains("SetUserVar=flip_shell")
}
