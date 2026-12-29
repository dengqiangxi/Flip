#[allow(unused_imports)]
use super::*;

// =========================================================================
// Sessions: Local PTY & SSH Connect / Reconnect / Auth Prompts / Logs
// =========================================================================

#[tauri::command]
pub async fn create_local_session(
    shell: Option<String>,
    cwd: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
    private_mode: Option<bool>,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<SessionInfo, FlipErrorPayload> {
    let settings = state.store.get_settings().ok();
    let effective_shell = match shell.filter(|s| !s.trim().is_empty()) {
        Some(s) => Some(s),
        None => settings
            .as_ref()
            .and_then(|s| s.terminal.custom_shell.clone())
            .filter(|s| !s.trim().is_empty()),
    };
    let enable_si = settings
        .as_ref()
        .map(|s| s.terminal.shell_integration_enabled)
        .unwrap_or(true);
    let skip_runtime = settings
        .as_ref()
        .map(|s| s.terminal.skip_runtime_shells)
        .unwrap_or(false);
    let opts = LocalPtyOptions {
        shell: effective_shell,
        cwd,
        cols: cols.unwrap_or(120),
        rows: rows.unwrap_or(34),
        env: Vec::new(),
        bash_rcfile: None,
        enable_shell_integration: enable_si,
        skip_runtime_shells: skip_runtime,
        private_mode: private_mode.unwrap_or(false),
        integration_assets: None,
    };
    let info = state.sessions.create_local_session(opts).map_err(map_err)?;
    let info = state
        .sessions
        .set_initial_session_owner(&info.session_id, window.label())
        .unwrap_or(info);
    tracing::info!(session_id = %info.session_id, shell = %info.shell, window = %window.label(), "ipc: create_local_session");
    Ok(info)
}

#[tauri::command]
pub async fn connect_ssh_session(
    mut request: SshConnectRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<SessionInfo, FlipErrorPayload> {
    if let Ok(settings) = state.store.get_settings()
        && !settings.terminal.shell_integration_enabled
    {
        request.enable_shell_integration = false;
    }
    let info = state
        .sessions
        .create_ssh_session(Arc::clone(&state.store), request)
        .map_err(map_err)?;
    let info = state
        .sessions
        .set_initial_session_owner(&info.session_id, window.label())
        .unwrap_or(info);
    tracing::info!(session_id = %info.session_id, target = %info.shell, window = %window.label(), "ipc: connect_ssh_session");
    Ok(info)
}

#[tauri::command]
pub async fn reconnect_ssh_session(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<SessionInfo, FlipErrorPayload> {
    state
        .sessions
        .reconnect_ssh_session(Arc::clone(&state.store), &session_id)
        .map_err(map_err)
}

#[tauri::command]
pub fn respond_auth_prompt(
    request_id: String,
    response: AuthPromptResponse,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .sessions
        .respond_auth_prompt(&request_id, response)
        .map_err(map_err)
}

#[tauri::command]
pub fn get_connection_logs(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<Vec<ConnectionLogEntry>, FlipErrorPayload> {
    state
        .sessions
        .get_connection_logs(&session_id)
        .map_err(map_err)
}

#[tauri::command]
pub async fn session_attach(
    session_id: String,
    on_output: Channel<InvokeResponseBody>,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<AttachSessionResponse, FlipErrorPayload> {
    let handle = state
        .sessions
        .attach_session_for_window(&session_id, Some(window.label()))
        .map_err(map_err)?;
    let info = handle.info;
    let snapshot_meta = handle.snapshot.meta;
    let snapshot_bytes = handle.snapshot.bytes;
    let attach_token = handle.attach_token;
    let mut rx = handle.receiver;

    if !snapshot_bytes.is_empty() {
        let mut offset = 0;
        while offset < snapshot_bytes.len() {
            let end = (offset + MAX_FRAME_BYTES).min(snapshot_bytes.len());
            if on_output
                .send(InvokeResponseBody::Raw(
                    snapshot_bytes[offset..end].to_vec(),
                ))
                .is_err()
            {
                let _ = state
                    .sessions
                    .detach_session_with_token(&session_id, Some(attach_token));
                return Ok(AttachSessionResponse {
                    info,
                    snapshot: snapshot_meta,
                    attach_token,
                });
            }
            offset = end;
        }
    }

    let sessions = Arc::clone(&state.sessions);
    let sid = session_id.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if on_output
                .send(InvokeResponseBody::Raw(chunk.bytes.to_vec()))
                .is_err()
            {
                let _ = sessions.detach_session_with_token(&sid, Some(attach_token));
                break;
            }
        }
    });

    Ok(AttachSessionResponse {
        info,
        snapshot: snapshot_meta,
        attach_token,
    })
}

#[tauri::command]
pub fn session_detach(
    session_id: String,
    attach_token: Option<u64>,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .sessions
        .detach_session_with_token(&session_id, attach_token)
        .map_err(map_err)
}

// `ack_terminal_output` is `async` on purpose: Tauri 2 runs synchronous `fn` commands on the main
// thread (the same thread that pumps WebView input + rendering). Acks are additive, so running
// them out of order on the async runtime is harmless.
#[tauri::command]
pub async fn ack_terminal_output(
    session_id: String,
    bytes: usize,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .sessions
        .ack_output(&session_id, bytes)
        .map_err(map_err)
}

// `send_terminal_input` deliberately stays synchronous: each async invoke is spawned as its own
// task, which could reorder fast keystrokes. The hot path must therefore stay O(µs) — no SQLite
// (host protection is served from `SessionManager`'s epoch-validated cache).
#[tauri::command]
pub fn send_terminal_input(
    session_id: String,
    data: Vec<u8>,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .sessions
        .send_input(&session_id, data)
        .map_err(map_err)
}

#[tauri::command]
pub async fn complete_session_path(
    session_id: String,
    dir_path: String,
    dirs_only: Option<bool>,
    max_scan: Option<usize>,
    timeout_ms: Option<u64>,
    state: State<'_, AppState>,
) -> Result<PathCompletionResult, FlipErrorPayload> {
    state
        .sessions
        .complete_session_path(
            &session_id,
            &dir_path,
            dirs_only.unwrap_or(false),
            max_scan.unwrap_or(512),
            timeout_ms.unwrap_or(250),
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn stat_session_path(
    session_id: String,
    target_path: String,
    state: State<'_, AppState>,
) -> Result<SessionPathStat, FlipErrorPayload> {
    state
        .sessions
        .stat_session_path(&session_id, &target_path)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn read_session_text_preview(
    session_id: String,
    target_path: String,
    max_bytes: Option<usize>,
    state: State<'_, AppState>,
) -> Result<SessionTextPreview, FlipErrorPayload> {
    state
        .sessions
        .read_session_text_preview(
            &session_id,
            &target_path,
            max_bytes.unwrap_or(DEFAULT_EDITOR_MAX_BYTES),
        )
        .await
        .map_err(map_err)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionMediaPreviewMeta {
    pub token: String,
    pub url: String,
    pub path: String,
    pub resolved_path: String,
    pub file_name: String,
    pub media_kind: MediaPreviewKind,
    pub mime_type: String,
    pub original_size: u64,
    pub size_bytes: usize,
    pub permissions: u32,
    pub mtime: Option<u64>,
}

#[tauri::command]
pub async fn prepare_session_media_preview(
    session_id: String,
    target_path: String,
    max_bytes: Option<usize>,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<SessionMediaPreviewMeta, FlipErrorPayload> {
    let payload = state
        .sessions
        .read_session_media_preview(
            &session_id,
            &target_path,
            max_bytes.unwrap_or(MAX_MEDIA_PREVIEW_BYTES),
        )
        .await
        .map_err(map_err)?;
    let (token, url) = state.media_previews.insert_owned(
        window.label(),
        &payload.file_name,
        payload.media_kind,
        payload.mime_type.clone(),
        payload.bytes,
    );
    Ok(SessionMediaPreviewMeta {
        token,
        url,
        path: payload.path,
        resolved_path: payload.resolved_path,
        file_name: payload.file_name,
        media_kind: payload.media_kind,
        mime_type: payload.mime_type,
        original_size: payload.original_size,
        size_bytes: payload.size_bytes,
        permissions: payload.permissions,
        mtime: payload.mtime,
    })
}

#[tauri::command]
pub fn release_media_preview(
    token: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) {
    state.media_previews.release_owned(&token, window.label());
}

#[tauri::command]
pub async fn release_aux_sftp(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .sessions
        .release_aux_sftp(&session_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn send_terminal_cd(
    session_id: String,
    target_dir: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .sessions
        .send_terminal_cd(&session_id, &target_dir)
        .map_err(map_err)
}

#[tauri::command]
pub async fn read_local_text_preview(
    path: String,
    max_bytes: Option<usize>,
) -> Result<SessionTextPreview, FlipErrorPayload> {
    let limit = max_bytes.unwrap_or(DEFAULT_EDITOR_MAX_BYTES);
    tokio::task::spawn_blocking(move || read_local_text_preview_file(&path, limit))
        .await
        .map_err(|e| {
            FlipError::InvalidArgument(format!("local preview task failed: {e}")).to_payload()
        })?
        .map_err(map_err)
}

#[tauri::command]
pub fn open_local_file_safe(path: String) -> Result<(), FlipErrorPayload> {
    let resolved = validate_local_file_open_safe(&path).map_err(map_err)?;
    crate::platform::open_local_file(&resolved)
}

#[tauri::command]
pub fn dispatch_automated_input(
    session_ids: Vec<String>,
    data: Vec<u8>,
    origin: AutomatedInputOrigin,
    record_command_text: Option<String>,
    state: State<'_, AppState>,
) -> Result<AutomatedInputDispatchResult, FlipErrorPayload> {
    state
        .sessions
        .dispatch_automated_input(&session_ids, &data, origin, record_command_text.as_deref())
        .map_err(map_err)
}

#[tauri::command]
pub async fn set_session_private_mode(
    session_id: String,
    enabled: bool,
    delete_prior_recording: Option<bool>,
    state: State<'_, AppState>,
) -> Result<SessionInfo, FlipErrorPayload> {
    state
        .sessions
        .set_session_private_mode_async(
            &session_id,
            enabled,
            delete_prior_recording.unwrap_or(false),
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn grant_session_temp_unlock_cmd(
    session_id: String,
    duration_secs: Option<u64>,
    state: State<'_, AppState>,
) -> Result<TempProtectionUnlockStatus, FlipErrorPayload> {
    state
        .sessions
        .grant_temp_unlock(&session_id, duration_secs.unwrap_or(900))
        .map_err(map_err)
}

#[tauri::command]
pub fn revoke_session_temp_unlock_cmd(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .sessions
        .revoke_temp_unlock(&session_id)
        .map_err(map_err)
}

#[tauri::command]
pub fn get_session_temp_unlock_cmd(
    session_id: String,
    state: State<'_, AppState>,
) -> Option<TempProtectionUnlockStatus> {
    state.sessions.get_temp_unlock_status(&session_id)
}

#[tauri::command]
pub fn grant_sftp_temp_unlock_cmd(
    sftp_id: String,
    duration_secs: Option<u64>,
    state: State<'_, AppState>,
) -> Result<TempProtectionUnlockStatus, FlipErrorPayload> {
    state
        .sftp
        .grant_temp_unlock(&sftp_id, duration_secs.unwrap_or(900))
        .map_err(map_err)
}

#[tauri::command]
pub fn revoke_sftp_temp_unlock_cmd(
    sftp_id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state.sftp.revoke_temp_unlock(&sftp_id).map_err(map_err)
}

#[tauri::command]
pub fn get_sftp_temp_unlock_cmd(
    sftp_id: String,
    state: State<'_, AppState>,
) -> Option<TempProtectionUnlockStatus> {
    state.sftp.get_temp_unlock_status(&sftp_id)
}

#[tauri::command]
pub fn resize_session(
    session_id: String,
    cols: u16,
    rows: u16,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .sessions
        .resize_session(&session_id, cols, rows)
        .map_err(map_err)
}

#[tauri::command]
pub fn close_session(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    let res = state.sessions.close_session(&session_id).map_err(map_err);
    state.mcp.clear_session_allowlist(&session_id);
    res
}

#[tauri::command]
pub fn list_sessions(state: State<'_, AppState>) -> Vec<SessionInfo> {
    state.sessions.list_sessions()
}

// =========================================================================
// M3 Shell Integration & FTS5 Command History
// =========================================================================

#[tauri::command]
pub fn get_command_blocks(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<Vec<CommandBlock>, FlipErrorPayload> {
    state
        .sessions
        .get_command_blocks(&session_id)
        .map_err(map_err)
}

#[tauri::command]
pub fn get_command_block_detail(
    session_id: String,
    block_id: String,
    state: State<'_, AppState>,
) -> Result<CommandBlockDetail, FlipErrorPayload> {
    state
        .sessions
        .get_command_block_detail(&session_id, &block_id)
        .map_err(map_err)
}

#[tauri::command]
pub fn export_command_block_csv(
    session_id: String,
    block_id: String,
    state: State<'_, AppState>,
) -> Result<String, FlipErrorPayload> {
    state
        .sessions
        .export_command_block_csv(&session_id, &block_id)
        .map_err(map_err)
}

#[tauri::command]
pub fn search_live_command_blocks(
    query: LiveBlockSearchQuery,
    window: tauri::Window,
    state: State<'_, AppState>,
) -> Vec<LiveBlockSearchHit> {
    state
        .sessions
        .search_live_command_blocks(&query, Some(window.label()))
}

#[tauri::command]
pub fn search_command_history(
    query: String,
    host_id: Option<String>,
    local_only: Option<bool>,
    session_id: Option<String>,
    limit: Option<usize>,
    state: State<'_, AppState>,
) -> Result<Vec<CommandHistoryRecord>, FlipErrorPayload> {
    use flip_core::store::history::HistoryScope;
    let q = query.trim();
    let host_trim = host_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let sess_trim = session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let scope = if let Some(hid) = host_trim {
        HistoryScope::Host(hid)
    } else if local_only == Some(true) {
        HistoryScope::LocalOnly
    } else if let Some(sid) = sess_trim {
        HistoryScope::Session(sid)
    } else {
        HistoryScope::All
    };
    state
        .store
        .search_command_history_scoped(
            if q.is_empty() { None } else { Some(q) },
            scope,
            limit.unwrap_or(100),
        )
        .map_err(map_err)
}

#[tauri::command]
pub fn delete_command_history_entry(
    id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .store
        .delete_command_history_entry(&id)
        .map_err(map_err)
}

#[tauri::command]
pub fn list_batch_command_history(
    limit: Option<usize>,
    state: State<'_, AppState>,
) -> Result<Vec<String>, FlipErrorPayload> {
    state
        .store
        .list_batch_command_history(limit.unwrap_or(30))
        .map_err(map_err)
}

#[tauri::command]
pub async fn clear_command_history(
    scope: Option<String>,
    state: State<'_, AppState>,
) -> Result<usize, FlipErrorPayload> {
    state
        .sessions
        .clear_command_history(Arc::clone(&state.store), scope.as_deref().unwrap_or("all"))
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn redact_check_text(text: String) -> RedactionResult {
    redact_text(&text, &[])
}

// =========================================================================
// M4 Encrypted Session Recording, Sidecar Index, Playback & asciicast v3 Export
// =========================================================================

#[tauri::command]
pub fn start_session_recording(
    session_id: String,
    encrypted: Option<bool>,
    record_input: Option<bool>,
    state: State<'_, AppState>,
) -> Result<String, FlipErrorPayload> {
    state
        .sessions
        .start_recording(&session_id, encrypted, record_input)
        .map_err(map_err)
}

#[tauri::command]
pub async fn stop_session_recording(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<Option<SessionLogRecord>, FlipErrorPayload> {
    state
        .sessions
        .stop_recording_async(&session_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn list_session_logs_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<SessionLogRecord>, FlipErrorPayload> {
    list_session_logs(&state.store).map_err(map_err)
}

#[tauri::command]
pub async fn read_session_log_index_cmd(
    log_id: String,
    state: State<'_, AppState>,
) -> Result<RecordingIndexResult, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    let data_dir = state.paths.data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || read_session_log_index(&store, &data_dir, &log_id))
        .await
        .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub async fn read_session_log_events_cmd(
    log_id: String,
    seek_frame_seq: Option<u64>,
    seek_offset: Option<u64>,
    max_frames: Option<usize>,
    state: State<'_, AppState>,
) -> Result<RecordingPlaybackSlice, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    let data_dir = state.paths.data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || {
        read_session_log_events(
            &store,
            &data_dir,
            &log_id,
            seek_frame_seq,
            seek_offset,
            max_frames,
        )
    })
    .await
    .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
    .map_err(map_err)
}

#[tauri::command]
pub async fn export_session_log_asciicast_cmd(
    log_id: String,
    dest_path: String,
    state: State<'_, AppState>,
) -> Result<u64, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    let data_dir = state.paths.data_dir.clone();
    let dest = PathBuf::from(dest_path.trim());
    if dest_path.trim().is_empty() {
        return Err(
            FlipError::InvalidArgument("destination path cannot be empty".into()).to_payload(),
        );
    }
    tauri::async_runtime::spawn_blocking(move || {
        export_asciicast_v3(&store, &data_dir, &log_id, &dest)
    })
    .await
    .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
    .map_err(map_err)
}

#[tauri::command]
pub fn delete_session_log_cmd(
    log_id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    delete_session_log(&state.store, &state.paths.data_dir, &log_id).map_err(map_err)
}

#[tauri::command]
pub fn rename_session_log_cmd(
    log_id: String,
    host_label: String,
    state: State<'_, AppState>,
) -> Result<SessionLogRecord, FlipErrorPayload> {
    rename_session_log(&state.store, &log_id, &host_label).map_err(map_err)
}

#[tauri::command]
pub fn delete_empty_session_logs_cmd(
    state: State<'_, AppState>,
) -> Result<usize, FlipErrorPayload> {
    delete_empty_session_logs(&state.store, &state.paths.data_dir).map_err(map_err)
}

#[tauri::command]
pub fn upsert_recording_group_cmd(
    group_id: Option<String>,
    title: String,
    layout_json: String,
    log_ids: Vec<String>,
    state: State<'_, AppState>,
) -> Result<RecordingGroupRecord, FlipErrorPayload> {
    upsert_recording_group(
        &state.store,
        group_id.as_deref(),
        &title,
        &layout_json,
        &log_ids,
    )
    .map_err(map_err)
}

#[tauri::command]
pub fn list_recording_groups_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<RecordingGroupRecord>, FlipErrorPayload> {
    list_recording_groups(&state.store).map_err(map_err)
}

#[tauri::command]
pub fn rename_recording_group_cmd(
    group_id: String,
    title: String,
    state: State<'_, AppState>,
) -> Result<RecordingGroupRecord, FlipErrorPayload> {
    rename_recording_group(&state.store, &group_id, &title).map_err(map_err)
}

#[tauri::command]
pub fn delete_recording_group_cmd(
    group_id: String,
    state: State<'_, AppState>,
) -> Result<usize, FlipErrorPayload> {
    delete_recording_group(&state.store, &state.paths.data_dir, &group_id).map_err(map_err)
}

#[tauri::command]
pub async fn export_recording_group_html_cmd(
    group_id: String,
    dest_path: String,
    state: State<'_, AppState>,
) -> Result<u64, FlipErrorPayload> {
    if dest_path.trim().is_empty() {
        return Err(
            FlipError::InvalidArgument("destination path cannot be empty".into()).to_payload(),
        );
    }
    let store = Arc::clone(&state.store);
    let data_dir = state.paths.data_dir.clone();
    let dest = expand_user_path(&dest_path);
    tauri::async_runtime::spawn_blocking(move || {
        export_recording_group_html(&store, &data_dir, &group_id, &dest)
    })
    .await
    .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
    .map_err(map_err)
}

// =========================================================================
// M7 & M8 Commands: Mosh, SSH Agents & Certs, Containers, Serial,
// Workspace Presets, Remote Host Stats, Text Export, iCloud Drive Sync
// =========================================================================

#[tauri::command]
pub async fn check_mosh_availability_cmd(
    custom_binary: Option<String>,
) -> Result<MoshAvailability, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(move || check_mosh_availability(custom_binary.as_deref()))
        .await
        .map_err(|e| FlipError::Storage(format!("mosh availability task failed: {e}")).to_payload())
}

#[tauri::command]
pub fn connect_mosh_session_cmd(
    request: MoshConnectRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<SessionInfo, FlipErrorPayload> {
    let info = state
        .sessions
        .create_mosh_session(request)
        .map_err(map_err)?;
    Ok(state
        .sessions
        .set_initial_session_owner(&info.session_id, window.label())
        .unwrap_or(info))
}

#[tauri::command]
pub async fn discover_containers_cmd(
    kube_context: Option<String>,
) -> Result<ContainerDiscoveryResult, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(move || {
        discover_containers_with_context(kube_context.as_deref())
    })
    .await
    .map_err(|e| FlipError::Storage(format!("container discovery task failed: {e}")).to_payload())
}

#[tauri::command]
pub async fn list_kube_contexts_cmd() -> Result<KubeContextsResult, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(list_kube_contexts)
        .await
        .map_err(|e| {
            FlipError::Storage(format!("kube context discovery task failed: {e}")).to_payload()
        })
}

#[tauri::command]
pub async fn discover_tailscale_cmd() -> Result<TailscaleDiscoveryResult, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(discover_tailscale_peers)
        .await
        .map_err(|e| {
            FlipError::Storage(format!("Tailscale discovery task failed: {e}")).to_payload()
        })
}

#[tauri::command]
pub fn connect_container_session_cmd(
    request: ContainerExecRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<SessionInfo, FlipErrorPayload> {
    let info = state
        .sessions
        .create_container_session(request)
        .map_err(map_err)?;
    Ok(state
        .sessions
        .set_initial_session_owner(&info.session_id, window.label())
        .unwrap_or(info))
}

#[tauri::command]
pub async fn list_serial_ports_cmd(
    include_bluetooth: Option<bool>,
) -> Result<Vec<SerialPortInfo>, FlipErrorPayload> {
    let inc = include_bluetooth.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || list_serial_ports(inc))
        .await
        .map_err(|e| FlipError::Storage(format!("serial port scan failed: {e}")).to_payload())
}

#[tauri::command]
pub fn connect_serial_session_cmd(
    request: SerialConnectRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<SessionInfo, FlipErrorPayload> {
    #[cfg(unix)]
    {
        let info = state
            .sessions
            .create_serial_session(request)
            .map_err(map_err)?;
        Ok(state
            .sessions
            .set_initial_session_owner(&info.session_id, window.label())
            .unwrap_or(info))
    }
    #[cfg(not(unix))]
    {
        let _ = (request, window, state);
        Err(
            FlipError::InvalidArgument("Serial console is supported on Unix/macOS only".into())
                .to_payload(),
        )
    }
}

#[tauri::command]
pub async fn get_session_host_stats_cmd(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<RemoteHostStats, FlipErrorPayload> {
    state
        .sessions
        .collect_session_host_stats(&session_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn respond_trzsz_cmd(
    request_id: String,
    paths: Option<Vec<String>>,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    let resolved = paths.map(|list| list.into_iter().map(PathBuf::from).collect());
    state
        .sessions
        .respond_trzsz_request(&request_id, resolved)
        .map_err(map_err)
}

#[tauri::command]
pub fn cancel_trzsz_cmd(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .sessions
        .cancel_trzsz_session(&session_id)
        .map_err(map_err)
}

// =========================================================================
// v0.3 M1: Sleep/Wake & Unified 3-Stage Connection Recovery
// =========================================================================

#[tauri::command]
pub async fn trigger_network_recovery_cmd(
    reason: Option<String>,
    state: State<'_, AppState>,
) -> Result<RecoveryProgressEvent, FlipErrorPayload> {
    let trigger = match reason.as_deref().unwrap_or("manual_retry") {
        "system_wake" => RecoveryTrigger::SystemWake,
        "network_online" => RecoveryTrigger::NetworkOnline,
        "wall_clock_gap" => RecoveryTrigger::WallClockGap,
        "manual_auth_host" => RecoveryTrigger::ManualAuthHost,
        _ => RecoveryTrigger::ManualRetry,
    };
    Ok(state.recovery.run_recovery(trigger, None).await)
}

#[tauri::command]
pub async fn recover_host_interactive_cmd(
    group_key: String,
    state: State<'_, AppState>,
) -> Result<RecoveryProgressEvent, FlipErrorPayload> {
    Ok(state
        .recovery
        .run_recovery(RecoveryTrigger::ManualAuthHost, Some(group_key.trim()))
        .await)
}

#[tauri::command]
pub fn get_recovery_status_cmd(state: State<'_, AppState>) -> Option<RecoveryProgressEvent> {
    state.recovery.latest_status()
}

#[tauri::command]
pub fn dismiss_recovery_status_cmd(state: State<'_, AppState>) {
    state.recovery.clear_status();
}
