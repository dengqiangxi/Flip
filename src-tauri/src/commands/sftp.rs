#[allow(unused_imports)]
use super::*;

// =========================================================================
// M3 SFTP Dual-Pane, Transfers & External Editor Workflow
// =========================================================================

#[tauri::command]
pub async fn sftp_open(
    mut request: SshConnectRequest,
    reuse_session_id: Option<String>,
    allow_independent_fallback: Option<bool>,
    state: State<'_, AppState>,
) -> Result<SftpSessionInfo, FlipErrorPayload> {
    let reuse_handle = reuse_session_id
        .as_deref()
        .and_then(|sid| state.sessions.get_ssh_handle(sid));
    let expected_identity_hash = reuse_session_id
        .as_deref()
        .and_then(|sid| state.sessions.get_ssh_connected_identity_hash(sid));
    if let Some(sid) = reuse_session_id.as_deref()
        && state
            .sessions
            .get_session(sid)
            .ok()
            .is_some_and(|s| s.private_mode)
    {
        request.private_mode = true;
    }
    let prompt_owner = format!("sftp-{}", new_uuid_v7());
    let prompt_req = state.sessions.make_prompt_requester(prompt_owner);
    state
        .sftp
        .open_sftp_session_with_options(
            Arc::clone(&state.store),
            request,
            reuse_handle,
            expected_identity_hash,
            allow_independent_fallback.unwrap_or(true),
            prompt_req,
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn sftp_close(
    sftp_id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    // Hashing an editor file can block on disk. Keep it off the UI thread.
    let sftp = Arc::clone(&state.sftp);
    tokio::task::spawn_blocking(move || sftp.close_sftp_session(&sftp_id))
        .await
        .map_err(|e| map_err(FlipError::Storage(e.to_string())))?
        .map_err(map_err)
}

#[tauri::command]
pub fn sftp_list_edits(sftp_id: String, state: State<'_, AppState>) -> Vec<RemoteEditHandle> {
    state.sftp.list_edits(&sftp_id)
}

#[tauri::command]
pub fn sftp_list_sessions(state: State<'_, AppState>) -> Vec<SftpSessionInfo> {
    state.sftp.list_sessions()
}

#[tauri::command]
pub async fn sftp_list_remote(
    sftp_id: String,
    path: String,
    state: State<'_, AppState>,
) -> Result<SftpDirListing, FlipErrorPayload> {
    let (resolved, entries) = state
        .sftp
        .list_remote_dir(&sftp_id, &path)
        .await
        .map_err(map_err)?;
    Ok(SftpDirListing {
        path: resolved,
        entries,
    })
}

#[tauri::command]
pub async fn sftp_list_local(path: Option<String>) -> Result<SftpDirListing, FlipErrorPayload> {
    let (resolved, entries) =
        tauri::async_runtime::spawn_blocking(move || SftpManager::list_local_dir(path.as_deref()))
            .await
            .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
            .map_err(map_err)?;
    Ok(SftpDirListing {
        path: resolved,
        entries,
    })
}

#[tauri::command]
pub async fn sftp_mkdir(
    sftp_id: String,
    path: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state.sftp.mkdir(&sftp_id, &path).await.map_err(map_err)
}

#[tauri::command]
pub async fn sftp_rename(
    sftp_id: String,
    old_path: String,
    new_path: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .sftp
        .rename(&sftp_id, &old_path, &new_path)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn sftp_delete(
    sftp_id: String,
    path: String,
    is_dir: bool,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .sftp
        .delete(&sftp_id, &path, is_dir)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn sftp_chmod(
    sftp_id: String,
    path: String,
    mode: u32,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .sftp
        .chmod(&sftp_id, &path, mode)
        .await
        .map_err(map_err)
}

fn expand_tilde_str(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "~" {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            return home.display().to_string();
        }
    } else if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
    {
        return home.join(rest).display().to_string();
    }
    raw.to_string()
}

#[tauri::command]
pub async fn sftp_check_conflicts(
    sftp_id: String,
    direction: TransferDirection,
    items: Vec<SftpConflictCheckItem>,
    state: State<'_, AppState>,
) -> Result<Vec<SftpConflictEntry>, FlipErrorPayload> {
    let expanded: Vec<SftpConflictCheckItem> = items
        .into_iter()
        .map(|it| match direction {
            TransferDirection::Upload => SftpConflictCheckItem {
                source_path: expand_tilde_str(&it.source_path),
                dest_dir: it.dest_dir,
            },
            TransferDirection::Download => SftpConflictCheckItem {
                source_path: it.source_path,
                dest_dir: expand_tilde_str(&it.dest_dir),
            },
        })
        .collect();
    state
        .sftp
        .check_conflicts(&sftp_id, direction, &expanded)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn sftp_upload(
    sftp_id: String,
    local_path: String,
    remote_path: String,
    conflict_policy: Option<SftpConflictPolicy>,
    allow_non_atomic_fallback: Option<bool>,
    allow_ownership_change: Option<bool>,
    state: State<'_, AppState>,
) -> Result<SftpTransferProgress, FlipErrorPayload> {
    let expanded_local = expand_tilde_str(&local_path);
    state
        .sftp
        .upload_file_with_options(
            &sftp_id,
            &expanded_local,
            &remote_path,
            SftpSafeWriteOptions {
                conflict_policy: conflict_policy.unwrap_or_default(),
                allow_non_atomic_fallback: allow_non_atomic_fallback.unwrap_or(false),
                allow_ownership_change: allow_ownership_change.unwrap_or(false),
                caller: SftpWriteCaller::InteractiveGui,
                ..Default::default()
            },
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn sftp_download(
    sftp_id: String,
    remote_path: String,
    local_dir: String,
    conflict_policy: Option<SftpConflictPolicy>,
    state: State<'_, AppState>,
) -> Result<SftpTransferProgress, FlipErrorPayload> {
    let expanded_dir = expand_tilde_str(&local_dir);
    state
        .sftp
        .download_file_to_dir_with_options(
            &sftp_id,
            &remote_path,
            &expanded_dir,
            conflict_policy.unwrap_or_default(),
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn sftp_cancel_transfer(transfer_id: String, state: State<'_, AppState>) {
    state.sftp.cancel_transfer(&transfer_id);
}

#[tauri::command]
pub async fn sftp_prepare_edit(
    sftp_id: String,
    remote_path: String,
    editor_command: Option<String>,
    state: State<'_, AppState>,
) -> Result<RemoteEditHandle, FlipErrorPayload> {
    let eff_editor = editor_command.or_else(|| {
        state
            .store
            .get_settings()
            .ok()
            .map(|s| s.sftp.editor_command)
            .filter(|s| !s.trim().is_empty())
    });
    let handle = state
        .sftp
        .prepare_remote_edit(
            &state.paths.data_dir,
            &sftp_id,
            &remote_path,
            eff_editor.as_deref(),
        )
        .await
        .map_err(map_err)?;
    state.sftp.start_edit_watcher(handle.edit_id.clone());
    Ok(handle)
}

#[tauri::command]
pub fn sftp_set_edit_auto_sync(
    edit_id: String,
    enabled: bool,
    state: State<'_, AppState>,
) -> Result<bool, FlipErrorPayload> {
    state
        .sftp
        .set_edit_auto_sync(&edit_id, enabled)
        .map_err(map_err)
}

#[tauri::command]
pub async fn sftp_upload_path(
    sftp_id: String,
    local_path: String,
    remote_dir: String,
    conflict_policy: Option<SftpConflictPolicy>,
    allow_non_atomic_fallback: Option<bool>,
    allow_ownership_change: Option<bool>,
    state: State<'_, AppState>,
) -> Result<SftpBatchTransferResult, FlipErrorPayload> {
    let expanded_local = expand_tilde_str(&local_path);
    state
        .sftp
        .upload_path_with_options(
            &sftp_id,
            &expanded_local,
            &remote_dir,
            conflict_policy.unwrap_or_default(),
            allow_non_atomic_fallback.unwrap_or(false),
            allow_ownership_change.unwrap_or(false),
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn sftp_download_path(
    sftp_id: String,
    remote_path: String,
    local_dir: String,
    conflict_policy: Option<SftpConflictPolicy>,
    state: State<'_, AppState>,
) -> Result<SftpBatchTransferResult, FlipErrorPayload> {
    let expanded_dir = expand_tilde_str(&local_dir);
    state
        .sftp
        .download_path_to_dir_with_options(
            &sftp_id,
            &remote_path,
            &expanded_dir,
            conflict_policy.unwrap_or_default(),
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn sftp_read_text(
    sftp_id: String,
    remote_path: String,
    max_bytes: Option<usize>,
    state: State<'_, AppState>,
) -> Result<RemoteTextFile, FlipErrorPayload> {
    let limit = max_bytes
        .unwrap_or(DEFAULT_EDITOR_MAX_BYTES)
        .clamp(1024, 10 * 1024 * 1024);
    state
        .sftp
        .read_remote_text_file(&sftp_id, &remote_path, limit)
        .await
        .map_err(map_err)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn sftp_write_text(
    sftp_id: String,
    remote_path: String,
    content: String,
    expected_mtime: Option<u64>,
    expected_size: Option<u64>,
    expected_sha256: Option<String>,
    force_overwrite: bool,
    allow_non_atomic_fallback: Option<bool>,
    allow_ownership_change: Option<bool>,
    state: State<'_, AppState>,
) -> Result<WriteRemoteTextResult, FlipErrorPayload> {
    state
        .sftp
        .write_remote_text_file_with_options(
            &sftp_id,
            &remote_path,
            &content,
            expected_mtime,
            expected_size,
            expected_sha256.as_deref(),
            force_overwrite,
            allow_non_atomic_fallback.unwrap_or(false),
            allow_ownership_change.unwrap_or(false),
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn sftp_save_edit(
    edit_id: String,
    force_overwrite: bool,
    allow_non_atomic_fallback: Option<bool>,
    allow_ownership_change: Option<bool>,
    state: State<'_, AppState>,
) -> Result<SaveRemoteEditResult, FlipErrorPayload> {
    state
        .sftp
        .save_remote_edit_with_options(
            &edit_id,
            force_overwrite,
            allow_non_atomic_fallback.unwrap_or(false),
            allow_ownership_change.unwrap_or(false),
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn sftp_discard_edit(edit_id: String, state: State<'_, AppState>) {
    state.sftp.discard_remote_edit(&edit_id);
}

// =========================================================================
// v0.3 M5: SFTP Large-File Resumable Transfer Checkpoints
// =========================================================================

#[tauri::command]
pub fn sftp_list_resume_checkpoints(
    host_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<Vec<SftpResumeCheckpointRecord>, FlipErrorPayload> {
    state
        .sftp
        .list_resume_checkpoints(&state.store, host_id.as_deref())
        .map_err(map_err)
}

#[tauri::command]
pub async fn sftp_discard_resume_checkpoint(
    checkpoint_id: String,
    sftp_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<bool, FlipErrorPayload> {
    state
        .sftp
        .discard_resume_checkpoint(&state.store, &checkpoint_id, sftp_id.as_deref())
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn sftp_resume_transfer(
    checkpoint_id: String,
    sftp_id: String,
    state: State<'_, AppState>,
) -> Result<SftpTransferProgress, FlipErrorPayload> {
    state
        .sftp
        .resume_transfer(&state.store, &checkpoint_id, &sftp_id)
        .await
        .map_err(map_err)
}
