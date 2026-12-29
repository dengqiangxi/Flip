#[allow(unused_imports)]
use super::*;

// =========================================================================
// M3 Port Forwarding (Local / Remote / Dynamic SOCKS5)
// =========================================================================

#[tauri::command]
pub fn list_pf_rules(
    state: State<'_, AppState>,
) -> Result<Vec<PortForwardRuleRecord>, FlipErrorPayload> {
    state.store.list_port_forward_rules().map_err(map_err)
}

#[tauri::command]
pub fn save_pf_rule(
    mut rule: PortForwardRuleRecord,
    state: State<'_, AppState>,
) -> Result<PortForwardRuleRecord, FlipErrorPayload> {
    if rule.id.trim().is_empty() {
        rule.id = new_uuid_v7();
    }
    if rule.bind_address.trim().is_empty() {
        rule.bind_address = "127.0.0.1".into();
    }
    state.store.save_port_forward_rule(&rule).map_err(map_err)?;
    Ok(rule)
}

#[tauri::command]
pub async fn delete_pf_rule(
    id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    let _ = state.pf.stop_rule(&id, None).await;
    state.store.delete_port_forward_rule(&id).map_err(map_err)
}

#[tauri::command]
pub fn list_pf_states(state: State<'_, AppState>) -> Vec<PortForwardState> {
    state.pf.list_states()
}

#[tauri::command]
pub async fn start_pf_rule(
    rule_id: String,
    socks5_username: Option<String>,
    socks5_password: Option<String>,
    state: State<'_, AppState>,
) -> Result<PortForwardState, FlipErrorPayload> {
    let rule = state
        .store
        .list_port_forward_rules()
        .map_err(map_err)?
        .into_iter()
        .find(|r| r.id == rule_id)
        .ok_or_else(|| FlipError::NotFound(format!("port forward rule not found: {rule_id}")))
        .map_err(map_err)?;
    let socks5_auth = match (
        socks5_username.filter(|s| !s.is_empty()),
        socks5_password.filter(|s| !s.is_empty()),
    ) {
        (Some(u), Some(p)) => Some((u, p)),
        _ => None,
    };
    let prompt_req = state
        .sessions
        .make_prompt_requester(format!("pf-{rule_id}"));
    state
        .pf
        .start_rule(
            Arc::clone(&state.store),
            rule,
            None,
            socks5_auth,
            prompt_req,
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn stop_pf_rule(
    rule_id: String,
    state: State<'_, AppState>,
) -> Result<Option<PortForwardState>, FlipErrorPayload> {
    state.pf.stop_rule(&rule_id, None).await.map_err(map_err)
}

#[tauri::command]
pub async fn start_ephemeral_local_forward(
    session_id: String,
    remote_host: String,
    remote_port: u16,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<EphemeralForwardInfo, FlipErrorPayload> {
    let Some((handle, epoch, host_id)) = state.sessions.get_ssh_handle_with_epoch(&session_id)
    else {
        return Err(FlipError::SshProtocol {
            stage: "port_forward".into(),
            message: "Terminal SSH session does not have an active connected transport".into(),
        }
        .to_payload());
    };
    let info = state
        .pf
        .start_ephemeral_local_forward(
            session_id.clone(),
            epoch,
            host_id,
            handle,
            &remote_host,
            remote_port,
        )
        .await
        .map_err(map_err)?;
    let _ = app.emit("ephemeral_pf_changed", &session_id);
    Ok(info)
}

#[tauri::command]
pub async fn stop_ephemeral_local_forward(
    rule_id: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<bool, FlipErrorPayload> {
    let stopped_sid = state
        .pf
        .stop_ephemeral_local_forward(&rule_id)
        .await
        .map_err(map_err)?;
    if let Some(sid) = stopped_sid {
        let _ = app.emit("ephemeral_pf_changed", &sid);
        return Ok(true);
    }
    Ok(false)
}

#[tauri::command]
pub fn list_session_ephemeral_forwards(
    session_id: String,
    state: State<'_, AppState>,
) -> Vec<EphemeralForwardInfo> {
    state.pf.list_ephemeral_forwards_for_session(&session_id)
}

// =========================================================================
// M5 Encrypted Config Bundle (.flip), PuTTY/KnownHosts Import, Themes, Certs, Snippets
// =========================================================================

#[tauri::command]
pub fn preview_export_bundle_cmd(
    options: ExportOptions,
    state: State<'_, AppState>,
) -> Result<ExportSensitiveSummary, FlipErrorPayload> {
    preview_export_summary(&state.store, &state.paths.data_dir, &options).map_err(map_err)
}

#[tauri::command]
pub async fn export_bundle_cmd(
    dest_path: String,
    options: ExportOptions,
    passphrase: Option<String>,
    state: State<'_, AppState>,
) -> Result<ExportResult, FlipErrorPayload> {
    if dest_path.trim().is_empty() {
        return Err(
            FlipError::InvalidArgument("destination path cannot be empty".into()).to_payload(),
        );
    }
    let store = Arc::clone(&state.store);
    let data_dir = state.paths.data_dir.clone();
    let dest = expand_user_path(&dest_path);
    tauri::async_runtime::spawn_blocking(move || {
        export_bundle(&store, &data_dir, &dest, &options, passphrase.as_deref())
    })
    .await
    .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
    .map_err(map_err)
}

#[tauri::command]
pub async fn export_hosts_list_cmd(
    dest_path: String,
    format: String,
    state: State<'_, AppState>,
) -> Result<u64, FlipErrorPayload> {
    if dest_path.trim().is_empty() {
        return Err(
            FlipError::InvalidArgument("destination path cannot be empty".into()).to_payload(),
        );
    }
    let store = Arc::clone(&state.store);
    let dest = expand_user_path(&dest_path);
    tauri::async_runtime::spawn_blocking(move || export_hosts_list(&store, &dest, &format))
        .await
        .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub async fn validate_bundle_cmd(
    bundle_path: String,
    passphrase: Option<String>,
) -> Result<BundleValidationReport, FlipErrorPayload> {
    if bundle_path.trim().is_empty() {
        return Err(FlipError::InvalidArgument("bundle path cannot be empty".into()).to_payload());
    }
    let path = expand_user_path(&bundle_path);
    tauri::async_runtime::spawn_blocking(move || validate_bundle(&path, passphrase.as_deref()))
        .await
        .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub async fn preview_import_bundle_cmd(
    bundle_path: String,
    strategy: ImportStrategy,
    passphrase: Option<String>,
    state: State<'_, AppState>,
) -> Result<ImportPreviewReport, FlipErrorPayload> {
    if bundle_path.trim().is_empty() {
        return Err(FlipError::InvalidArgument("bundle path cannot be empty".into()).to_payload());
    }
    let store = Arc::clone(&state.store);
    let path = expand_user_path(&bundle_path);
    tauri::async_runtime::spawn_blocking(move || {
        preview_import_bundle(&store, &path, strategy, passphrase.as_deref())
    })
    .await
    .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
    .map_err(map_err)
}

#[tauri::command]
pub async fn import_bundle_cmd(
    bundle_path: String,
    strategy: ImportStrategy,
    passphrase: Option<String>,
    confirm_governance_downgrade: Option<bool>,
    state: State<'_, AppState>,
) -> Result<ImportExecutionResult, FlipErrorPayload> {
    if bundle_path.trim().is_empty() {
        return Err(FlipError::InvalidArgument("bundle path cannot be empty".into()).to_payload());
    }
    let store = Arc::clone(&state.store);
    let data_dir = state.paths.data_dir.clone();
    let path = expand_user_path(&bundle_path);
    let confirm = confirm_governance_downgrade.unwrap_or(false);
    let res = tauri::async_runtime::spawn_blocking(move || {
        import_bundle_with_options(
            &store,
            &data_dir,
            &path,
            strategy,
            passphrase.as_deref(),
            confirm,
        )
    })
    .await
    .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
    .map_err(map_err)?;
    state.sessions.refresh_custom_lenses();
    Ok(res)
}

#[tauri::command]
pub async fn icloud_sync_status_cmd(
    state: State<'_, AppState>,
) -> Result<IcloudSyncStatus, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    tauri::async_runtime::spawn_blocking(move || inspect_icloud_sync(&store))
        .await
        .map_err(|e| FlipError::Storage(format!("sync status task error: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub fn icloud_sync_set_passphrase_cmd(
    passphrase: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    set_icloud_sync_passphrase(&state.store, &passphrase).map_err(map_err)
}

#[tauri::command]
pub fn icloud_sync_clear_passphrase_cmd(
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    clear_icloud_sync_passphrase(&state.store).map_err(map_err)
}

#[tauri::command]
pub async fn icloud_sync_push_cmd(
    passphrase: Option<String>,
    state: State<'_, AppState>,
) -> Result<IcloudSyncReport, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    let data_dir = state.paths.data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || {
        icloud_sync_push(&store, &data_dir, passphrase.as_deref())
    })
    .await
    .map_err(|e| FlipError::Storage(format!("sync push task error: {e}")).to_payload())?
    .map_err(map_err)
}

#[tauri::command]
pub async fn icloud_sync_pull_cmd(
    passphrase: Option<String>,
    state: State<'_, AppState>,
) -> Result<IcloudSyncReport, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    let data_dir = state.paths.data_dir.clone();
    let res = tauri::async_runtime::spawn_blocking(move || {
        icloud_sync_pull(&store, &data_dir, passphrase.as_deref())
    })
    .await
    .map_err(|e| FlipError::Storage(format!("sync pull task error: {e}")).to_payload())?
    .map_err(map_err)?;
    state.sessions.refresh_custom_lenses();
    Ok(res)
}

#[tauri::command]
pub async fn icloud_sync_now_cmd(
    passphrase: Option<String>,
    state: State<'_, AppState>,
) -> Result<IcloudSyncReport, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    let data_dir = state.paths.data_dir.clone();
    let res = tauri::async_runtime::spawn_blocking(move || {
        icloud_sync_now(&store, &data_dir, passphrase.as_deref())
    })
    .await
    .map_err(|e| FlipError::Storage(format!("sync task error: {e}")).to_payload())?
    .map_err(map_err)?;
    state.sessions.refresh_custom_lenses();
    Ok(res)
}

#[tauri::command]
pub fn sync_set_transport_secret_cmd(
    transport: String,
    secret: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    set_sync_transport_secret(&state.store, &transport, &secret).map_err(map_err)
}

#[tauri::command]
pub fn sync_clear_transport_secret_cmd(
    transport: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    clear_sync_transport_secret(&state.store, &transport).map_err(map_err)
}

#[tauri::command]
pub async fn sync_test_transport_cmd(
    state: State<'_, AppState>,
) -> Result<SyncTransportTestResult, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    let data_dir = state.paths.data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || test_sync_transport(&store, &data_dir))
        .await
        .map_err(|e| FlipError::Storage(format!("sync test task error: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub fn team_catalog_list_sources_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<TeamCatalogSourceRecord>, FlipErrorPayload> {
    state.store.list_team_catalog_sources().map_err(map_err)
}

#[tauri::command]
pub fn team_catalog_save_source_cmd(
    input: TeamCatalogSourceInput,
    state: State<'_, AppState>,
) -> Result<TeamCatalogSourceRecord, FlipErrorPayload> {
    save_validated_team_catalog_source(&state.store, &input).map_err(map_err)
}

#[tauri::command]
pub fn team_catalog_delete_source_cmd(
    id: String,
    remove_synced_entries: Option<bool>,
    state: State<'_, AppState>,
) -> Result<bool, FlipErrorPayload> {
    delete_team_catalog_source_with_cleanup(
        &state.store,
        &id,
        remove_synced_entries.unwrap_or(false),
    )
    .map_err(map_err)
}

#[tauri::command]
pub async fn team_catalog_preview_sync_cmd(
    source_id: String,
    state: State<'_, AppState>,
) -> Result<TeamCatalogSyncPreview, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    let data_dir = state.paths.data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || {
        preview_team_catalog_sync(&store, &data_dir, &source_id)
    })
    .await
    .map_err(|e| FlipError::Storage(format!("team catalog preview task error: {e}")).to_payload())?
    .map_err(map_err)
}

#[tauri::command]
pub async fn team_catalog_apply_sync_cmd(
    source_id: String,
    prune_removed: Option<bool>,
    state: State<'_, AppState>,
) -> Result<TeamCatalogSyncResult, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    let data_dir = state.paths.data_dir.clone();
    let prune = prune_removed.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        apply_team_catalog_sync(&store, &data_dir, &source_id, prune)
    })
    .await
    .map_err(|e| FlipError::Storage(format!("team catalog sync task error: {e}")).to_payload())?
    .map_err(map_err)
}

#[tauri::command]
pub fn team_catalog_export_snapshot_cmd(
    group_id: Option<String>,
    catalog_name: String,
    state: State<'_, AppState>,
) -> Result<TeamCatalogExportResult, FlipErrorPayload> {
    export_team_catalog_json(&state.store, group_id.as_deref(), &catalog_name).map_err(map_err)
}

// =========================================================================
// Phase 3: Kubernetes Managed Port-Forward & Redacted Pod Log Streaming
// =========================================================================

#[tauri::command]
pub fn kube_pf_list_cmd(state: State<'_, AppState>) -> Vec<KubePortForwardInfo> {
    state.kube_pf.list()
}

#[tauri::command]
pub async fn kube_pf_start_cmd(
    req: KubePortForwardStartRequest,
    state: State<'_, AppState>,
) -> Result<KubePortForwardInfo, FlipErrorPayload> {
    state.kube_pf.start(req).await.map_err(map_err)
}

#[tauri::command]
pub fn kube_pf_stop_cmd(id: String, state: State<'_, AppState>) -> bool {
    state.kube_pf.stop(&id)
}

#[tauri::command]
pub async fn kube_logs_fetch_cmd(
    req: KubePodLogRequest,
) -> Result<KubePodLogSnapshot, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(move || KubeLogStreamManager::fetch_snapshot(&req))
        .await
        .map_err(|e| FlipError::Storage(format!("kubectl logs task failed: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub async fn kube_logs_start_stream_cmd(
    req: KubePodLogRequest,
    state: State<'_, AppState>,
) -> Result<String, FlipErrorPayload> {
    state.kube_logs.start_stream(req).await.map_err(map_err)
}

#[tauri::command]
pub fn kube_logs_stop_stream_cmd(stream_id: String, state: State<'_, AppState>) -> bool {
    state.kube_logs.stop_stream(&stream_id)
}
