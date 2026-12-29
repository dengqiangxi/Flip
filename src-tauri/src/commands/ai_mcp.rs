#[allow(unused_imports)]
use super::*;

// =========================================================================
// M6 MCP Integration (Server Management, Approvals, Audit, External Client)
// =========================================================================

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerImportResult {
    pub imported: usize,
    pub warnings: Vec<String>,
}

#[tauri::command]
pub fn mcp_get_status_cmd(state: State<'_, AppState>) -> McpServerRuntimeStatus {
    state.mcp.status()
}

#[tauri::command]
pub fn mcp_respond_approval_cmd(
    request_id: String,
    decision: McpApprovalDecision,
    state: State<'_, AppState>,
) -> bool {
    state.mcp.respond_approval(&request_id, decision)
}

#[tauri::command]
pub fn mcp_list_pending_approvals_cmd(state: State<'_, AppState>) -> PendingApprovalSnapshot {
    state.mcp.list_pending_approvals()
}

#[tauri::command]
pub fn mcp_deny_all_pending_approvals_cmd(state: State<'_, AppState>) -> usize {
    state.mcp.deny_all_pending_approvals()
}

#[tauri::command]
pub fn mcp_approve_pending_batch_cmd(
    request_ids: Vec<String>,
    state: State<'_, AppState>,
) -> BatchApproveResult {
    state.mcp.approve_pending_batch(&request_ids)
}

#[tauri::command]
pub fn mcp_list_interactive_leases_cmd(state: State<'_, AppState>) -> Vec<InteractiveSessionLease> {
    state.mcp.list_interactive_leases()
}

#[tauri::command]
pub fn mcp_revoke_interactive_lease_cmd(
    client_id: String,
    session_id: String,
    state: State<'_, AppState>,
) -> bool {
    state.mcp.revoke_interactive_lease(&client_id, &session_id)
}

#[tauri::command]
pub fn mcp_list_clients_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<McpClientRecord>, FlipErrorPayload> {
    state.store.list_mcp_clients().map_err(map_err)
}

#[tauri::command]
pub fn mcp_update_client_scopes_cmd(
    client_id: String,
    scopes: Vec<String>,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    let filtered: Vec<String> = scopes
        .into_iter()
        .filter(|s| ALL_MCP_SCOPES.contains(&s.as_str()))
        .collect();
    state
        .store
        .update_mcp_client_scopes(&client_id, &filtered)
        .map_err(map_err)?;
    if !filtered.iter().any(|s| s == "sessions:exec") {
        state.mcp.clear_client_allowlist(&client_id);
    }
    Ok(())
}

#[tauri::command]
pub fn mcp_update_client_policy_cmd(
    client_id: String,
    policy: McpClientPolicyPatch,
    state: State<'_, AppState>,
) -> Result<McpClientRecord, FlipErrorPayload> {
    let updated = state
        .store
        .patch_mcp_client_policy(&client_id, policy)
        .map_err(map_err)?;
    // Immediately drop runtime trust & session allowlists so tightened policy takes effect now
    state.mcp.clear_client_allowlist(&client_id);
    Ok(updated)
}

#[tauri::command]
pub fn mcp_revoke_client_cmd(
    client_id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state.store.revoke_mcp_client(&client_id).map_err(map_err)?;
    state.mcp.clear_client_allowlist(&client_id);
    Ok(())
}

#[tauri::command]
pub fn mcp_list_audit_logs_cmd(
    limit: Option<usize>,
    filter: Option<McpAuditQueryFilter>,
    state: State<'_, AppState>,
) -> Result<Vec<McpAuditLogRecord>, FlipErrorPayload> {
    let mut query = filter.unwrap_or_default();
    if query.limit.is_none() {
        query.limit = Some(limit.unwrap_or(100));
    }
    let mut rows = state
        .store
        .list_mcp_audit_logs_filtered(&query)
        .map_err(map_err)?;
    let diffs = state.mcp.runtime_diffs();
    for row in &mut rows {
        row.has_runtime_diff = diffs.contains(&row.id);
    }
    Ok(rows)
}

#[tauri::command]
pub fn mcp_get_runtime_diff_cmd(
    audit_id: String,
    state: State<'_, AppState>,
) -> Option<RuntimeDiffRecord> {
    state.mcp.runtime_diffs().get(&audit_id)
}

#[tauri::command]
pub fn mcp_clear_audit_logs_cmd(state: State<'_, AppState>) -> Result<(), FlipErrorPayload> {
    state.mcp.runtime_diffs().clear();
    state.store.clear_mcp_audit_logs().map_err(map_err)
}

#[tauri::command]
pub fn mcp_generate_client_config_cmd(
    client: String,
) -> Result<McpClientConfigSnippet, FlipErrorPayload> {
    generate_client_config_snippet(&client).map_err(map_err)
}

#[tauri::command]
pub fn mcp_inspect_client_configs_cmd() -> Result<Vec<McpClientInstallStatus>, FlipErrorPayload> {
    inspect_client_configs().map_err(map_err)
}

#[tauri::command]
pub fn mcp_preview_client_config_apply_cmd(
    client: String,
    remove: Option<bool>,
) -> Result<McpClientConfigPreview, FlipErrorPayload> {
    preview_client_config_apply(&client, remove.unwrap_or(false)).map_err(map_err)
}

#[tauri::command]
pub fn mcp_apply_client_config_cmd(
    client: String,
    remove: Option<bool>,
) -> Result<McpClientConfigApplyResult, FlipErrorPayload> {
    apply_client_config(&client, remove.unwrap_or(false)).map_err(map_err)
}

#[tauri::command]
pub async fn mcp_test_handshake_cmd(
    state: State<'_, AppState>,
) -> Result<McpHandshakeReport, FlipErrorPayload> {
    let server_enabled = state
        .store
        .get_settings()
        .map(|s| s.mcp.server_enabled)
        .unwrap_or(false);
    let status = state.mcp.status();
    Ok(run_mcp_handshake_test(&state.paths.data_dir, server_enabled, &status).await)
}

#[tauri::command]
pub fn mcp_list_servers_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<McpServerRecord>, FlipErrorPayload> {
    state.store.list_mcp_servers().map_err(map_err)
}

#[tauri::command]
pub fn mcp_save_server_cmd(
    input: McpServerInput,
    state: State<'_, AppState>,
) -> Result<McpServerRecord, FlipErrorPayload> {
    state.store.save_mcp_server(&input).map_err(map_err)
}

#[tauri::command]
pub fn mcp_delete_server_cmd(
    id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state.store.delete_mcp_server(&id).map_err(map_err)
}

#[tauri::command]
pub async fn mcp_health_check_server_cmd(
    id: String,
    state: State<'_, AppState>,
) -> Result<McpServerHealthReport, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    health_check_mcp_server(&store, &id).await.map_err(map_err)
}

#[tauri::command]
pub fn mcp_export_servers_json_cmd(state: State<'_, AppState>) -> Result<String, FlipErrorPayload> {
    export_mcp_servers_json(&state.store).map_err(map_err)
}

#[tauri::command]
pub fn mcp_import_servers_json_cmd(
    raw_json: String,
    state: State<'_, AppState>,
) -> Result<McpServerImportResult, FlipErrorPayload> {
    let (imported, warnings) = import_mcp_servers_json(&state.store, &raw_json).map_err(map_err)?;
    Ok(McpServerImportResult { imported, warnings })
}

#[tauri::command]
pub fn list_secret_names_cmd(state: State<'_, AppState>) -> Result<Vec<String>, FlipErrorPayload> {
    let names = state.store.list_secret_names().map_err(map_err)?;
    Ok(names
        .into_iter()
        .filter(|n| !n.starts_with("__flip_"))
        .collect())
}

#[tauri::command]
pub fn set_named_secret_cmd(
    name: String,
    value: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("__flip_")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(FlipError::InvalidArgument(
            "secret name must contain only ASCII letters, digits, '_', '-', or '.' (and not start with '__flip_')"
                .into(),
        )
        .to_payload());
    }
    if value.is_empty() {
        return Err(FlipError::InvalidArgument("secret value cannot be empty".into()).to_payload());
    }
    state
        .store
        .set_secret(trimmed, value.as_bytes())
        .map_err(map_err)
}

#[tauri::command]
pub fn delete_named_secret_cmd(
    name: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    let trimmed = name.trim();
    if trimmed.starts_with("__flip_") {
        return Err(
            FlipError::InvalidArgument("cannot delete reserved internal secret".into())
                .to_payload(),
        );
    }
    state.store.delete_secret(trimmed).map_err(map_err)
}

// =========================================================================
// Phase 3: Built-in BYO-Key AI Assistant & External MCP Tool Execution
// =========================================================================

#[tauri::command]
pub fn ai_get_status_cmd(state: State<'_, AppState>) -> Result<AiStatus, FlipErrorPayload> {
    ai_get_status(&state.store).map_err(map_err)
}

#[tauri::command]
pub fn ai_set_api_key_cmd(
    api_key: String,
    state: State<'_, AppState>,
) -> Result<AiStatus, FlipErrorPayload> {
    ai_set_api_key(&state.store, &api_key).map_err(map_err)
}

#[tauri::command]
pub fn ai_clear_api_key_cmd(state: State<'_, AppState>) -> Result<AiStatus, FlipErrorPayload> {
    ai_clear_api_key(&state.store).map_err(map_err)
}

#[tauri::command]
pub fn ai_preview_outbound_cmd(
    request: AiPreviewOutboundRequest,
    state: State<'_, AppState>,
) -> Result<AiOutboundPreviewResponse, FlipErrorPayload> {
    ai_preview_outbound(&state.store, &state.ai_gate, request).map_err(map_err)
}

#[tauri::command]
pub async fn ai_generate_command_cmd(
    request: AiGenerateCommandRequest,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<AiGenerateCommandResponse, FlipErrorPayload> {
    let app_c = app.clone();
    ai_generate_command_streaming_with_gate(
        &state.store,
        Some(&state.ai_gate),
        request,
        true,
        move |delta| {
            let _ = app_c.emit(
                "ai_stream_delta",
                serde_json::json!({ "mode": "generate", "delta": delta }),
            );
        },
    )
    .await
    .map_err(map_err)
}

#[tauri::command]
pub async fn ai_explain_selection_cmd(
    request: AiExplainSelectionRequest,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<AiExplainSelectionResponse, FlipErrorPayload> {
    let app_c = app.clone();
    ai_explain_selection_streaming_with_gate(
        &state.store,
        Some(&state.ai_gate),
        request,
        true,
        move |delta| {
            let _ = app_c.emit(
                "ai_stream_delta",
                serde_json::json!({ "mode": "explain", "delta": delta }),
            );
        },
    )
    .await
    .map_err(map_err)
}

#[tauri::command]
pub async fn ai_test_connection_cmd(
    profile_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<AiConnectionTestResult, FlipErrorPayload> {
    ai_test_connection(&state.store, profile_id.as_deref())
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn mcp_list_external_tools_cmd(
    state: State<'_, AppState>,
) -> Result<ExternalMcpToolListResult, FlipErrorPayload> {
    list_enabled_external_mcp_tools(&state.store)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn mcp_call_external_tool_cmd(
    server_id: String,
    tool_name: String,
    arguments: serde_json::Value,
    state: State<'_, AppState>,
) -> Result<ExternalMcpToolCallResult, FlipErrorPayload> {
    call_external_mcp_tool(&state.store, &server_id, &tool_name, arguments)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn ai_list_builtin_tools_cmd() -> Vec<ExternalMcpToolFull> {
    ai_builtin_readonly_tools()
}

#[tauri::command]
pub async fn ai_run_builtin_tool_cmd(
    session_id: Option<String>,
    host_id: Option<String>,
    tool_name: String,
    arguments: serde_json::Value,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<ExternalMcpToolCallResult, FlipErrorPayload> {
    ai_run_builtin_tool(
        &state.store,
        &state.sessions,
        window.label(),
        session_id.as_deref(),
        host_id.as_deref(),
        &tool_name,
        arguments,
    )
    .await
    .map_err(map_err)
}

#[tauri::command]
pub fn build_fault_handoff_cmd(
    source: FaultHandoffSource,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<FaultHandoffBundle, FlipErrorPayload> {
    build_fault_handoff_bundle(
        &state.store,
        &state.sessions,
        &state.cluster,
        window.label(),
        source,
    )
    .map_err(map_err)
}
