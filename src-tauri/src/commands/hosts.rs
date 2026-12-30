#[allow(unused_imports)]
use super::*;

// =========================================================================
// M2 CRUD: Hosts, Groups, Identities, SSH Keys, Known Hosts, Chains, Snippets
// =========================================================================

#[tauri::command]
pub fn list_groups(state: State<'_, AppState>) -> Result<Vec<GroupRecord>, FlipErrorPayload> {
    state.store.list_groups().map_err(map_err)
}

#[tauri::command]
pub fn save_group(
    input: GroupInput,
    state: State<'_, AppState>,
) -> Result<GroupRecord, FlipErrorPayload> {
    state.store.save_group(&input).map_err(map_err)
}

#[tauri::command]
pub fn delete_group(id: String, state: State<'_, AppState>) -> Result<(), FlipErrorPayload> {
    state.store.delete_group(&id).map_err(map_err)
}

#[tauri::command]
pub fn list_hosts(state: State<'_, AppState>) -> Result<Vec<HostRecord>, FlipErrorPayload> {
    state.store.list_hosts().map_err(map_err)
}

#[tauri::command]
pub fn save_host(
    input: HostInput,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<HostRecord, FlipErrorPayload> {
    let saved = state.store.save_host(&input).map_err(map_err)?;
    crate::tray::refresh_tray_if_enabled(&app);
    Ok(saved)
}

#[tauri::command]
pub fn delete_host(
    id: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state.store.delete_host(&id).map_err(map_err)?;
    crate::tray::refresh_tray_if_enabled(&app);
    Ok(())
}

#[tauri::command]
pub fn resolve_host_config(
    host_id: String,
    state: State<'_, AppState>,
) -> Result<MergedHostConfig, FlipErrorPayload> {
    state
        .store
        .resolve_merged_host_config(&host_id)
        .map_err(map_err)
}

#[tauri::command]
pub fn list_unclassified_hosts_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<HostEnvSuggestion>, FlipErrorPayload> {
    state
        .store
        .list_unclassified_hosts_with_suggestions()
        .map_err(map_err)
}

#[tauri::command]
pub fn batch_update_host_governance_cmd(
    updates: Vec<HostGovernanceUpdateItem>,
    state: State<'_, AppState>,
) -> Result<usize, FlipErrorPayload> {
    state
        .store
        .batch_update_host_governance(&updates)
        .map_err(map_err)
}

#[tauri::command]
pub fn list_identities(
    state: State<'_, AppState>,
) -> Result<Vec<IdentityRecord>, FlipErrorPayload> {
    state.store.list_identities().map_err(map_err)
}

#[tauri::command]
pub fn save_identity(
    input: IdentityInput,
    state: State<'_, AppState>,
) -> Result<IdentityRecord, FlipErrorPayload> {
    state.store.save_identity(&input).map_err(map_err)
}

#[tauri::command]
pub fn delete_identity(id: String, state: State<'_, AppState>) -> Result<(), FlipErrorPayload> {
    state.store.delete_identity(&id).map_err(map_err)
}

#[tauri::command]
pub fn list_ssh_keys(state: State<'_, AppState>) -> Result<Vec<SshKeyRecord>, FlipErrorPayload> {
    state.store.list_ssh_keys().map_err(map_err)
}

#[tauri::command]
pub async fn import_ssh_key(
    input: SshKeyImportInput,
    state: State<'_, AppState>,
) -> Result<SshKeyRecord, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    tauri::async_runtime::spawn_blocking(move || store.import_ssh_key(&input))
        .await
        .map_err(|e| FlipError::Crypto(format!("task join error: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub async fn generate_ssh_key(
    input: SshKeyGenerateInput,
    state: State<'_, AppState>,
) -> Result<SshKeyRecord, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    tauri::async_runtime::spawn_blocking(move || store.generate_ssh_key(&input))
        .await
        .map_err(|e| FlipError::Crypto(format!("task join error: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub fn delete_ssh_key(id: String, state: State<'_, AppState>) -> Result<(), FlipErrorPayload> {
    state.store.delete_ssh_key(&id).map_err(map_err)
}

#[tauri::command]
pub fn list_known_hosts(
    state: State<'_, AppState>,
) -> Result<Vec<KnownHostRecord>, FlipErrorPayload> {
    let sys_path = default_system_known_hosts_path();
    list_combined_known_hosts(&state.store, sys_path.as_deref()).map_err(map_err)
}

#[tauri::command]
pub fn delete_known_host(id: String, state: State<'_, AppState>) -> Result<(), FlipErrorPayload> {
    if id.starts_with("system-") {
        return Err(FlipError::InvalidArgument(
            "system ~/.ssh/known_hosts entries are read-only".into(),
        )
        .to_payload());
    }
    state.store.delete_known_host(&id).map_err(map_err)
}

#[tauri::command]
pub fn list_host_chains(
    state: State<'_, AppState>,
) -> Result<Vec<HostChainRecord>, FlipErrorPayload> {
    state.store.list_host_chains().map_err(map_err)
}

#[tauri::command]
pub fn save_host_chain(
    id: Option<String>,
    label: String,
    hop_host_ids: Vec<String>,
    state: State<'_, AppState>,
) -> Result<HostChainRecord, FlipErrorPayload> {
    state
        .store
        .save_host_chain(id, &label, &hop_host_ids)
        .map_err(map_err)
}

#[tauri::command]
pub fn delete_host_chain(id: String, state: State<'_, AppState>) -> Result<(), FlipErrorPayload> {
    state.store.delete_host_chain(&id).map_err(map_err)
}

#[tauri::command]
pub fn list_snippets(state: State<'_, AppState>) -> Result<Vec<SnippetRecord>, FlipErrorPayload> {
    state.store.list_snippets().map_err(map_err)
}

#[tauri::command]
pub fn save_snippet(
    input: SnippetInput,
    state: State<'_, AppState>,
) -> Result<SnippetRecord, FlipErrorPayload> {
    state.store.save_snippet(&input).map_err(map_err)
}

#[tauri::command]
pub fn delete_snippet(id: String, state: State<'_, AppState>) -> Result<(), FlipErrorPayload> {
    state.store.delete_snippet(&id).map_err(map_err)
}

// =========================================================================
// ~/.ssh/config Importer
// =========================================================================

#[tauri::command]
pub async fn preview_ssh_config_import(
    path: Option<String>,
    state: State<'_, AppState>,
) -> Result<SshConfigImportPreview, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    tauri::async_runtime::spawn_blocking(move || {
        let pb = path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        preview_ssh_config_with_store(&store, pb.as_deref(), None)
    })
    .await
    .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
    .map_err(map_err)
}

#[tauri::command]
pub async fn apply_ssh_config_import_cmd(
    path: Option<String>,
    selected_aliases: Option<Vec<String>>,
    key_storage_mode: KeyStorageMode,
    duplicate_strategy: Option<SshImportDuplicateStrategy>,
    per_alias_strategy: Option<BTreeMap<String, SshImportDuplicateStrategy>>,
    state: State<'_, AppState>,
) -> Result<SshConfigImportResult, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    tauri::async_runtime::spawn_blocking(move || {
        let pb = path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        apply_ssh_config_import_with_options(
            &store,
            pb.as_deref(),
            None,
            selected_aliases.as_deref(),
            key_storage_mode,
            duplicate_strategy.unwrap_or(SshImportDuplicateStrategy::Skip),
            per_alias_strategy.as_ref(),
        )
    })
    .await
    .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
    .map_err(map_err)
}

#[tauri::command]
pub fn preview_putty_import_cmd(
    reg_path: String,
    state: State<'_, AppState>,
) -> Result<PuttyImportPreview, FlipErrorPayload> {
    preview_putty_reg_import(&state.store, &reg_path).map_err(map_err)
}

#[tauri::command]
pub fn apply_putty_import_cmd(
    reg_path: String,
    state: State<'_, AppState>,
) -> Result<PuttyImportResult, FlipErrorPayload> {
    apply_putty_reg_import(&state.store, &reg_path).map_err(map_err)
}

#[tauri::command]
pub fn preview_known_hosts_import_cmd(
    custom_path: Option<String>,
    state: State<'_, AppState>,
) -> Result<KnownHostsImportPreview, FlipErrorPayload> {
    preview_known_hosts_file_import(&state.store, custom_path.as_deref()).map_err(map_err)
}

#[tauri::command]
pub fn apply_known_hosts_import_cmd(
    custom_path: Option<String>,
    as_system_source: bool,
    state: State<'_, AppState>,
) -> Result<KnownHostsImportResult, FlipErrorPayload> {
    apply_known_hosts_file_import(&state.store, custom_path.as_deref(), as_system_source)
        .map_err(map_err)
}

#[tauri::command]
pub fn list_ssh_certificates_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<SshCertificateRecord>, FlipErrorPayload> {
    state.store.list_all_ssh_certificates().map_err(map_err)
}

#[tauri::command]
pub fn save_ssh_certificate_cmd(
    ssh_key_id: String,
    label: String,
    certificate: String,
    state: State<'_, AppState>,
) -> Result<SshCertificateRecord, FlipErrorPayload> {
    state
        .store
        .save_ssh_certificate(&ssh_key_id, &label, &certificate)
        .map_err(map_err)
}

#[tauri::command]
pub fn delete_ssh_certificate_cmd(
    id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state.store.delete_ssh_certificate(&id).map_err(map_err)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnippetExpandPreview {
    pub resolved: String,
    pub unresolved_vars: Vec<String>,
    pub substituted_count: usize,
}

#[tauri::command]
pub fn expand_snippet_preview_cmd(
    script: String,
    host_label: Option<String>,
    host_address: Option<String>,
    host_username: Option<String>,
    session_cwd: Option<String>,
) -> SnippetExpandPreview {
    let mut out = String::with_capacity(script.len());
    let mut unresolved = Vec::new();
    let mut substituted = 0usize;
    let bytes = script.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'{'
            && let Some(rel_end) = script[i + 2..].find('}')
        {
            let token = &script[i + 2..i + 2 + rel_end];
            let replacement: Option<String> = match token {
                "host.label" => host_label.clone(),
                "host.address" => host_address.clone(),
                "host.username" => host_username.clone(),
                "session.cwd" => session_cwd.clone(),
                other if other.starts_with("env:") => {
                    let var_name = &other["env:".len()..];
                    // Block obvious secret env names from accidental expansion
                    let upper = var_name.to_ascii_uppercase();
                    if var_name.is_empty()
                        || upper.contains("SECRET")
                        || upper.contains("TOKEN")
                        || upper.contains("PASSWORD")
                        || upper.contains("PASSPHRASE")
                        || upper.contains("PRIVATE_KEY")
                    {
                        None
                    } else {
                        std::env::var(var_name).ok()
                    }
                }
                _ => None,
            };
            if let Some(val) = replacement {
                out.push_str(&val);
                substituted += 1;
            } else {
                let raw = format!("${{{token}}}");
                if !unresolved.contains(&raw) {
                    unresolved.push(raw.clone());
                }
                out.push_str(&raw);
            }
            i += 2 + rel_end + 1;
            continue;
        }
        let ch = script[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    SnippetExpandPreview {
        resolved: out,
        unresolved_vars: unresolved,
        substituted_count: substituted,
    }
}

#[tauri::command]
pub async fn list_ssh_agents_cmd() -> Result<Vec<SshAgentOption>, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(discover_ssh_agents)
        .await
        .map_err(|e| FlipError::Storage(format!("SSH agent discovery failed: {e}")).to_payload())
}

#[tauri::command]
pub fn list_ssh_certificate_summaries_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<SshCertificateSummary>, FlipErrorPayload> {
    let certs = state.store.list_all_ssh_certificates().map_err(map_err)?;
    Ok(certs.iter().map(summarize_certificate).collect())
}

#[tauri::command]
pub fn apply_group_defaults_to_members_cmd(
    group_id: String,
    include_subgroups: Option<bool>,
    clear_username: Option<bool>,
    clear_ssh_key: Option<bool>,
    clear_identity: Option<bool>,
    clear_password: Option<bool>,
    state: State<'_, AppState>,
) -> Result<usize, FlipErrorPayload> {
    state
        .store
        .apply_group_defaults_to_members(
            &group_id,
            include_subgroups.unwrap_or(true),
            clear_username.unwrap_or(false),
            clear_ssh_key.unwrap_or(false),
            clear_identity.unwrap_or(false),
            clear_password.unwrap_or(false),
        )
        .map_err(map_err)
}

#[tauri::command]
pub fn preview_termius_csv_import_cmd(
    csv_path: String,
    state: State<'_, AppState>,
) -> Result<TermiusImportPreview, FlipErrorPayload> {
    preview_termius_csv_import(&state.store, &csv_path).map_err(map_err)
}

#[tauri::command]
pub fn apply_termius_csv_import_cmd(
    csv_path: String,
    skip_existing: bool,
    selected_indices: Option<Vec<usize>>,
    state: State<'_, AppState>,
) -> Result<TermiusImportResult, FlipErrorPayload> {
    apply_termius_csv_import(&state.store, &csv_path, skip_existing, selected_indices)
        .map_err(map_err)
}

#[tauri::command]
pub fn export_ssh_private_key_cmd(
    key_id: String,
    dest_path: String,
    state: State<'_, AppState>,
) -> Result<String, FlipErrorPayload> {
    state
        .store
        .export_ssh_private_key(&key_id, &dest_path)
        .map_err(map_err)
}

#[tauri::command]
pub fn batch_move_hosts_to_group_cmd(
    host_ids: Vec<String>,
    group_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<usize, FlipErrorPayload> {
    state
        .store
        .batch_move_hosts_to_group(&host_ids, group_id.as_deref())
        .map_err(map_err)
}

#[tauri::command]
pub fn batch_delete_hosts_cmd(
    host_ids: Vec<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<usize, FlipErrorPayload> {
    let deleted = state.store.batch_delete_hosts(&host_ids).map_err(map_err)?;
    crate::tray::refresh_tray_if_enabled(&app);
    Ok(deleted)
}

#[tauri::command]
pub fn toggle_host_favorite_cmd(
    host_id: String,
    is_favorite: bool,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<HostRecord, FlipErrorPayload> {
    let rec = state
        .store
        .toggle_host_favorite(&host_id, is_favorite)
        .map_err(map_err)?;
    crate::tray::refresh_tray_if_enabled(&app);
    Ok(rec)
}

#[tauri::command]
pub fn batch_update_host_tags_cmd(
    host_ids: Vec<String>,
    add_tags: Vec<String>,
    remove_tags: Vec<String>,
    state: State<'_, AppState>,
) -> Result<usize, FlipErrorPayload> {
    state
        .store
        .batch_update_host_tags(&host_ids, &add_tags, &remove_tags)
        .map_err(map_err)
}

#[tauri::command]
pub fn get_ops_knowledge_cmd(
    scope_type: String,
    scope_id: String,
    state: State<'_, AppState>,
) -> Result<Option<OpsKnowledgeRecord>, FlipErrorPayload> {
    let st = OpsKnowledgeScopeType::parse(&scope_type).map_err(map_err)?;
    state
        .store
        .get_ops_knowledge(st, &scope_id)
        .map_err(map_err)
}

#[tauri::command]
pub fn save_ops_knowledge_cmd(
    input: OpsKnowledgeInput,
    state: State<'_, AppState>,
) -> Result<OpsKnowledgeRecord, FlipErrorPayload> {
    state.store.save_ops_knowledge(&input).map_err(map_err)
}

#[tauri::command]
pub fn delete_ops_knowledge_cmd(
    scope_type: String,
    scope_id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    let st = OpsKnowledgeScopeType::parse(&scope_type).map_err(map_err)?;
    state
        .store
        .delete_ops_knowledge(st, &scope_id)
        .map_err(map_err)
}

#[tauri::command]
pub fn resolve_host_ops_knowledge_cmd(
    host_id: String,
    state: State<'_, AppState>,
) -> Result<ResolvedHostOpsKnowledge, FlipErrorPayload> {
    state
        .store
        .resolve_host_ops_knowledge(&host_id)
        .map_err(map_err)
}

#[tauri::command]
pub fn move_group_cmd(
    group_id: String,
    target_parent_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<GroupRecord, FlipErrorPayload> {
    state
        .store
        .move_group(&group_id, target_parent_id.as_deref())
        .map_err(map_err)
}

#[tauri::command]
pub fn clone_group_cmd(
    source_group_id: String,
    target_parent_id: Option<String>,
    include_hosts: bool,
    include_subgroups: bool,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CloneGroupResult, FlipErrorPayload> {
    let res = state
        .store
        .clone_group(
            &source_group_id,
            target_parent_id.as_deref(),
            include_hosts,
            include_subgroups,
        )
        .map_err(map_err)?;
    crate::tray::refresh_tray_if_enabled(&app);
    Ok(res)
}

#[tauri::command]
pub fn batch_update_host_ssh_config_cmd(
    host_ids: Vec<String>,
    patch: BatchHostSshPatch,
    state: State<'_, AppState>,
) -> Result<usize, FlipErrorPayload> {
    state
        .store
        .batch_update_host_ssh_config(&host_ids, &patch)
        .map_err(map_err)
}

#[tauri::command]
pub async fn probe_hosts_tcp_cmd(
    host_ids: Vec<String>,
    timeout_ms: Option<u64>,
    state: State<'_, AppState>,
) -> Result<Vec<HostTcpProbeResult>, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    Ok(probe_hosts_tcp(store, host_ids, timeout_ms).await)
}

#[tauri::command]
pub async fn test_host_connection_cmd(
    request: HostTestConnectionRequest,
    state: State<'_, AppState>,
) -> Result<HostTestConnectionResult, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    test_host_connection(store, request).await.map_err(map_err)
}

#[tauri::command]
pub fn render_hosts_ssh_config_cmd(
    host_ids: Option<Vec<String>>,
    state: State<'_, AppState>,
) -> Result<String, FlipErrorPayload> {
    render_hosts_ssh_config(&state.store, host_ids.as_deref()).map_err(map_err)
}

// =========================================================================
// Phase 3: Zero-Public-IP Cloud Proxy Templates & Dynamic Host Import
// =========================================================================

#[tauri::command]
pub async fn cloud_list_proxy_templates_cmd() -> Result<Vec<CloudProxyTemplate>, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(list_cloud_proxy_templates)
        .await
        .map_err(|e| FlipError::Storage(format!("cloud template listing failed: {e}")).to_payload())
}

#[tauri::command]
pub async fn cloud_cli_status_cmd(
    provider: CloudProviderKind,
) -> Result<CloudCliStatus, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(move || cloud_cli_status(provider))
        .await
        .map_err(|e| FlipError::Storage(format!("cloud CLI check failed: {e}")).to_payload())
}

#[tauri::command]
pub async fn install_cloud_cli_cmd(
    provider: CloudProviderKind,
) -> Result<CloudCliStatus, FlipErrorPayload> {
    install_cloud_cli(provider).await.map_err(map_err)
}

#[tauri::command]
pub async fn cloud_discover_instances_cmd(
    req: CloudDiscoverRequest,
) -> Result<CloudDiscoveryResult, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(move || discover_cloud_instances(&req))
        .await
        .map_err(|e| FlipError::Storage(format!("cloud discovery task failed: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub fn cloud_import_instances_cmd(
    req: CloudImportRequest,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CloudImportResult, FlipErrorPayload> {
    let res = import_cloud_instances(&state.store, &req).map_err(map_err)?;
    crate::tray::refresh_tray_if_enabled(&app);
    Ok(res)
}
