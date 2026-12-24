use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use flip_core::ai::{
    AiExplainSelectionRequest, AiExplainSelectionResponse, AiGenerateCommandRequest,
    AiGenerateCommandResponse, AiOutboundGate, AiOutboundPreviewResponse, AiPreviewOutboundRequest,
    AiStatus, FaultHandoffBundle, FaultHandoffSource, ai_clear_api_key,
    ai_explain_selection_with_gate, ai_generate_command_with_gate, ai_get_status,
    ai_preview_outbound, ai_set_api_key, build_fault_handoff_bundle, validate_ai_base_url,
};
use flip_core::bundle::{
    BundleValidationReport, ExportOptions, ExportResult, ExportSensitiveSummary,
    ImportExecutionResult, ImportPreviewReport, ImportStrategy, export_bundle, export_hosts_list,
    import_bundle_with_options, preview_export_summary, preview_import_bundle, validate_bundle,
    write_atomic_0600,
};
use flip_core::cli_install::{
    CliInstallScope, CliInstallStatus, get_cli_install_status, install_cli_entry,
    uninstall_cli_entry,
};
use flip_core::cluster::health::{
    ClusterHealthReport, ClusterHealthRequest, HealthThresholds, collect_cluster_health,
};
use flip_core::cluster::patch::{
    ClusterPatchExecutionReport, ClusterPatchSpec, ExecutePreparedPatchRequest,
    ManualRollbackReport, PendingVerifyRecord, PrepareClusterPatchRequest, PreparedPatchPreview,
    RollbackBatchSummary, RollbackInitiator,
};
use flip_core::cluster::runner::{
    ClusterManager, ClusterRunRequest, ClusterTaskSnapshot, DEFAULT_CLUSTER_CONCURRENCY,
    MAX_CLUSTER_CONCURRENCY,
};
use flip_core::cluster::structured::{
    BuiltInClusterPreset, ClusterCsvExportMode, builtin_cluster_presets, export_cluster_report_csv,
};
use flip_core::cluster::{
    ClusterActor, ClusterCallSource, ClusterExecMode, ClusterOperationKind, ClusterStrategy,
    ClusterTaskAuthorization, ClusterTaskReport, FrozenTargetSet, sha256_hex_str,
};
use flip_core::crypto::VaultStatus;
use flip_core::discovery::{
    ContainerDiscoveryResult, ContainerExecRequest, SshAgentOption, TailscaleDiscoveryResult,
    discover_containers, discover_ssh_agents, discover_tailscale_peers,
};
use flip_core::error::{FlipError, FlipErrorPayload, FlipResult};
use flip_core::mcp::ALL_MCP_SCOPES;
use flip_core::mcp::client::{
    ExternalMcpToolCallResult, ExternalMcpToolListResult, McpServerHealthReport,
    call_external_mcp_tool, export_mcp_servers_json, health_check_mcp_server,
    import_mcp_servers_json, list_enabled_external_mcp_tools,
};
use flip_core::mcp::config_gen::{McpClientConfigSnippet, generate_client_config_snippet};
use flip_core::mcp::control::{
    BatchApproveResult, InteractiveSessionLease, McpApprovalDecision, McpRuntime,
    McpServerRuntimeStatus, PendingApprovalSnapshot,
};
use flip_core::mcp::runtime_diff::RuntimeDiffRecord;
use flip_core::mcp::store::{
    McpAuditInsert, McpAuditLogRecord, McpAuditQueryFilter, McpClientPolicyPatch, McpClientRecord,
    McpServerInput,
};
use flip_core::mosh::{MoshAvailability, MoshConnectRequest, check_mosh_availability};
use flip_core::paths::{AdvisoryLock, FlipPaths};
use flip_core::pf::{EphemeralForwardInfo, PortForwardManager, PortForwardState};
use flip_core::pty::buffer::AttachSnapshotMeta;
use flip_core::pty::{LocalPtyOptions, detect_default_shell, list_available_shells};
use flip_core::recording::{
    RecordingGroupRecord, RecordingIndexResult, RecordingPlaybackSlice, SessionLogRecord,
    delete_empty_session_logs, delete_recording_group, delete_session_log, export_asciicast_v3,
    export_recording_group_html, list_recording_groups, list_session_logs, read_session_log_events,
    read_session_log_index, rename_recording_group, rename_session_log, upsert_recording_group,
};
use flip_core::recovery::{RecoveryOrchestrator, RecoveryProgressEvent, RecoveryTrigger};
use flip_core::redact::{RedactionResult, redact_text};
use flip_core::serial::{SerialConnectRequest, SerialPortInfo, list_serial_ports};
use flip_core::session::{
    AutomatedInputDispatchResult, AutomatedInputOrigin, LiveBlockSearchHit, LiveBlockSearchQuery,
    LiveWindowLayoutSaveResult, LiveWindowLayoutSnapshot, MAX_FRAME_BYTES, MAX_MEDIA_PREVIEW_BYTES,
    MediaPreviewKind, PathCompletionResult, SessionInfo, SessionManager, SessionPathStat,
    SessionTextPreview, read_local_text_preview_file, validate_local_file_open_safe,
};
use flip_core::sftp::{
    DEFAULT_EDITOR_MAX_BYTES, RemoteEditHandle, RemoteTextFile, SaveRemoteEditResult,
    SftpBatchTransferResult, SftpConflictCheckItem, SftpConflictEntry, SftpConflictPolicy,
    SftpEntry, SftpManager, SftpSafeWriteOptions, SftpSessionInfo, SftpTransferProgress,
    SftpWriteCaller, TransferDirection, WriteRemoteTextResult,
};
use flip_core::shell_integration::osc::{CommandBlock, CommandBlockDetail};
use flip_core::ssh::config_import::{
    SshConfigImportPreview, SshConfigImportResult, SshImportDuplicateStrategy,
    apply_ssh_config_import_with_options, preview_ssh_config_with_store,
};
use flip_core::ssh::known_hosts::{
    KnownHostsImportPreview, KnownHostsImportResult, apply_known_hosts_file_import,
    default_system_known_hosts_path, list_combined_known_hosts, preview_known_hosts_file_import,
};
use flip_core::ssh::putty_import::{
    PuttyImportPreview, PuttyImportResult, apply_putty_reg_import, preview_putty_reg_import,
};
use flip_core::ssh::stats::{RemoteHostStats, SshCertificateSummary, summarize_certificate};
use flip_core::ssh::termius_import::{
    TermiusImportPreview, TermiusImportResult, apply_termius_csv_import,
    preview_termius_csv_import,
};
use flip_core::ssh::types::{AuthPromptResponse, ConnectionLogEntry, SshConnectRequest};
use flip_core::store::entities::{
    GroupInput, GroupRecord, HostChainRecord, HostEnvSuggestion, HostGovernanceUpdateItem,
    HostInput, HostRecord, IdentityInput, IdentityRecord, KeyStorageMode, KnownHostRecord,
    MergedHostConfig, PortForwardRuleRecord, SftpResumeCheckpointRecord, SnippetInput,
    SnippetRecord, SshCertificateRecord, SshKeyGenerateInput, SshKeyImportInput, SshKeyRecord,
    TempProtectionUnlockStatus,
};
use flip_core::store::history::CommandHistoryRecord;
use flip_core::store::knowledge::{
    OpsKnowledgeInput, OpsKnowledgeRecord, OpsKnowledgeScopeType, ResolvedHostOpsKnowledge,
};
use flip_core::store::settings::{AppSettings, ThemeDefinition, parse_external_theme_json};
use flip_core::store::{McpServerRecord, Store, WorkspaceRecord, new_uuid_v7};
use flip_core::sync::{
    IcloudSyncReport, IcloudSyncStatus, clear_icloud_sync_passphrase, icloud_sync_now,
    icloud_sync_pull, icloud_sync_push, inspect_icloud_sync, set_icloud_sync_passphrase,
};
use flip_core::updater::{
    UpdateCheckResult, UpdateDownloadResult, check_for_updates, download_verified_update,
};
use serde::Serialize;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Emitter, State};

pub struct AppState {
    pub boot_time: Instant,
    pub baseline_webkit_pids: HashSet<u32>,
    pub paths: FlipPaths,
    pub _lock: Option<AdvisoryLock>,
    pub store: Arc<Store>,
    pub sessions: Arc<SessionManager>,
    pub sftp: Arc<SftpManager>,
    pub pf: Arc<PortForwardManager>,
    pub recovery: Arc<RecoveryOrchestrator>,
    pub mcp: Arc<McpRuntime>,
    pub cluster: Arc<ClusterManager>,
    pub ai_gate: Arc<AiOutboundGate>,
    pub media_previews: Arc<crate::media_preview::MediaPreviewStore>,
    pub allow_exit: Arc<AtomicBool>,
}

pub fn count_active_protected_work(state: &AppState) -> (usize, usize) {
    let active_remote = state
        .sessions
        .list_sessions()
        .into_iter()
        .filter(|s| {
            matches!(
                s.kind,
                flip_core::session::SessionKind::Ssh
                    | flip_core::session::SessionKind::Mosh
                    | flip_core::session::SessionKind::Serial
            ) && matches!(
                s.state,
                flip_core::session::SessionState::Running
                    | flip_core::session::SessionState::Starting
            )
        })
        .count();
    let active_tunnels = state
        .pf
        .list_states()
        .into_iter()
        .filter(|st| matches!(st.status, flip_core::pf::PfRuntimeStatus::Running))
        .count();
    (active_remote, active_tunnels)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpDirListing {
    pub path: String,
    pub entries: Vec<SftpEntry>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapState {
    pub version: &'static str,
    pub data_dir: String,
    pub settings: AppSettings,
    pub themes: Vec<ThemeDefinition>,
    pub vault: VaultStatus,
    pub workspace_layout: Option<String>,
    pub default_shell: String,
    pub available_shells: Vec<String>,
    pub smoke_mode: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachSessionResponse {
    pub info: SessionInfo,
    pub snapshot: AttachSnapshotMeta,
    pub attach_token: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeMetrics {
    pub uptime_ms: f64,
    pub rust_rss_mib: f64,
    pub webkit_rss_mib: f64,
    pub webkit_procs: usize,
    pub total_rss_mib: f64,
}

fn map_err(e: FlipError) -> FlipErrorPayload {
    e.to_payload()
}

pub fn list_webkit_pids_and_rss() -> Vec<(u32, f64)> {
    let out = Command::new("ps")
        .args(["-axo", "pid=,rss=,comm="])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default();
    let mut res = Vec::new();
    for line in out.lines() {
        if line.contains("com.apple.WebKit.") {
            let mut parts = line.split_whitespace();
            if let (Some(pid_s), Some(rss_s)) = (parts.next(), parts.next())
                && let (Ok(pid), Ok(rss_kb)) = (pid_s.parse::<u32>(), rss_s.parse::<f64>())
            {
                res.push((pid, rss_kb / 1024.0));
            }
        }
    }
    res
}

fn self_rss_mib() -> f64 {
    let pid = std::process::id().to_string();
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default();
    out.trim().parse::<f64>().unwrap_or(0.0) / 1024.0
}

// =========================================================================
// Bootstrap, Settings, Vault & Workspace
// =========================================================================

#[tauri::command]
pub fn get_bootstrap_state(state: State<'_, AppState>) -> Result<BootstrapState, FlipErrorPayload> {
    tracing::info!("ipc: get_bootstrap_state");
    let settings = state.store.get_settings().map_err(map_err)?;
    let themes = state.store.list_themes().map_err(map_err)?;
    let vault = state.store.vault_status();
    let workspace_layout = state.store.load_active_workspace().map_err(map_err)?;
    let smoke_mode = std::env::var("FLIP_M1_SMOKE").ok().as_deref() == Some("1");
    Ok(BootstrapState {
        version: env!("CARGO_PKG_VERSION"),
        data_dir: state.paths.data_dir.display().to_string(),
        settings,
        themes,
        vault,
        workspace_layout,
        default_shell: detect_default_shell(),
        available_shells: list_available_shells(),
        smoke_mode,
    })
}

#[tauri::command]
pub fn save_settings(
    settings: AppSettings,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<AppSettings, FlipErrorPayload> {
    let mut normalized = settings;
    normalized.terminal.font_size = normalized.terminal.font_size.clamp(9, 32);
    normalized.terminal.line_height = normalized.terminal.line_height.clamp(1.0, 2.2);
    normalized.terminal.scrollback = normalized.terminal.scrollback.clamp(500, 100_000);
    normalized.terminal.padding_px = normalized.terminal.padding_px.clamp(4, 28);
    let ac_mode = match normalized.terminal.autocomplete_mode.as_deref() {
        Some("ghost") => "ghost",
        Some("manual") => "manual",
        Some("off") => "off",
        _ => {
            if normalized.terminal.autocomplete_enabled {
                "ghost"
            } else {
                "off"
            }
        }
    };
    normalized.terminal.autocomplete_mode = Some(ac_mode.to_string());
    normalized.terminal.autocomplete_enabled = ac_mode != "off";
    normalized.terminal.paste_confirm_bytes =
        normalized.terminal.paste_confirm_bytes.clamp(256, 1_048_576);
    normalized.appearance.ui_font_size = normalized.appearance.ui_font_size.clamp(12, 16);
    normalized.highlight.rules.truncate(64);
    if !matches!(
        normalized.appearance.ui_style.as_str(),
        "obsidian" | "quartz" | "braun" | "zen"
    ) {
        normalized.appearance.ui_style = "obsidian".into();
    }
    if !matches!(
        normalized.appearance.ui_density.as_str(),
        "compact" | "comfortable" | "spacious"
    ) {
        normalized.appearance.ui_density = "comfortable".into();
    }
    if !matches!(
        normalized.appearance.tab_style.as_str(),
        "auto" | "pill" | "underline" | "machined"
    ) {
        normalized.appearance.tab_style = "auto".into();
    }
    normalized.ssh.keepalive_interval_secs = normalized.ssh.keepalive_interval_secs.min(600);
    normalized.ssh.keepalive_count_max = normalized.ssh.keepalive_count_max.clamp(1, 30);
    normalized.sftp.max_concurrent_transfers =
        normalized.sftp.max_concurrent_transfers.clamp(1, 8);
    normalized.recording.retention_days = normalized.recording.retention_days.clamp(1, 3650);
    normalized.recording.max_total_mib = normalized.recording.max_total_mib.clamp(64, 102_400);
    if !matches!(
        normalized.ai.provider.as_str(),
        "openai" | "anthropic" | "ollama" | "custom"
    ) {
        normalized.ai.provider = "openai".into();
    }
    if normalized.ai.api_key_secret_name.trim().is_empty() {
        normalized.ai.api_key_secret_name = "FLIP_AI_API_KEY".into();
    }
    if normalized.ai.enabled {
        normalized.ai.base_url = validate_ai_base_url(&normalized.ai.base_url).map_err(map_err)?;
    }
    state.store.save_settings(&normalized).map_err(map_err)?;
    state.sessions.refresh_custom_lenses();
    let _ = app.emit("settings_changed", &normalized);
    let app_tray = app.clone();
    let _ = app.run_on_main_thread(move || {
        crate::tray::sync_tray(&app_tray);
    });
    Ok(normalized)
}

#[tauri::command]
pub fn save_workspace(
    layout_json: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .store
        .save_active_workspace(&layout_json)
        .map_err(map_err)
}

#[tauri::command]
pub async fn unlock_vault_passphrase(
    passphrase: String,
    state: State<'_, AppState>,
) -> Result<VaultStatus, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    tauri::async_runtime::spawn_blocking(move || store.unlock_or_init_passphrase(&passphrase))
        .await
        .map_err(|e| FlipError::Crypto(format!("task join error: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub async fn rotate_vault_kek(state: State<'_, AppState>) -> Result<VaultStatus, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    tauri::async_runtime::spawn_blocking(move || store.rotate_keychain_kek())
        .await
        .map_err(|e| FlipError::Keychain(format!("task join error: {e}")).to_payload())?
        .map_err(map_err)
}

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
pub fn list_identities(state: State<'_, AppState>) -> Result<Vec<IdentityRecord>, FlipErrorPayload> {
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
pub fn list_known_hosts(state: State<'_, AppState>) -> Result<Vec<KnownHostRecord>, FlipErrorPayload> {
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
pub fn list_host_chains(state: State<'_, AppState>) -> Result<Vec<HostChainRecord>, FlipErrorPayload> {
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
                .send(InvokeResponseBody::Raw(snapshot_bytes[offset..end].to_vec()))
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
            if on_output.send(InvokeResponseBody::Raw(chunk.bytes)).is_err() {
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
    state.sessions.send_input(&session_id, data).map_err(map_err)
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
        .map_err(|e| FlipError::InvalidArgument(format!("local preview task failed: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub fn open_local_file_safe(path: String) -> Result<(), FlipErrorPayload> {
    let resolved = validate_local_file_open_safe(&path).map_err(map_err)?;
    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/open")
            .arg("--")
            .arg(&resolved)
            .spawn()
            .map_err(|e| FlipError::Io(e).to_payload())?;
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(&resolved).spawn();
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = resolved;
    }
    Ok(())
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
        .set_session_private_mode_async(&session_id, enabled, delete_prior_recording.unwrap_or(false))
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
    let sess_trim = session_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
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
pub fn sftp_close(sftp_id: String, state: State<'_, AppState>) -> Result<(), FlipErrorPayload> {
    state.sftp.close_sftp_session(&sftp_id).map_err(map_err)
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
    let (resolved, entries) = tauri::async_runtime::spawn_blocking(move || {
        SftpManager::list_local_dir(path.as_deref())
    })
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
    state
        .store
        .save_port_forward_rule(&rule)
        .map_err(map_err)?;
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
        .start_rule(Arc::clone(&state.store), rule, None, socks5_auth, prompt_req)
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
    state.sessions.stop_recording_async(&session_id).await.map_err(map_err)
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
        return Err(FlipError::InvalidArgument("destination path cannot be empty".into()).to_payload());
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
// M5 Encrypted Config Bundle (.flip), PuTTY/KnownHosts Import, Themes, Certs, Snippets
// =========================================================================

fn expand_user_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
    {
        return home.join(rest);
    }
    PathBuf::from(trimmed)
}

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
pub fn export_hosts_list_cmd(
    dest_path: String,
    format: String,
    state: State<'_, AppState>,
) -> Result<u64, FlipErrorPayload> {
    if dest_path.trim().is_empty() {
        return Err(
            FlipError::InvalidArgument("destination path cannot be empty".into()).to_payload(),
        );
    }
    let dest = expand_user_path(&dest_path);
    export_hosts_list(&state.store, &dest, &format).map_err(map_err)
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
pub fn list_themes_cmd(state: State<'_, AppState>) -> Result<Vec<ThemeDefinition>, FlipErrorPayload> {
    state.store.list_themes().map_err(map_err)
}

#[tauri::command]
pub fn import_theme_json_cmd(
    raw_json: String,
    state: State<'_, AppState>,
) -> Result<ThemeDefinition, FlipErrorPayload> {
    let parsed = parse_external_theme_json(&raw_json).map_err(map_err)?;
    state.store.save_custom_theme(&parsed).map_err(map_err)
}

#[tauri::command]
pub fn delete_custom_theme_cmd(
    theme_id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state.store.delete_custom_theme(&theme_id).map_err(map_err)
}

#[tauri::command]
pub fn export_theme_json_cmd(
    theme_id: String,
    dest_path: String,
    state: State<'_, AppState>,
) -> Result<u64, FlipErrorPayload> {
    if dest_path.trim().is_empty() {
        return Err(
            FlipError::InvalidArgument("destination path cannot be empty".into()).to_payload(),
        );
    }
    let theme = state
        .store
        .list_themes()
        .map_err(map_err)?
        .into_iter()
        .find(|t| t.id == theme_id)
        .ok_or_else(|| FlipError::NotFound(format!("theme not found: {theme_id}")))
        .map_err(map_err)?;
    let bytes = serde_json::to_vec_pretty(&theme)
        .map_err(|e| FlipError::Storage(e.to_string()))
        .map_err(map_err)?;
    let dest = expand_user_path(&dest_path);
    write_atomic_0600(&dest, &bytes).map_err(map_err)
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

// =========================================================================
// Safe OS Utilities & Runtime Metrics
// =========================================================================

#[tauri::command]
pub fn open_external_url(url: String) -> Result<(), FlipErrorPayload> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err(FlipError::InvalidArgument(
            "only http:// and https:// URLs may be opened".into(),
        )
        .to_payload());
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/open")
            .arg("--")
            .arg(trimmed)
            .spawn()
            .map_err(|e| FlipError::Io(e).to_payload())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn clipboard_read_text() -> Result<String, FlipErrorPayload> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/usr/bin/pbpaste")
            .env("LANG", "en_US.UTF-8")
            .output()
            .map_err(|e| FlipError::Io(e).to_payload())?;
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(String::new())
    }
}

#[tauri::command]
pub async fn clipboard_write_text(text: String) -> Result<(), FlipErrorPayload> {
    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("/usr/bin/pbcopy")
            .env("LANG", "en_US.UTF-8")
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| FlipError::Io(e).to_payload())?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| FlipError::Io(e).to_payload())?;
        }
        let _ = child.wait();
    }
    Ok(())
}

#[tauri::command]
pub fn get_uptime_ms(state: State<'_, AppState>) -> f64 {
    (state.boot_time.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0
}

#[tauri::command]
pub async fn get_runtime_metrics(state: State<'_, AppState>) -> Result<RuntimeMetrics, FlipErrorPayload> {
    let uptime_ms = (state.boot_time.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
    let baseline = state.baseline_webkit_pids.clone();
    let (rust_rss, webkit_rss, wk_count) = tauri::async_runtime::spawn_blocking(move || {
        let r = self_rss_mib();
        let wk: Vec<(u32, f64)> = list_webkit_pids_and_rss()
            .into_iter()
            .filter(|(pid, _)| !baseline.contains(pid))
            .collect();
        let w: f64 = wk.iter().map(|(_, rss)| *rss).sum();
        (r, w, wk.len())
    })
    .await
    .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?;
    let total = rust_rss + webkit_rss;
    Ok(RuntimeMetrics {
        uptime_ms,
        rust_rss_mib: (rust_rss * 10.0).round() / 10.0,
        webkit_rss_mib: (webkit_rss * 10.0).round() / 10.0,
        webkit_procs: wk_count,
        total_rss_mib: (total * 10.0).round() / 10.0,
    })
}

#[tauri::command]
pub fn finish_smoke_test(
    report: serde_json::Value,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    if std::env::var("FLIP_M1_SMOKE").ok().as_deref() != Some("1") {
        return Ok(());
    }
    tracing::info!("ipc: finish_smoke_test exiting");
    if let Ok(path) = std::env::var("FLIP_M1_SMOKE_OUT")
        && !path.trim().is_empty()
    {
        let pretty = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into());
        let _ = std::fs::write(&path, pretty);
    }
    state.mcp.stop_control_server();
    state.sessions.close_all();
    app.exit(0);
    Ok(())
}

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
pub fn mcp_list_interactive_leases_cmd(
    state: State<'_, AppState>,
) -> Vec<InteractiveSessionLease> {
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
pub fn mcp_export_servers_json_cmd(
    state: State<'_, AppState>,
) -> Result<String, FlipErrorPayload> {
    export_mcp_servers_json(&state.store).map_err(map_err)
}

#[tauri::command]
pub fn mcp_import_servers_json_cmd(
    raw_json: String,
    state: State<'_, AppState>,
) -> Result<McpServerImportResult, FlipErrorPayload> {
    let (imported, warnings) =
        import_mcp_servers_json(&state.store, &raw_json).map_err(map_err)?;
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
        return Err(FlipError::InvalidArgument("cannot delete reserved internal secret".into()).to_payload());
    }
    state.store.delete_secret(trimmed).map_err(map_err)
}

// =========================================================================
// M7 & M8 Commands: Mosh, SSH Agents & Certs, Containers, Serial,
// Workspace Presets, Remote Host Stats, Text Export, iCloud Drive Sync
// =========================================================================

#[tauri::command]
pub fn check_mosh_availability_cmd(custom_binary: Option<String>) -> MoshAvailability {
    check_mosh_availability(custom_binary.as_deref())
}

#[tauri::command]
pub fn connect_mosh_session_cmd(
    request: MoshConnectRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<SessionInfo, FlipErrorPayload> {
    let info = state.sessions.create_mosh_session(request).map_err(map_err)?;
    Ok(state
        .sessions
        .set_initial_session_owner(&info.session_id, window.label())
        .unwrap_or(info))
}

#[tauri::command]
pub fn list_ssh_agents_cmd() -> Vec<SshAgentOption> {
    discover_ssh_agents()
}

#[tauri::command]
pub fn list_ssh_certificate_summaries_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<SshCertificateSummary>, FlipErrorPayload> {
    let certs = state.store.list_all_ssh_certificates().map_err(map_err)?;
    Ok(certs.iter().map(summarize_certificate).collect())
}

#[tauri::command]
pub async fn discover_containers_cmd() -> Result<ContainerDiscoveryResult, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(discover_containers)
        .await
        .map_err(|e| FlipError::Storage(format!("container discovery task failed: {e}")).to_payload())
}

#[tauri::command]
pub async fn discover_tailscale_cmd() -> Result<TailscaleDiscoveryResult, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(discover_tailscale_peers)
        .await
        .map_err(|e| FlipError::Storage(format!("Tailscale discovery task failed: {e}")).to_payload())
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
pub fn list_serial_ports_cmd(include_bluetooth: Option<bool>) -> Vec<SerialPortInfo> {
    list_serial_ports(include_bluetooth.unwrap_or(false))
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
        Err(FlipError::InvalidArgument("Serial console is supported on Unix/macOS only".into()).to_payload())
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
pub fn list_workspace_presets_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<WorkspaceRecord>, FlipErrorPayload> {
    state.store.list_workspace_presets().map_err(map_err)
}

#[tauri::command]
pub fn save_workspace_preset_cmd(
    id: Option<String>,
    name: String,
    layout_json: String,
    state: State<'_, AppState>,
) -> Result<WorkspaceRecord, FlipErrorPayload> {
    state
        .store
        .save_workspace_preset(id.as_deref(), &name, &layout_json)
        .map_err(map_err)
}

#[tauri::command]
pub fn delete_workspace_preset_cmd(
    id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state.store.delete_workspace_preset(&id).map_err(map_err)
}

#[tauri::command]
pub fn export_text_file_cmd(
    dest_path: String,
    content: String,
) -> Result<usize, FlipErrorPayload> {
    let trimmed = dest_path.trim();
    if trimmed.is_empty() {
        return Err(FlipError::InvalidArgument("destination path cannot be empty".into()).to_payload());
    }
    let expanded = if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
    {
        home.join(rest)
    } else {
        PathBuf::from(trimmed)
    };
    if expanded
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(FlipError::InvalidArgument("destination path cannot contain '..'".into()).to_payload());
    }
    if let Ok(meta) = std::fs::symlink_metadata(&expanded)
        && meta.file_type().is_symlink()
    {
        return Err(FlipError::InvalidArgument("refusing to overwrite symlink destination".into()).to_payload());
    }
    if let Some(parent) = expanded.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let bytes = content.as_bytes();
    write_atomic_0600(&expanded, bytes).map_err(map_err)?;
    Ok(bytes.len())
}

#[tauri::command]
pub fn icloud_sync_status_cmd(
    state: State<'_, AppState>,
) -> Result<IcloudSyncStatus, FlipErrorPayload> {
    inspect_icloud_sync(&state.store).map_err(map_err)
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

/// Open a native OS file/folder picker dialog with explicit hidden-files visibility (default `true`
/// so dotfiles & `~/.ssh/` private keys are immediately selectable without `Cmd+Shift+.`).
#[tauri::command]
pub async fn pick_local_path_cmd(
    app: AppHandle,
    title: Option<String>,
    default_dir: Option<String>,
    directory_only: Option<bool>,
    allow_both: Option<bool>,
    show_hidden: Option<bool>,
) -> Result<Option<String>, FlipErrorPayload> {
    let dir_only = directory_only.unwrap_or(false);
    let both = allow_both.unwrap_or(false);
    let hidden = show_hidden.unwrap_or(true);
    let resolved_dir: Option<PathBuf> = default_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            if raw == "~" {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(raw))
            } else if let Some(rest) = raw.strip_prefix("~/")
                && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
            {
                home.join(rest)
            } else {
                PathBuf::from(raw)
            }
        })
        .and_then(|p| {
            if p.is_dir() {
                Some(p)
            } else if p.parent().is_some_and(|parent| parent.is_dir()) {
                p.parent().map(PathBuf::from)
            } else {
                std::env::var_os("HOME").map(PathBuf::from)
            }
        });

    #[cfg(target_os = "macos")]
    {
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<Option<String>, String>>();
        app.run_on_main_thread(move || {
            use objc2::MainThreadMarker;
            use objc2_app_kit::{NSModalResponseOK, NSOpenPanel};
            use objc2_foundation::{NSString, NSURL};

            let Some(mtm) = MainThreadMarker::new() else {
                let _ = tx.send(Err("NSOpenPanel must run on the main thread".into()));
                return;
            };
            let panel = NSOpenPanel::openPanel(mtm);
            panel.setCanChooseFiles(both || !dir_only);
            panel.setCanChooseDirectories(both || dir_only);
            panel.setAllowsMultipleSelection(false);
            panel.setShowsHiddenFiles(hidden);
            panel.setTreatsFilePackagesAsDirectories(true);
            panel.setCanCreateDirectories(both || dir_only);
            if let Some(ref t) = title
                && !t.trim().is_empty()
            {
                let ns_title = NSString::from_str(t.trim());
                panel.setTitle(Some(&ns_title));
            }
            if let Some(ref dir) = resolved_dir {
                let ns_dir = NSString::from_str(&dir.to_string_lossy());
                let url = NSURL::fileURLWithPath_isDirectory(&ns_dir, true);
                panel.setDirectoryURL(Some(&url));
            }
            let response = panel.runModal();
            if response == NSModalResponseOK {
                let picked = panel
                    .URL()
                    .and_then(|u| u.path())
                    .map(|p| p.to_string());
                let _ = tx.send(Ok(picked));
            } else {
                let _ = tx.send(Ok(None));
            }
        })
        .map_err(|e| FlipError::Storage(format!("failed to open file dialog: {e}")).to_payload())?;

        rx.await
            .map_err(|e| FlipError::Storage(format!("file dialog channel closed: {e}")).to_payload())?
            .map_err(|e| FlipError::Storage(e).to_payload())
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (app, title, resolved_dir, dir_only, hidden);
        Err(FlipError::InvalidArgument(
            "native file picker is currently implemented for macOS".into(),
        )
        .to_payload())
    }
}

/// Multi-select native OS file/folder picker (used by `trzsz` uploads & downloads).
#[tauri::command]
pub async fn pick_local_paths_cmd(
    app: AppHandle,
    title: Option<String>,
    default_dir: Option<String>,
    directory_only: Option<bool>,
    allow_both: Option<bool>,
    allow_multiple: Option<bool>,
    show_hidden: Option<bool>,
) -> Result<Option<Vec<String>>, FlipErrorPayload> {
    let dir_only = directory_only.unwrap_or(false);
    let both = allow_both.unwrap_or(false);
    let multiple = allow_multiple.unwrap_or(false);
    let hidden = show_hidden.unwrap_or(true);
    let resolved_dir: Option<PathBuf> = default_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            if raw == "~" {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(raw))
            } else if let Some(rest) = raw.strip_prefix("~/")
                && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
            {
                home.join(rest)
            } else {
                PathBuf::from(raw)
            }
        })
        .and_then(|p| {
            if p.is_dir() {
                Some(p)
            } else {
                std::env::var_os("HOME").map(PathBuf::from)
            }
        });

    #[cfg(target_os = "macos")]
    {
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<Option<Vec<String>>, String>>();
        app.run_on_main_thread(move || {
            use objc2::MainThreadMarker;
            use objc2_app_kit::{NSModalResponseOK, NSOpenPanel};
            use objc2_foundation::{NSString, NSURL};

            let Some(mtm) = MainThreadMarker::new() else {
                let _ = tx.send(Err("NSOpenPanel must run on the main thread".into()));
                return;
            };
            let panel = NSOpenPanel::openPanel(mtm);
            panel.setCanChooseFiles(both || !dir_only);
            panel.setCanChooseDirectories(both || dir_only);
            panel.setAllowsMultipleSelection(multiple);
            panel.setShowsHiddenFiles(hidden);
            panel.setTreatsFilePackagesAsDirectories(true);
            panel.setCanCreateDirectories(both || dir_only);
            if let Some(ref t) = title
                && !t.trim().is_empty()
            {
                let ns_title = NSString::from_str(t.trim());
                panel.setTitle(Some(&ns_title));
            }
            if let Some(ref dir) = resolved_dir {
                let ns_dir = NSString::from_str(&dir.to_string_lossy());
                let url = NSURL::fileURLWithPath_isDirectory(&ns_dir, true);
                panel.setDirectoryURL(Some(&url));
            }
            let response = panel.runModal();
            if response == NSModalResponseOK {
                let urls = panel.URLs();
                let mut out = Vec::new();
                for u in urls.iter() {
                    if let Some(p) = u.path() {
                        out.push(p.to_string());
                    }
                }
                let _ = tx.send(Ok(if out.is_empty() { None } else { Some(out) }));
            } else {
                let _ = tx.send(Ok(None));
            }
        })
        .map_err(|e| FlipError::Storage(format!("failed to open file dialog: {e}")).to_payload())?;

        rx.await
            .map_err(|e| FlipError::Storage(format!("file dialog channel closed: {e}")).to_payload())?
            .map_err(|e| FlipError::Storage(e).to_payload())
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (app, title, resolved_dir, dir_only, both, multiple, hidden);
        Err(FlipError::InvalidArgument(
            "native file picker is currently implemented for macOS".into(),
        )
        .to_payload())
    }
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

pub fn parse_hex_rgb(raw: &str) -> Option<(u8, u8, u8)> {
    let cleaned = raw.trim().trim_start_matches('#');
    if !cleaned.is_ascii() {
        return None;
    }
    if cleaned.len() == 6 {
        let r = u8::from_str_radix(&cleaned[0..2], 16).ok()?;
        let g = u8::from_str_radix(&cleaned[2..4], 16).ok()?;
        let b = u8::from_str_radix(&cleaned[4..6], 16).ok()?;
        Some((r, g, b))
    } else if cleaned.len() == 3 {
        let r = u8::from_str_radix(&cleaned[0..1], 16).ok()? * 17;
        let g = u8::from_str_radix(&cleaned[1..2], 16).ok()? * 17;
        let b = u8::from_str_radix(&cleaned[2..3], 16).ok()? * 17;
        Some((r, g, b))
    } else {
        None
    }
}

pub fn is_rgb_light(r: u8, g: u8, b: u8) -> bool {
    let to_linear = |v: u8| {
        let c = (v as f64) / 255.0;
        if c <= 0.03928 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    let lum = 0.2126 * to_linear(r) + 0.7152 * to_linear(g) + 0.0722 * to_linear(b);
    lum > 0.36
}

pub fn apply_native_window_chrome(
    win: &tauri::WebviewWindow,
    ui_bg: &str,
    is_light_override: Option<bool>,
) {
    if let Some((r, g, b)) = parse_hex_rgb(ui_bg) {
        let _ = win.set_background_color(Some(tauri::window::Color(r, g, b, 255)));
        let light = is_light_override.unwrap_or_else(|| is_rgb_light(r, g, b));
        let _ = win.set_theme(Some(if light {
            tauri::Theme::Light
        } else {
            tauri::Theme::Dark
        }));
    }
}

#[tauri::command]
pub fn show_main_window(window: tauri::WebviewWindow, state: State<'_, AppState>) {
    if !window.is_visible().unwrap_or(false) {
        let uptime_ms = state.boot_time.elapsed().as_secs_f64() * 1000.0;
        tracing::info!(uptime_ms = format_args!("{uptime_ms:.1}"), "ipc: show_main_window");
        let _ = window.show();
        let _ = window.set_focus();
    }
}

#[tauri::command]
pub fn sync_window_theme(window: tauri::WebviewWindow, ui_bg: String, is_light: bool) {
    apply_native_window_chrome(&window, &ui_bg, Some(is_light));
}

fn encode_url_query_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CursorOutsideWindowCheck {
    pub outside: bool,
    pub cursor_x: f64,
    pub cursor_y: f64,
}

/// Pure helper checking whether a physical cursor coordinate lies outside a window's outer rect
/// by at least `margin_phys` pixels on any edge.
pub fn is_cursor_outside_rect(
    cursor_x: f64,
    cursor_y: f64,
    win_x: f64,
    win_y: f64,
    win_w: f64,
    win_h: f64,
    margin_phys: f64,
) -> bool {
    cursor_x < win_x - margin_phys
        || cursor_x > win_x + win_w + margin_phys
        || cursor_y < win_y - margin_phys
        || cursor_y > win_y + win_h + margin_phys
}

#[tauri::command]
pub fn check_cursor_outside_window_cmd(
    window: tauri::WebviewWindow,
    margin_px: Option<f64>,
) -> Result<CursorOutsideWindowCheck, FlipErrorPayload> {
    let scale = window.scale_factor().unwrap_or(1.0).max(0.5);
    let cursor = window
        .cursor_position()
        .map_err(|e| FlipError::Storage(format!("cursor_position failed: {e}")).to_payload())?;
    let outer_pos = window
        .outer_position()
        .map_err(|e| FlipError::Storage(format!("outer_position failed: {e}")).to_payload())?;
    let outer_size = window
        .outer_size()
        .map_err(|e| FlipError::Storage(format!("outer_size failed: {e}")).to_payload())?;

    let margin_logical = margin_px.unwrap_or(24.0).clamp(0.0, 200.0);
    let outside = is_cursor_outside_rect(
        cursor.x,
        cursor.y,
        outer_pos.x as f64,
        outer_pos.y as f64,
        outer_size.width as f64,
        outer_size.height as f64,
        margin_logical * scale,
    );

    Ok(CursorOutsideWindowCheck {
        outside,
        cursor_x: cursor.x / scale,
        cursor_y: cursor.y / scale,
    })
}

/// Spawn a secondary flip window (either a fresh local terminal window or zero-disconnect
/// attachment to an existing live `detach_session_id` in `SessionManager`).
pub fn spawn_secondary_window(
    app: &AppHandle,
    store: &Store,
    sessions: &SessionManager,
    detach_session_id: Option<String>,
    title: Option<String>,
    pos_x: Option<f64>,
    pos_y: Option<f64>,
) -> FlipResult<String> {
    let label = format!("win-{}", flip_core::store::new_uuid_v7());

    let mut qs = vec!["windowMode=secondary".to_string()];
    if let Some(ref sid) = detach_session_id
        && !sid.trim().is_empty()
    {
        qs.push(format!("detachSession={}", encode_url_query_value(sid.trim())));
    }
    if let Some(ref ttl) = title
        && !ttl.trim().is_empty()
    {
        qs.push(format!("detachTitle={}", encode_url_query_value(ttl.trim())));
    }

    let url = tauri::WebviewUrl::App(PathBuf::from(format!("index.html?{}", qs.join("&"))));
    let win_title = title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("flip — {s}"))
        .unwrap_or_else(|| "Flip".to_string());

    let mut builder = tauri::WebviewWindowBuilder::new(app, &label, url)
        .title(&win_title)
        .inner_size(1140.0, 740.0)
        .min_inner_size(760.0, 480.0)
        .visible(false)
        .resizable(true);

    if let (Some(x), Some(y)) = (pos_x, pos_y)
        && x.is_finite()
        && y.is_finite()
    {
        builder = builder.position(x, y);
    }

    #[cfg(target_os = "macos")]
    {
        builder = builder
            .title_bar_style(tauri::TitleBarStyle::Overlay)
            .hidden_title(true)
            .accept_first_mouse(true);
    }

    let win = builder
        .build()
        .map_err(|e| FlipError::Storage(format!("failed to create window: {e}")))?;

    if let Some(ref sid) = detach_session_id
        && !sid.trim().is_empty()
    {
        let _ = sessions.transfer_session_owner(sid.trim(), &label);
    }

    let saved_bg = store
        .get_settings()
        .ok()
        .and_then(|cfg| {
            let themes = store.list_themes().ok()?;
            themes
                .into_iter()
                .find(|t| t.id == cfg.appearance.theme_id)
                .map(|t| t.colors.ui_bg)
        })
        .unwrap_or_else(|| "#0c0d10".to_string());
    apply_native_window_chrome(&win, &saved_bg, None);

    let win_fallback = win.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        if !win_fallback.is_visible().unwrap_or(true) {
            let _ = win_fallback.show();
            let _ = win_fallback.set_focus();
        }
    });

    Ok(label)
}

#[tauri::command]
pub fn open_new_window_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    detach_session_id: Option<String>,
    title: Option<String>,
    x: Option<f64>,
    y: Option<f64>,
) -> Result<String, FlipErrorPayload> {
    spawn_secondary_window(
        &app,
        &state.store,
        &state.sessions,
        detach_session_id,
        title,
        x,
        y,
    )
    .map_err(map_err)
}

#[tauri::command]
pub fn save_live_window_layout(
    seq: u64,
    layout_json: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<LiveWindowLayoutSaveResult, FlipErrorPayload> {
    state
        .sessions
        .save_live_window_layout(window.label(), seq, &layout_json)
        .map_err(map_err)
}

#[tauri::command]
pub fn get_live_window_layout(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> LiveWindowLayoutSnapshot {
    state.sessions.get_live_window_layout(window.label())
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
    state: State<'_, AppState>,
) -> Result<AiGenerateCommandResponse, FlipErrorPayload> {
    ai_generate_command_with_gate(&state.store, Some(&state.ai_gate), request)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn ai_explain_selection_cmd(
    request: AiExplainSelectionRequest,
    state: State<'_, AppState>,
) -> Result<AiExplainSelectionResponse, FlipErrorPayload> {
    ai_explain_selection_with_gate(&state.store, Some(&state.ai_gate), request)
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

// =========================================================================
// CLI Installation, Code Signing Diagnostics & Signed Update Check (V1)
// =========================================================================

#[tauri::command]
pub async fn get_cli_install_status_cmd() -> Result<CliInstallStatus, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(get_cli_install_status)
        .await
        .map_err(|e| FlipError::Storage(format!("task join error: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub async fn install_cli_entry_cmd(
    scope: CliInstallScope,
    exe_override: Option<String>,
) -> Result<CliInstallStatus, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(move || {
        let ov = exe_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        install_cli_entry(scope, ov.as_deref())
    })
    .await
    .map_err(|e| FlipError::Storage(format!("task join error: {e}")).to_payload())?
    .map_err(map_err)
}

#[tauri::command]
pub async fn uninstall_cli_entry_cmd(
    scope: CliInstallScope,
) -> Result<CliInstallStatus, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(move || uninstall_cli_entry(scope))
        .await
        .map_err(|e| FlipError::Storage(format!("task join error: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub async fn check_for_updates_cmd(
    endpoint_override: Option<String>,
    public_key_override: Option<String>,
    state: State<'_, AppState>,
) -> Result<UpdateCheckResult, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    let cfg = store.get_settings().map_err(map_err)?;
    let endpoint = endpoint_override
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cfg.updates.endpoint_url.clone());
    let pubkey = public_key_override
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cfg.updates.public_key.clone());
    let skipped = cfg.updates.skipped_version.clone();

    let result = tauri::async_runtime::spawn_blocking(move || {
        check_for_updates(
            &endpoint,
            &pubkey,
            env!("CARGO_PKG_VERSION"),
            skipped.as_deref(),
        )
    })
    .await
    .map_err(|e| FlipError::Storage(format!("task join error: {e}")).to_payload())?
    .map_err(map_err)?;

    if let Ok(mut latest_cfg) = store.get_settings() {
        latest_cfg.updates.last_checked_at = Some(result.checked_at.clone());
        latest_cfg.updates.last_known_version = Some(result.latest_version.clone());
        let _ = store.save_settings(&latest_cfg);
    }

    Ok(result)
}

#[tauri::command]
pub async fn download_verified_update_cmd(
    endpoint_override: Option<String>,
    public_key_override: Option<String>,
    state: State<'_, AppState>,
) -> Result<UpdateDownloadResult, FlipErrorPayload> {
    let cfg = state.store.get_settings().map_err(map_err)?;
    let endpoint = endpoint_override
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cfg.updates.endpoint_url.clone());
    let pubkey = public_key_override
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cfg.updates.public_key.clone());

    tauri::async_runtime::spawn_blocking(move || {
        download_verified_update(&endpoint, &pubkey, None)
    })
    .await
    .map_err(|e| FlipError::Storage(format!("task join error: {e}")).to_payload())?
    .map_err(map_err)
}

#[tauri::command]
pub fn confirm_app_exit(
    quit: bool,
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) {
    if let Ok(size) = window.inner_size()
        && let Ok(pos) = window.outer_position()
        && size.width >= 760
        && size.height >= 480
    {
        let geo = flip_core::store::settings::WindowGeometry {
            x: pos.x,
            y: pos.y,
            width: size.width,
            height: size.height,
            maximized: window.is_maximized().unwrap_or(false),
        };
        let _ = state.store.save_window_geometry(&geo);
    }
    state.allow_exit.store(true, Ordering::SeqCst);
    if quit {
        app.exit(0);
    } else {
        let _ = window.close();
    }
}

#[tauri::command]
pub fn reveal_in_finder_cmd(path: String) -> Result<(), FlipErrorPayload> {
    let p = PathBuf::from(path.trim());
    if !p.exists() {
        return Err(FlipError::InvalidArgument("target path does not exist".into()).to_payload());
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/open")
            .arg("-R")
            .arg(&p)
            .spawn()
            .map_err(|e| FlipError::Storage(format!("failed to reveal in Finder: {e}")).to_payload())?;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = p;
    }
    Ok(())
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterHealthCheckCmdInput {
    pub group_id: Option<String>,
    pub host_ids: Option<Vec<String>>,
    pub session_ids: Option<Vec<String>>,
    pub include_subgroups: Option<bool>,
    pub on_demand_connect: Option<bool>,
    pub accept_new_host_keys: Option<bool>,
    pub sample_true_cpu: Option<bool>,
    pub max_concurrency: Option<usize>,
    pub per_host_timeout_secs: Option<u64>,
    pub thresholds: Option<HealthThresholds>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterRunTaskCmdInput {
    pub task_id: Option<String>,
    pub group_id: Option<String>,
    pub host_ids: Option<Vec<String>>,
    pub session_ids: Option<Vec<String>>,
    pub include_subgroups: Option<bool>,
    pub command: String,
    pub exec_mode: Option<ClusterExecMode>,
    pub allow_pty_fallback: Option<bool>,
    pub on_demand_connect: Option<bool>,
    pub accept_new_host_keys: Option<bool>,
    pub strategy: Option<ClusterStrategy>,
    pub fail_fast: Option<bool>,
    pub max_concurrency: Option<usize>,
    pub per_host_timeout_secs: Option<u64>,
    pub max_bytes_per_host: Option<usize>,
    pub strip_ansi: Option<bool>,
    /// Explicit GUI confirmation for protected (`Guarded`/`StrictReadonly`) hosts in a host-targeted
    /// run; issues a short-lived `ClusterTaskAuthorization` scoped strictly to this window, frozen
    /// target set, command hash, exec mode, and the listed host IDs.
    pub confirmed_protected_host_ids: Option<Vec<String>>,
}

fn resolve_cluster_hosts_for_gui(
    store: &Store,
    group_id: Option<&str>,
    host_ids: Option<&[String]>,
    include_subgroups: bool,
) -> FlipResult<Vec<HostRecord>> {
    let all_hosts = store.list_hosts()?;
    let mut selected: Vec<HostRecord> = if let Some(ids) = host_ids
        && !ids.is_empty()
    {
        let mut by_id: std::collections::HashMap<String, HostRecord> = all_hosts
            .into_iter()
            .map(|h| (h.id.clone(), h))
            .collect();
        let mut out = Vec::with_capacity(ids.len());
        let mut seen = HashSet::new();
        for id in ids {
            if seen.insert(id.as_str())
                && let Some(h) = by_id.remove(id)
            {
                out.push(h);
            }
        }
        out
    } else if let Some(gid) = group_id
        && !gid.trim().is_empty()
    {
        let gid = gid.trim();
        let mut allowed_groups = HashSet::from([gid.to_string()]);
        if include_subgroups {
            let groups = store.list_groups()?;
            loop {
                let before = allowed_groups.len();
                for g in &groups {
                    if let Some(ref parent) = g.parent_group_id
                        && allowed_groups.contains(parent)
                    {
                        allowed_groups.insert(g.id.clone());
                    }
                }
                if allowed_groups.len() == before {
                    break;
                }
            }
        }
        all_hosts
            .into_iter()
            .filter(|h| {
                h.group_id
                    .as_deref()
                    .is_some_and(|g| allowed_groups.contains(g))
            })
            .collect()
    } else {
        all_hosts
    };

    if selected.len() > MAX_CLUSTER_CONCURRENCY {
        selected.truncate(MAX_CLUSTER_CONCURRENCY);
    }
    Ok(selected)
}

#[tauri::command]
pub fn cluster_list_presets_cmd() -> Vec<BuiltInClusterPreset> {
    builtin_cluster_presets()
}

#[tauri::command]
pub async fn cluster_health_check_cmd(
    req: ClusterHealthCheckCmdInput,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<ClusterHealthReport, FlipErrorPayload> {
    let frozen_set = if let Some(ref sids) = req.session_ids
        && !sids.is_empty()
    {
        let capped: Vec<String> = sids.iter().take(MAX_CLUSTER_CONCURRENCY).cloned().collect();
        FrozenTargetSet::from_sessions(&state.store, &state.sessions, &capped).map_err(map_err)?
    } else {
        let hosts = resolve_cluster_hosts_for_gui(
            &state.store,
            req.group_id.as_deref(),
            req.host_ids.as_deref(),
            req.include_subgroups.unwrap_or(true),
        )
        .map_err(map_err)?;
        if hosts.is_empty() {
            return Err(
                FlipError::InvalidArgument("no matching target hosts for health check".into())
                    .to_payload(),
            );
        }
        FrozenTargetSet::from_hosts(&state.store, &hosts).map_err(map_err)?
    };

    let health_req = ClusterHealthRequest {
        actor: ClusterActor::HumanGui {
            owner_window: window.label().to_string(),
        },
        on_demand_connect: req.on_demand_connect.unwrap_or(false),
        accept_new_host_keys: req.accept_new_host_keys.unwrap_or(false),
        sample_true_cpu: req.sample_true_cpu.unwrap_or(false),
        max_concurrency: req
            .max_concurrency
            .unwrap_or(DEFAULT_CLUSTER_CONCURRENCY)
            .clamp(1, MAX_CLUSTER_CONCURRENCY),
        per_host_timeout: std::time::Duration::from_secs(
            req.per_host_timeout_secs.unwrap_or(8).clamp(2, 60),
        ),
        total_deadline: None,
        thresholds: req.thresholds.unwrap_or_default(),
    };

    Ok(collect_cluster_health(
        Arc::clone(&state.store),
        Arc::clone(&state.sessions),
        Arc::new(frozen_set),
        health_req,
    )
    .await)
}

#[tauri::command]
pub async fn cluster_run_task_cmd(
    req: ClusterRunTaskCmdInput,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<ClusterTaskReport, FlipErrorPayload> {
    let cmd_trim = req.command.trim();
    if cmd_trim.is_empty() {
        return Err(FlipError::InvalidArgument("command must not be empty".into()).to_payload());
    }

    let explicit_sessions = req
        .session_ids
        .as_deref()
        .filter(|s| !s.is_empty());

    let frozen_set = if let Some(sids) = explicit_sessions {
        let capped: Vec<String> = sids.iter().take(MAX_CLUSTER_CONCURRENCY).cloned().collect();
        FrozenTargetSet::from_sessions(&state.store, &state.sessions, &capped).map_err(map_err)?
    } else {
        let hosts = resolve_cluster_hosts_for_gui(
            &state.store,
            req.group_id.as_deref(),
            req.host_ids.as_deref(),
            req.include_subgroups.unwrap_or(true),
        )
        .map_err(map_err)?;
        if hosts.is_empty() {
            return Err(
                FlipError::InvalidArgument("no matching target hosts for cluster task".into())
                    .to_payload(),
            );
        }
        FrozenTargetSet::from_hosts(&state.store, &hosts).map_err(map_err)?
    };

    let is_builtin_preset = builtin_cluster_presets()
        .iter()
        .any(|p| p.command == cmd_trim);
    let exec_mode = req.exec_mode.unwrap_or_else(|| {
        if explicit_sessions.is_some() {
            ClusterExecMode::default_for_source(ClusterCallSource::ExplicitSessionIds)
        } else if is_builtin_preset {
            ClusterExecMode::default_for_source(ClusterCallSource::GuiBuiltinPreset)
        } else {
            ClusterExecMode::default_for_source(ClusterCallSource::GuiFreeformHostBatch)
        }
    });

    let task_id = req
        .task_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(new_uuid_v7);
    let owner_window = window.label().to_string();

    // Scoped GUI task authorization for explicitly confirmed protected host-targeted runs.
    // Explicit session targets continue to require per-session temporary unlock!
    let task_auth = if explicit_sessions.is_none()
        && let Some(ref confirmed_ids) = req.confirmed_protected_host_ids
        && !confirmed_ids.is_empty()
    {
        let allowed_set: HashSet<String> = confirmed_ids.iter().cloned().collect();
        Some(ClusterTaskAuthorization::new(
            task_id.clone(),
            owner_window.clone(),
            frozen_set.target_set_hash.clone(),
            sha256_hex_str(cmd_trim),
            exec_mode,
            allowed_set,
            std::time::Duration::from_secs(300),
        ))
    } else {
        None
    };

    let run_req = ClusterRunRequest {
        task_id: Some(task_id),
        owner_window: owner_window.clone(),
        actor: ClusterActor::HumanGui { owner_window },
        op_kind: ClusterOperationKind::CommandExec,
        command: cmd_trim.to_string(),
        exec_mode,
        allow_pty_fallback: req.allow_pty_fallback.unwrap_or(exec_mode == ClusterExecMode::Auto),
        on_demand_connect: req.on_demand_connect.unwrap_or(false),
        accept_new_host_keys: req.accept_new_host_keys.unwrap_or(false),
        strategy: req.strategy.unwrap_or(ClusterStrategy::Parallel),
        fail_fast: req.fail_fast.unwrap_or(false),
        max_concurrency: req
            .max_concurrency
            .unwrap_or(DEFAULT_CLUSTER_CONCURRENCY)
            .clamp(1, MAX_CLUSTER_CONCURRENCY),
        per_host_timeout: std::time::Duration::from_secs(
            req.per_host_timeout_secs.unwrap_or(30).clamp(2, 300),
        ),
        total_deadline: None,
        max_bytes_per_host: req
            .max_bytes_per_host
            .unwrap_or(64 * 1024)
            .clamp(1024, 256 * 1024),
        strip_ansi: req.strip_ansi.unwrap_or(true),
        task_auth,
    };

    let outcome = state
        .cluster
        .run_task(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::new(frozen_set),
            run_req,
            Some(state.mcp.session_write_locks()),
        )
        .await;

    Ok(outcome.report)
}

#[tauri::command]
pub fn cluster_cancel_task_cmd(
    task_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> bool {
    state.cluster.cancel_task(window.label(), &task_id)
}

#[tauri::command]
pub fn cluster_get_task_snapshot_cmd(
    task_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Option<ClusterTaskSnapshot> {
    state.cluster.get_task_snapshot(window.label(), &task_id)
}

#[tauri::command]
pub fn cluster_list_history_cmd(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Vec<ClusterTaskReport> {
    state.cluster.history().list_for_window(window.label())
}

#[tauri::command]
pub fn cluster_clear_history_cmd(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> usize {
    state.cluster.history().clear_for_window(window.label())
}

#[tauri::command]
pub fn cluster_export_csv_cmd(
    task_id: Option<String>,
    mode: Option<ClusterCsvExportMode>,
    report: Option<ClusterTaskReport>,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<String, FlipErrorPayload> {
    let resolved_report = if let Some(ref tid) = task_id
        && let Some(hist_rep) = state.cluster.history().get_for_window(window.label(), tid)
    {
        hist_rep
    } else if let Some(rep) = report {
        if rep.owner_window != window.label() {
            return Err(FlipError::PolicyDenied {
                code: "WINDOW_ISOLATION_DENIED".into(),
                stage: "cluster_export".into(),
                message: "Cannot export a cluster task report owned by another window.".into(),
            }
            .to_payload());
        }
        rep
    } else {
        return Err(FlipError::NotFound("cluster task report not found".into()).to_payload());
    };
    Ok(export_cluster_report_csv(
        &resolved_report,
        mode.unwrap_or(ClusterCsvExportMode::Structured),
    ))
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterPreparePatchCmdInput {
    pub group_id: Option<String>,
    pub host_ids: Option<Vec<String>>,
    pub include_subgroups: Option<bool>,
    pub remote_path: String,
    pub patch_spec: ClusterPatchSpec,
    pub strategy: Option<ClusterStrategy>,
    pub fail_fast: Option<bool>,
    pub backup: Option<bool>,
    pub abort_on_precheck_fail: Option<bool>,
    pub verify_command: Option<String>,
    pub verify_exec_mode: Option<ClusterExecMode>,
    pub verify_timeout_secs: Option<u64>,
    pub rollback_on_verify_fail: Option<bool>,
    pub rollback_on_verify_timeout: Option<bool>,
    pub accept_new_host_keys: Option<bool>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterExecutePatchCmdInput {
    pub patch_id: String,
    pub expected_remote_path: Option<String>,
    pub expected_target_set_hash: Option<String>,
    pub allow_without_full_rollback: Option<bool>,
    pub confirmed_protected_host_ids: Option<Vec<String>>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterRollbackPatchCmdInput {
    pub rollback_id: String,
    pub host_ids: Option<Vec<String>>,
    pub confirmed_protected_host_ids: Option<Vec<String>>,
}

#[tauri::command]
pub async fn cluster_prepare_patch_cmd(
    req: ClusterPreparePatchCmdInput,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<PreparedPatchPreview, FlipErrorPayload> {
    let hosts = resolve_cluster_hosts_for_gui(
        &state.store,
        req.group_id.as_deref(),
        req.host_ids.as_deref(),
        req.include_subgroups.unwrap_or(true),
    )
    .map_err(map_err)?;
    if hosts.is_empty() {
        return Err(
            FlipError::InvalidArgument("no matching target hosts for cluster patch".into())
                .to_payload(),
        );
    }
    let frozen_set = Arc::new(FrozenTargetSet::from_hosts(&state.store, &hosts).map_err(map_err)?);
    let owner_window = window.label().to_string();
    let strategy = req.strategy.unwrap_or(ClusterStrategy::Canary);
    let fail_fast = req
        .fail_fast
        .unwrap_or(strategy != ClusterStrategy::Parallel);
    let verify_command = req
        .verify_command
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    state
        .cluster
        .patches()
        .prepare_cluster_patch(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::clone(&state.sftp),
            frozen_set,
            PrepareClusterPatchRequest {
                owner_window: owner_window.clone(),
                actor: ClusterActor::HumanGui { owner_window },
                remote_path: req.remote_path,
                patch_spec: req.patch_spec,
                strategy,
                fail_fast,
                backup: req.backup.unwrap_or(true),
                abort_on_precheck_fail: req.abort_on_precheck_fail.unwrap_or(true),
                verify_command,
                verify_exec_mode: req.verify_exec_mode.unwrap_or(ClusterExecMode::ExecOnly),
                verify_timeout_secs: req.verify_timeout_secs.unwrap_or(30).clamp(2, 300),
                rollback_on_verify_fail: req.rollback_on_verify_fail.unwrap_or(true),
                rollback_on_verify_timeout: req.rollback_on_verify_timeout.unwrap_or(false),
                display_names: std::collections::HashMap::new(),
                // Close any freshly created SFTP channels after GUI precheck so abandoned dialogs
                // never leak remote SFTP sessions; execute re-opens & re-verifies SHA-256 cleanly.
                keep_new_sftp_open: false,
                accept_new_host_keys: req.accept_new_host_keys.unwrap_or(false),
            },
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn cluster_discard_prepared_patch_cmd(
    patch_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> bool {
    state
        .cluster
        .patches()
        .discard_prepared_patch(window.label(), &patch_id, &state.sftp)
}

#[tauri::command]
pub async fn cluster_execute_patch_cmd(
    req: ClusterExecutePatchCmdInput,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<ClusterPatchExecutionReport, FlipErrorPayload> {
    let owner_window = window.label().to_string();
    let task_auth = if let (Some(confirmed_ids), Some(t_hash), Some(r_path)) = (
        req.confirmed_protected_host_ids.as_ref().filter(|v| !v.is_empty()),
        &req.expected_target_set_hash,
        &req.expected_remote_path,
    ) {
        let allowed: HashSet<String> = confirmed_ids.iter().cloned().collect();
        Some(ClusterTaskAuthorization::new(
            req.patch_id.clone(),
            owner_window.clone(),
            t_hash.clone(),
            sha256_hex_str(r_path.trim()),
            ClusterExecMode::ExecOnly,
            allowed,
            std::time::Duration::from_secs(300),
        ))
    } else {
        None
    };

    state
        .cluster
        .patches()
        .execute_prepared_patch(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::clone(&state.sftp),
            state.mcp.session_write_locks(),
            ExecutePreparedPatchRequest {
                patch_id: req.patch_id,
                owner_window: owner_window.clone(),
                actor: ClusterActor::HumanGui { owner_window },
                expected_remote_path: req.expected_remote_path,
                expected_target_set_hash: req.expected_target_set_hash,
                allow_without_full_rollback: req.allow_without_full_rollback.unwrap_or(false),
                task_auth,
                total_deadline: None,
            },
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn cluster_rollback_patch_cmd(
    req: ClusterRollbackPatchCmdInput,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<ManualRollbackReport, FlipErrorPayload> {
    let owner_window = window.label().to_string();
    let patches = state.cluster.patches();
    let remote_path = patches
        .get_rollback_remote_path(&owner_window, &req.rollback_id)
        .ok_or_else(|| {
            FlipError::NotFound(format!("rollback record '{}' not found", req.rollback_id))
                .to_payload()
        })?;
    let task_auth = req
        .confirmed_protected_host_ids
        .as_ref()
        .filter(|v| !v.is_empty())
        .map(|ids| {
            let allowed: HashSet<String> = ids.iter().cloned().collect();
            ClusterTaskAuthorization::new(
                req.rollback_id.clone(),
                owner_window.clone(),
                req.rollback_id.clone(),
                sha256_hex_str(&format!("rollback:{}:{remote_path}", req.rollback_id)),
                ClusterExecMode::ExecOnly,
                allowed,
                std::time::Duration::from_secs(300),
            )
        });
    let host_filter: Option<HashSet<String>> = req
        .host_ids
        .filter(|v| !v.is_empty())
        .map(|v| v.into_iter().collect());

    patches
        .rollback_patch_batch(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::clone(&state.sftp),
            &req.rollback_id,
            &owner_window,
            &ClusterActor::HumanGui {
                owner_window: owner_window.clone(),
            },
            host_filter.as_ref(),
            task_auth.as_ref(),
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn cluster_list_rollbacks_cmd(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Vec<RollbackBatchSummary> {
    state
        .cluster
        .patches()
        .list_rollbacks_for_window(window.label())
}

#[tauri::command]
pub fn cluster_list_pending_verifies_cmd(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Vec<PendingVerifyRecord> {
    state
        .cluster
        .patches()
        .list_pending_verifies_for_window(window.label())
}

#[tauri::command]
pub async fn cluster_verify_unknown_patch_cmd(
    verify_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<PendingVerifyRecord, FlipErrorPayload> {
    state
        .cluster
        .patches()
        .verify_unknown_patch_target(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::clone(&state.sftp),
            &verify_id,
            window.label(),
        )
        .await
        .map_err(map_err)
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterTakeoverMcpRollbackCmdInput {
    pub rollback_id: String,
    #[serde(default)]
    pub host_ids: Option<Vec<String>>,
    #[serde(default)]
    pub confirmed_protected_host_ids: Option<Vec<String>>,
    #[serde(default)]
    pub accept_new_host_keys: Option<bool>,
}

/// GUI-only listing of active run-scoped MCP rollback batches for AI Ops Center (v0.5.0 P1-6).
#[tauri::command]
pub fn cluster_list_mcp_rollbacks_cmd(state: State<'_, AppState>) -> Vec<RollbackBatchSummary> {
    state.cluster.patches().list_mcp_rollbacks()
}

/// Explicit Human GUI Takeover Rollback of an MCP-initiated patch batch (v0.5.0 P1-6).
#[tauri::command]
pub async fn cluster_takeover_mcp_rollback_cmd(
    req: ClusterTakeoverMcpRollbackCmdInput,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<ManualRollbackReport, FlipErrorPayload> {
    let started_at = Instant::now();
    let owner_window = window.label().to_string();
    let patches = state.cluster.patches();
    let summary = patches
        .get_mcp_rollback_summary(&req.rollback_id)
        .ok_or_else(|| {
            FlipError::NotFound(format!(
                "MCP rollback record '{}' not found or expired",
                req.rollback_id
            ))
            .to_payload()
        })?;
    let task_auth = req
        .confirmed_protected_host_ids
        .as_ref()
        .filter(|v| !v.is_empty())
        .map(|ids| {
            let allowed: HashSet<String> = ids.iter().cloned().collect();
            ClusterTaskAuthorization::new(
                req.rollback_id.clone(),
                owner_window.clone(),
                req.rollback_id.clone(),
                sha256_hex_str(&format!(
                    "rollback:{}:{}",
                    req.rollback_id, summary.remote_path
                )),
                ClusterExecMode::ExecOnly,
                allowed,
                std::time::Duration::from_secs(300),
            )
        });
    let host_filter: Option<HashSet<String>> = req
        .host_ids
        .filter(|v| !v.is_empty())
        .map(|v| v.into_iter().collect());

    let report = patches
        .takeover_mcp_rollback(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::clone(&state.sftp),
            &req.rollback_id,
            &ClusterActor::HumanGui {
                owner_window: owner_window.clone(),
            },
            host_filter.as_ref(),
            task_auth.as_ref(),
            req.accept_new_host_keys.unwrap_or(false),
        )
        .await
        .map_err(map_err)?;

    let (orig_client_id, orig_client_name) = match &summary.initiated_by {
        RollbackInitiator::Mcp {
            client_id,
            client_name,
        } => (client_id.clone(), client_name.clone()),
        RollbackInitiator::HumanGui { owner_window: w } => (w.clone(), w.clone()),
    };
    let max_env = summary
        .hosts
        .iter()
        .map(|h| h.environment)
        .max()
        .map(|e| e.as_str().to_string());
    let target_hosts: Vec<String> = report
        .results
        .iter()
        .map(|r| r.host_label.clone())
        .collect();
    let failed_total = report.conflicted + report.blocked + report.failed;
    let exec_outcome = if report.conflicted > 0 || report.failed > 0 {
        "rollback_failed"
    } else if report.blocked > 0 {
        if report.succeeded > 0 {
            "partial_failure"
        } else {
            "denied"
        }
    } else {
        "succeeded"
    };
    let _ = state.store.append_rich_mcp_audit_log(McpAuditInsert {
        actor_kind: "human_takeover".into(),
        client_id: format!("mcp:{orig_client_id}"),
        client_name: Some(format!("Human Takeover ({orig_client_name})")),
        tool: "human_takeover_rollback".into(),
        params_summary: serde_json::json!({
            "rollbackId": report.rollback_id,
            "remotePath": report.remote_path,
            "originClientId": orig_client_id,
            "originClientName": orig_client_name,
            "succeeded": report.succeeded,
            "conflicted": report.conflicted,
            "blocked": report.blocked,
            "failed": report.failed,
        })
        .to_string(),
        result_status: if failed_total == 0 {
            "ok".into()
        } else {
            format!("error:{exec_outcome}")
        },
        target_hosts,
        max_env,
        approval_outcome: Some("approved".into()),
        execution_outcome: Some(exec_outcome.into()),
        failed_host_count: failed_total,
        duration_ms: Some(started_at.elapsed().as_millis() as u64),
        rollback_id: Some(report.rollback_id.clone()),
        error_code: (report.conflicted > 0).then(|| "ROLLBACK_ABORTED_CONFLICT".into()),
        ..Default::default()
    });

    Ok(report)
}

#[tauri::command]
pub fn cluster_list_mcp_pending_verifies_cmd(state: State<'_, AppState>) -> Vec<PendingVerifyRecord> {
    state.cluster.patches().list_mcp_pending_verifies()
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

#[tauri::command]
pub fn get_ops_knowledge_cmd(
    scope_type: String,
    scope_id: String,
    state: State<'_, AppState>,
) -> Result<Option<OpsKnowledgeRecord>, FlipErrorPayload> {
    let st = OpsKnowledgeScopeType::parse(&scope_type).map_err(map_err)?;
    state.store.get_ops_knowledge(st, &scope_id).map_err(map_err)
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
pub async fn cluster_verify_mcp_unknown_patch_cmd(
    verify_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<PendingVerifyRecord, FlipErrorPayload> {
    let owner_window = window.label().to_string();
    state
        .cluster
        .patches()
        .takeover_verify_mcp_unknown_patch(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::clone(&state.sftp),
            &verify_id,
            &ClusterActor::HumanGui { owner_window },
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn test_custom_lens_cmd(
    rule: flip_core::cluster::custom_lens::CustomLensRule,
    sample_command: String,
    sample_output: String,
) -> Result<flip_core::cluster::custom_lens::CustomLensTestResult, FlipErrorPayload> {
    flip_core::cluster::custom_lens::test_custom_lens_rule(&rule, &sample_command, &sample_output)
        .map_err(map_err)
}

#[tauri::command]
pub fn list_custom_lens_templates_cmd() -> Vec<flip_core::cluster::custom_lens::CustomLensTemplate> {
    flip_core::cluster::custom_lens::builtin_custom_lens_templates()
}

// ---- v0.6.0 Remote tmux Session Management ----

fn enforce_tmux_source_session_window(
    sessions: &SessionManager,
    window: &tauri::WebviewWindow,
    source_session_id: Option<&str>,
) -> Result<(), FlipErrorPayload> {
    let Some(sid) = source_session_id else {
        return Ok(());
    };
    if let Ok(info) = sessions.get_session(sid)
        && info.private_mode
        && let Some(ref owner) = info.owner_window
        && owner != window.label()
    {
        return Err(map_err(FlipError::PolicyDenied {
            code: "CROSS_WINDOW_PRIVATE_DENIED".into(),
            stage: "tmux".into(),
            message: "Cannot reuse a private terminal session owned by another window.".into(),
        }));
    }
    Ok(())
}

#[tauri::command]
pub async fn tmux_discover_cmd(
    req: flip_core::tmux::TmuxDiscoverRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<flip_core::tmux::TmuxHostInventory, FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, req.source_session_id.as_deref())?;
    flip_core::tmux::discover_host_tmux(Arc::clone(&state.store), Arc::clone(&state.sessions), req)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn tmux_create_session_cmd(
    req: flip_core::tmux::TmuxCreateSessionRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<flip_core::tmux::TmuxOpResult, FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, req.source_session_id.as_deref())?;
    flip_core::tmux::create_tmux_session(Arc::clone(&state.store), Arc::clone(&state.sessions), req)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn tmux_rename_session_cmd(
    req: flip_core::tmux::TmuxRenameSessionRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<flip_core::tmux::TmuxOpResult, FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, req.source_session_id.as_deref())?;
    flip_core::tmux::rename_tmux_session(Arc::clone(&state.store), Arc::clone(&state.sessions), req)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn tmux_create_window_cmd(
    req: flip_core::tmux::TmuxCreateWindowRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<flip_core::tmux::TmuxOpResult, FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, req.source_session_id.as_deref())?;
    flip_core::tmux::create_tmux_window(Arc::clone(&state.store), Arc::clone(&state.sessions), req)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn tmux_detach_client_cmd(
    req: flip_core::tmux::TmuxDetachClientRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<flip_core::tmux::TmuxOpResult, FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, req.source_session_id.as_deref())?;
    flip_core::tmux::detach_tmux_client(Arc::clone(&state.store), Arc::clone(&state.sessions), req)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn tmux_kill_session_cmd(
    req: flip_core::tmux::TmuxKillSessionRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<flip_core::tmux::TmuxOpResult, FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, req.source_session_id.as_deref())?;
    flip_core::tmux::kill_tmux_session(Arc::clone(&state.store), Arc::clone(&state.sessions), req)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn tmux_detach_session_cmd(
    session_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, Some(&session_id))?;
    state
        .sessions
        .detach_tmux_session(&session_id)
        .map_err(map_err)
}

#[cfg(test)]
mod tests {
    use super::is_cursor_outside_rect;

    #[test]
    fn cursor_outside_rect_respects_margin_and_negative_monitors() {
        // Window at (200, 100), size 1200x740, margin 48px
        assert!(!is_cursor_outside_rect(600.0, 400.0, 200.0, 100.0, 1200.0, 740.0, 48.0));
        // Slight overshoot within margin should NOT tear off
        assert!(!is_cursor_outside_rect(170.0, 400.0, 200.0, 100.0, 1200.0, 740.0, 48.0));
        assert!(!is_cursor_outside_rect(600.0, 70.0, 200.0, 100.0, 1200.0, 740.0, 48.0));
        // Clearly dragged outside any edge -> tear off
        assert!(is_cursor_outside_rect(100.0, 400.0, 200.0, 100.0, 1200.0, 740.0, 48.0));
        assert!(is_cursor_outside_rect(1500.0, 400.0, 200.0, 100.0, 1200.0, 740.0, 48.0));
        assert!(is_cursor_outside_rect(600.0, 20.0, 200.0, 100.0, 1200.0, 740.0, 48.0));
        assert!(is_cursor_outside_rect(600.0, 920.0, 200.0, 100.0, 1200.0, 740.0, 48.0));
        // Negative X secondary monitor to the left of primary display
        assert!(is_cursor_outside_rect(-300.0, 300.0, 200.0, 100.0, 1200.0, 740.0, 48.0));
        assert!(!is_cursor_outside_rect(-500.0, 300.0, -1000.0, 100.0, 1200.0, 740.0, 48.0));
    }
}
