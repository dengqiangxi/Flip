#![allow(unused_imports)]
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use flip_core::ai::{
    AiConnectionTestResult, AiExplainSelectionRequest, AiExplainSelectionResponse,
    AiGenerateCommandRequest, AiGenerateCommandResponse, AiOutboundGate, AiOutboundPreviewResponse,
    AiPreviewOutboundRequest, AiStatus, FaultHandoffBundle, FaultHandoffSource,
    ai_builtin_readonly_tools, ai_clear_api_key, ai_explain_selection_streaming_with_gate,
    ai_generate_command_streaming_with_gate, ai_get_status, ai_preview_outbound,
    ai_run_builtin_tool, ai_set_api_key, ai_test_connection, build_fault_handoff_bundle,
    validate_ai_base_url,
};
use flip_core::bundle::{
    BundleValidationReport, ExportOptions, ExportResult, ExportSensitiveSummary,
    ImportExecutionResult, ImportPreviewReport, ImportStrategy, export_bundle, export_hosts_list,
    import_bundle_with_options, preview_export_summary, preview_import_bundle,
    render_hosts_ssh_config, validate_bundle, write_atomic_0600,
};
use flip_core::cli_install::{
    CliInstallScope, CliInstallStatus, get_cli_install_status, install_cli_entry,
    uninstall_cli_entry,
};
use flip_core::cloud::{
    CloudCliStatus, CloudDiscoverRequest, CloudDiscoveryResult, CloudImportRequest,
    CloudImportResult, CloudProviderKind, CloudProxyTemplate, cloud_cli_status,
    discover_cloud_instances, import_cloud_instances, install_cloud_cli,
    list_cloud_proxy_templates,
};
use flip_core::cluster::health::{
    ClusterHealthReport, ClusterHealthRequest, HealthThresholds, collect_cluster_health,
};
use flip_core::cluster::patch::{
    ClusterPatchExecutionReport, ClusterPatchSpec, ExecutePreparedPatchRequest,
    ManualRollbackReport, PendingVerifyRecord, PrepareClusterPatchRequest, PreparedPatchPreview,
    RemoteBackupFileInfo, RemoteBackupRestoreRequest, RemoteBackupRestoreResult,
    RollbackBatchSummary, RollbackInitiator,
};
use flip_core::cluster::runner::{
    ClusterManager, ClusterRunRequest, ClusterTaskSnapshot, DEFAULT_CLUSTER_CONCURRENCY,
    MAX_CLUSTER_BATCH_HOSTS, MAX_CLUSTER_CONCURRENCY,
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
    ContainerDiscoveryResult, ContainerExecRequest, KubeContextsResult, SshAgentOption,
    TailscaleDiscoveryResult, discover_containers_with_context, discover_ssh_agents,
    discover_tailscale_peers, list_kube_contexts,
};
use flip_core::error::{FlipError, FlipErrorPayload, FlipResult};
use flip_core::k8s::{
    KubeLogStreamManager, KubePodLogRequest, KubePodLogSnapshot, KubePortForwardInfo,
    KubePortForwardManager, KubePortForwardStartRequest,
};
use flip_core::mcp::ALL_MCP_SCOPES;
use flip_core::mcp::client::{
    ExternalMcpToolCallResult, ExternalMcpToolFull, ExternalMcpToolListResult,
    McpServerHealthReport, call_external_mcp_tool, export_mcp_servers_json,
    health_check_mcp_server, import_mcp_servers_json, list_enabled_external_mcp_tools,
};
use flip_core::mcp::config_gen::{
    McpClientConfigApplyResult, McpClientConfigPreview, McpClientConfigSnippet,
    McpClientInstallStatus, McpHandshakeReport, apply_client_config,
    generate_client_config_snippet, inspect_client_configs, preview_client_config_apply,
    run_mcp_handshake_test,
};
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
use flip_core::ssh::probe::{
    HostTcpProbeResult, HostTestConnectionRequest, HostTestConnectionResult, probe_hosts_tcp,
    test_host_connection,
};
use flip_core::ssh::putty_import::{
    PuttyImportPreview, PuttyImportResult, apply_putty_reg_import, preview_putty_reg_import,
};
use flip_core::ssh::stats::{RemoteHostStats, SshCertificateSummary, summarize_certificate};
use flip_core::ssh::termius_import::{
    TermiusImportPreview, TermiusImportResult, apply_termius_csv_import, preview_termius_csv_import,
};
use flip_core::ssh::types::{AuthPromptResponse, ConnectionLogEntry, SshConnectRequest};
use flip_core::store::baselines::{
    ClusterBaselineMeta, ClusterBaselineRecord, ClusterBaselineSaveInput,
};
use flip_core::store::entities::{
    BatchHostSshPatch, CloneGroupResult, GroupInput, GroupRecord, HostChainRecord,
    HostEnvSuggestion, HostGovernanceUpdateItem, HostInput, HostRecord, IdentityInput,
    IdentityRecord, KeyStorageMode, KnownHostRecord, MergedHostConfig, PortForwardRuleRecord,
    SftpResumeCheckpointRecord, SnippetInput, SnippetRecord, SshCertificateRecord,
    SshKeyGenerateInput, SshKeyImportInput, SshKeyRecord, TempProtectionUnlockStatus,
};
use flip_core::store::history::CommandHistoryRecord;
use flip_core::store::knowledge::{
    OpsKnowledgeInput, OpsKnowledgeRecord, OpsKnowledgeScopeType, ResolvedHostOpsKnowledge,
};
use flip_core::store::settings::{AppSettings, ThemeDefinition, parse_external_theme_json};
use flip_core::store::team_catalog::{TeamCatalogSourceInput, TeamCatalogSourceRecord};
use flip_core::store::{McpServerRecord, Store, WorkspaceRecord, new_uuid_v7};
use flip_core::sync::team_catalog::{
    TeamCatalogExportResult, TeamCatalogSyncPreview, TeamCatalogSyncResult,
    apply_team_catalog_sync, delete_team_catalog_source_with_cleanup, export_team_catalog_json,
    preview_team_catalog_sync, save_validated_team_catalog_source,
};
use flip_core::sync::{
    IcloudSyncReport, IcloudSyncStatus, SyncTransportTestResult, clear_icloud_sync_passphrase,
    clear_sync_transport_secret, icloud_sync_now, icloud_sync_pull, icloud_sync_push,
    inspect_icloud_sync, set_icloud_sync_passphrase, set_sync_transport_secret,
    test_sync_transport,
};
use flip_core::tmux_cc::{TmuxCcAttachRequest, TmuxCcSessionState, TmuxControlManager};
use flip_core::updater::{
    UpdateCheckResult, UpdateDownloadResult, UpdateInstallResult, check_for_updates_async,
    download_verified_update_async, install_verified_update_macos,
};
use serde::Serialize;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Emitter, State};

pub use crate::platform::{BiometricStatus, list_webkit_pids_and_rss, self_rss_mib};

pub mod ai_mcp;
pub mod cluster_tmux;
pub mod hosts;
pub mod pf_sync;
pub mod services;
pub mod sessions;
pub mod sftp;
pub mod system;

pub use ai_mcp::*;
pub use cluster_tmux::*;
pub use hosts::*;
pub use pf_sync::*;
pub use services::*;
pub use sessions::*;
pub use sftp::*;
pub use system::*;

pub struct AppState {
    pub boot_time: Instant,
    pub baseline_webkit_pids: HashSet<u32>,
    pub paths: FlipPaths,
    pub _lock: AdvisoryLock,
    pub store: Arc<Store>,
    pub sessions: Arc<SessionManager>,
    pub sftp: Arc<SftpManager>,
    pub pf: Arc<PortForwardManager>,
    pub kube_pf: Arc<KubePortForwardManager>,
    pub kube_logs: Arc<KubeLogStreamManager>,
    pub tmux_cc: Arc<TmuxControlManager>,
    pub recovery: Arc<RecoveryOrchestrator>,
    pub mcp: Arc<McpRuntime>,
    pub cluster: Arc<ClusterManager>,
    pub ai_gate: Arc<AiOutboundGate>,
    pub media_previews: Arc<crate::media_preview::MediaPreviewStore>,
    pub allow_exit: Arc<AtomicBool>,
    pub keep_alive_in_tray: Arc<AtomicBool>,
    pub tray_refresh_seq: Arc<AtomicU64>,
    pub update_cancel: Arc<AtomicBool>,
    pub deferred_vault_started: Arc<AtomicBool>,
    pub pending_open_urls: Arc<std::sync::Mutex<Vec<String>>>,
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
    let active_ssh_tunnels = state
        .pf
        .list_states()
        .into_iter()
        .filter(|st| matches!(st.status, flip_core::pf::PfRuntimeStatus::Running))
        .count();
    let active_kube_tunnels = state
        .kube_pf
        .list()
        .into_iter()
        .filter(|k| matches!(k.status.as_str(), "running" | "starting"))
        .count();
    (active_remote, active_ssh_tunnels + active_kube_tunnels)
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

pub(super) fn map_err(e: FlipError) -> FlipErrorPayload {
    e.to_payload()
}

pub(super) fn expand_user_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
    {
        return home.join(rest);
    }
    PathBuf::from(trimmed)
}
