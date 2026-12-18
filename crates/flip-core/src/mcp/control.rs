use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, broadcast, oneshot};
use tokio::task::JoinSet;

use crate::bundle::{
    ExportOptions, ImportStrategy, export_bundle, import_bundle,
};
use crate::error::{FlipError, FlipResult};
use crate::mcp::{
    BroadcastHostCommandResult, ControlFile, MAX_GLOBAL_MCP_CONCURRENCY, McpCallerIdentity,
    TextPatchHunk, apply_text_patches, build_compact_diff_preview, clean_run_command_output,
    ct_eq, has_shell_metacharacters, is_allowlist_blocked_binary, is_catastrophic_command,
    is_dangerous_command, is_safe_readonly_command, strip_ansi_and_osc,
    summarize_broadcast_results, validate_loopback_http_headers,
};
use crate::pf::PortForwardManager;
use crate::pty::LocalPtyOptions;
use crate::recording::{list_session_logs, read_session_log_events};
use crate::session::{SessionInfo, SessionManager, SessionState};
use crate::sftp::SftpManager;
use crate::ssh::types::SshConnectRequest;
use crate::store::{Store, new_uuid_v7, now_iso_utc};

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpControlRpcRequest {
    pub caller: McpCallerIdentity,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpControlRpcResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl McpControlRpcResponse {
    pub fn success(result: serde_json::Value) -> Self {
        Self {
            ok: true,
            result: Some(result),
            error_code: None,
            error_message: None,
        }
    }

    pub fn err(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            result: None,
            error_code: Some(code.into()),
            error_message: Some(message.into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolSpec {
    pub name: String,
    pub description: String,
    pub scope: String,
    pub read_only: bool,
    pub destructive: bool,
    pub input_schema: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpResourceSpec {
    pub uri: String,
    pub name: String,
    pub description: String,
    pub mime_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpPromptArgSpec {
    pub name: String,
    pub description: String,
    pub required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpPromptSpec {
    pub name: String,
    pub description: String,
    pub arguments: Vec<McpPromptArgSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpPromptRendered {
    pub description: String,
    pub user_message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum McpApprovalKind {
    ClientAuthorize {
        caller: McpCallerIdentity,
        requested_tool: String,
        required_scope: String,
        suggested_scopes: Vec<String>,
    },
    ToolConfirm {
        client_id: String,
        client_name: String,
        tool: String,
        target_label: String,
        session_id: Option<String>,
        summary: String,
        dangerous: bool,
        has_metacharacters: bool,
        can_allow_session_prefix: bool,
        suggested_prefix: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpApprovalRequest {
    pub request_id: String,
    pub timeout_secs: u64,
    pub detail: McpApprovalKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpApprovalDecision {
    pub approved: bool,
    #[serde(default)]
    pub granted_scopes: Vec<String>,
    #[serde(default)]
    pub allow_session_prefix: Option<String>,
    /// Trust this MCP client for the remainder of the current flip run (auto-approve non-catastrophic ops).
    #[serde(default)]
    pub trust_client_for_run: bool,
}

fn default_true_mcp() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSessionOpenedEvent {
    pub info: SessionInfo,
    pub client_name: String,
    #[serde(default = "default_true_mcp")]
    pub bring_to_front: bool,
    #[serde(default)]
    pub group_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpFocusSessionEvent {
    pub session_id: String,
    #[serde(default = "default_true_mcp")]
    pub bring_to_front: bool,
    pub client_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSplitGroupOpenedEvent {
    pub title: String,
    pub sessions: Vec<SessionInfo>,
    pub direction: String,
    pub client_name: String,
    #[serde(default = "default_true_mcp")]
    pub bring_to_front: bool,
    #[serde(default)]
    pub group_path: Option<String>,
    #[serde(default)]
    pub enable_broadcast: bool,
    #[serde(default = "default_true_mcp")]
    pub focus_tab: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerRuntimeStatus {
    pub enabled: bool,
    pub running: bool,
    pub port: Option<u16>,
    pub token: Option<String>,
    pub control_path: String,
    pub active_clients: usize,
}

pub struct McpRuntime {
    store: Arc<Store>,
    data_dir: PathBuf,
    sessions: Arc<SessionManager>,
    sftp: Arc<SftpManager>,
    pf: Arc<PortForwardManager>,
    concurrency: Arc<Semaphore>,
    session_write_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// `(client_id, session_id) -> allowed command prefixes` (strictly ONLY for clean `run_command`!)
    session_prefix_allowlist: Mutex<HashMap<(String, String), Vec<String>>>,
    /// Clients explicitly trusted for the remainder of this flip run (bypass non-catastrophic prompts).
    trusted_clients: Mutex<std::collections::HashSet<String>>,
    approvals_tx: broadcast::Sender<McpApprovalRequest>,
    pending_approvals: Mutex<HashMap<String, oneshot::Sender<McpApprovalDecision>>>,
    mcp_sessions_tx: broadcast::Sender<McpSessionOpenedEvent>,
    mcp_focus_tx: broadcast::Sender<McpFocusSessionEvent>,
    mcp_split_groups_tx: broadcast::Sender<McpSplitGroupOpenedEvent>,
    control: Mutex<Option<ControlFile>>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl McpRuntime {
    pub fn new(
        store: Arc<Store>,
        data_dir: PathBuf,
        sessions: Arc<SessionManager>,
        sftp: Arc<SftpManager>,
        pf: Arc<PortForwardManager>,
    ) -> Arc<Self> {
        let (approvals_tx, _) = broadcast::channel(64);
        let (mcp_sessions_tx, _) = broadcast::channel(64);
        let (mcp_focus_tx, _) = broadcast::channel(64);
        let (mcp_split_groups_tx, _) = broadcast::channel(32);
        Arc::new(Self {
            store,
            data_dir,
            sessions,
            sftp,
            pf,
            concurrency: Arc::new(Semaphore::new(MAX_GLOBAL_MCP_CONCURRENCY)),
            session_write_locks: Arc::new(Mutex::new(HashMap::new())),
            session_prefix_allowlist: Mutex::new(HashMap::new()),
            trusted_clients: Mutex::new(std::collections::HashSet::new()),
            approvals_tx,
            pending_approvals: Mutex::new(HashMap::new()),
            mcp_sessions_tx,
            mcp_focus_tx,
            mcp_split_groups_tx,
            control: Mutex::new(None),
            shutdown_tx: Mutex::new(None),
        })
    }

    pub fn subscribe_approvals(&self) -> broadcast::Receiver<McpApprovalRequest> {
        self.approvals_tx.subscribe()
    }

    pub fn subscribe_mcp_sessions(&self) -> broadcast::Receiver<McpSessionOpenedEvent> {
        self.mcp_sessions_tx.subscribe()
    }

    pub fn subscribe_mcp_focus(&self) -> broadcast::Receiver<McpFocusSessionEvent> {
        self.mcp_focus_tx.subscribe()
    }

    pub fn subscribe_mcp_split_groups(&self) -> broadcast::Receiver<McpSplitGroupOpenedEvent> {
        self.mcp_split_groups_tx.subscribe()
    }

    pub fn respond_approval(&self, request_id: &str, decision: McpApprovalDecision) -> bool {
        let tx = self.pending_approvals.lock().unwrap().remove(request_id);
        match tx {
            Some(sender) => sender.send(decision).is_ok(),
            None => false,
        }
    }

    /// Clear any cached session prefix allowlists and runtime trust belonging to a revoked or downgraded client.
    pub fn clear_client_allowlist(&self, client_id: &str) {
        self.session_prefix_allowlist
            .lock()
            .unwrap()
            .retain(|(cid, _), _| cid != client_id);
        self.trusted_clients.lock().unwrap().remove(client_id);
    }

    /// Clear cached prefix allowlists and write lock for a closed terminal session.
    pub fn clear_session_allowlist(&self, session_id: &str) {
        self.session_prefix_allowlist
            .lock()
            .unwrap()
            .retain(|(_, sid), _| sid != session_id);
        self.session_write_locks.lock().unwrap().remove(session_id);
    }

    pub fn status(&self) -> McpServerRuntimeStatus {
        let enabled = self
            .store
            .get_settings()
            .map(|s| s.mcp.server_enabled)
            .unwrap_or(false);
        let ctrl = self.control.lock().unwrap().clone();
        let active_clients = self
            .store
            .list_mcp_clients()
            .map(|c| c.into_iter().filter(|x| x.revoked_at.is_none()).count())
            .unwrap_or(0);
        McpServerRuntimeStatus {
            enabled,
            running: ctrl.is_some(),
            port: ctrl.as_ref().map(|c| c.port),
            token: ctrl.as_ref().map(|c| c.token.clone()),
            control_path: ControlFile::path_in(&self.data_dir).display().to_string(),
            active_clients,
        }
    }

    pub fn control_file(&self) -> Option<ControlFile> {
        self.control.lock().unwrap().clone()
    }

    /// Start the loopback HTTP/1.1 control server (`127.0.0.1:0`) and write `control.json` atomically (`0600`).
    pub async fn start_control_server(self: &Arc<Self>) -> FlipResult<ControlFile> {
        if let Some(existing) = self.control.lock().unwrap().clone() {
            return Ok(existing);
        }
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let ctrl = ControlFile::generate(port)?;
        ctrl.write_atomic(&self.data_dir)?;
        *self.control.lock().unwrap() = Some(ctrl.clone());

        let (sd_tx, mut sd_rx) = oneshot::channel::<()>();
        *self.shutdown_tx.lock().unwrap() = Some(sd_tx);

        let rt = Arc::clone(self);
        let expected_token = ctrl.token.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut sd_rx => break,
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _addr)) => {
                                let rt_c = Arc::clone(&rt);
                                let tok_c = expected_token.clone();
                                tokio::spawn(async move {
                                    let _ = handle_control_http_conn(stream, rt_c, &tok_c).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(ctrl)
    }

    pub fn stop_control_server(&self) {
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(ctrl) = self.control.lock().unwrap().take() {
            ControlFile::remove_if_owned(&self.data_dir, &ctrl.token);
        }
        // Fail any pending approvals cleanly
        let mut pending = self.pending_approvals.lock().unwrap();
        for (_, tx) in pending.drain() {
            let _ = tx.send(McpApprovalDecision {
                approved: false,
                granted_scopes: Vec::new(),
                allow_session_prefix: None,
                trust_client_for_run: false,
            });
        }
    }

    fn session_write_lock(&self, session_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.session_write_locks.lock().unwrap();
        map.entry(session_id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    fn session_write_lock_map(
        &self,
    ) -> Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> {
        Arc::clone(&self.session_write_locks)
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_cluster_sessions_and_split(
        &self,
        targets: Vec<crate::store::entities::HostRecord>,
        _gmap: &HashMap<String, (String, String)>,
        group_arg: Option<&str>,
        client_name: &str,
        panes_per_tab: usize,
        direction: &str,
        reuse_existing: bool,
        emit_split_tabs: bool,
        only_emit_if_new: bool,
        bring_to_front: bool,
        enable_broadcast: bool,
        wait_ready_secs: u64,
    ) -> ClusterOpenOutcome {
        let existing_sessions = self.sessions.list_sessions();
        let mut opened: Vec<(crate::store::entities::HostRecord, SessionInfo, bool)> = Vec::new();
        let mut failed_hosts: Vec<serde_json::Value> = Vec::new();

        for target in targets {
            if reuse_existing
                && let Some(ex) = existing_sessions.iter().find(|s| {
                    s.host_id.as_deref() == Some(target.id.as_str())
                        && matches!(s.state, SessionState::Running)
                })
            {
                opened.push((target, ex.clone(), true));
                continue;
            }
            let req = SshConnectRequest {
                host_id: Some(target.id.clone()),
                enable_shell_integration: true,
                cols: 100,
                rows: 30,
                ..Default::default()
            };
            match self.sessions.create_ssh_session(Arc::clone(&self.store), req) {
                Ok(info) => opened.push((target, info, false)),
                Err(e) => failed_hosts.push(serde_json::json!({
                    "hostId": target.id,
                    "hostLabel": target.label,
                    "error": e.to_string(),
                })),
            }
        }

        let mut tabs_opened = 0usize;
        let all_reused = !opened.is_empty() && opened.iter().all(|(_, _, r)| *r);
        if emit_split_tabs && !opened.is_empty() && !(only_emit_if_new && all_reused) {
            let chunk_size = panes_per_tab.clamp(1, 6);
            let total = opened.len();
            let base = group_arg
                .map(str::to_string)
                .unwrap_or_else(|| "Cluster".to_string());
            let chunks: Vec<&[(crate::store::entities::HostRecord, SessionInfo, bool)]> =
                opened.chunks(chunk_size).collect();
            let num_chunks = chunks.len();
            for (c_idx, chunk) in chunks.into_iter().enumerate() {
                let start_num = c_idx * chunk_size + 1;
                let end_num = (start_num + chunk.len() - 1).min(total);
                let title = if num_chunks == 1 {
                    format!("{base} ({total})")
                } else {
                    format!("{base} ({start_num}-{end_num})")
                };
                let session_infos: Vec<SessionInfo> =
                    chunk.iter().map(|(_, info, _)| info.clone()).collect();
                let _ = self.mcp_split_groups_tx.send(McpSplitGroupOpenedEvent {
                    title,
                    sessions: session_infos,
                    direction: direction.to_string(),
                    client_name: client_name.to_string(),
                    bring_to_front: bring_to_front && c_idx == 0,
                    group_path: group_arg.map(str::to_string),
                    enable_broadcast,
                    focus_tab: c_idx == 0,
                });
                tabs_opened += 1;
            }
        } else if bring_to_front && let Some((_, first_info, _)) = opened.first() {
            let _ = self.mcp_focus_tx.send(McpFocusSessionEvent {
                session_id: first_info.session_id.clone(),
                bring_to_front: true,
                client_name: client_name.to_string(),
            });
        }

        // Concurrently wait up to wait_ready_secs for all newly created SSH sessions to settle
        if wait_ready_secs > 0 && opened.iter().any(|(_, info, _)| info.state == SessionState::Starting) {
            let deadline = Instant::now() + Duration::from_secs(wait_ready_secs);
            while Instant::now() < deadline {
                let mut all_settled = true;
                for (_, info, _) in &mut opened {
                    if let Ok(cur) = self.sessions.get_session(&info.session_id) {
                        *info = cur;
                    }
                    if info.state == SessionState::Starting {
                        all_settled = false;
                    }
                }
                if all_settled {
                    tokio::time::sleep(Duration::from_millis(220)).await;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }

        ClusterOpenOutcome {
            opened,
            failed_hosts,
            tabs_opened,
        }
    }

    pub fn tool_catalog(&self) -> Vec<McpToolSpec> {
        let expose_config = self
            .store
            .get_settings()
            .map(|s| s.mcp.expose_config_tools)
            .unwrap_or(false);

        let mut tools = vec![
            McpToolSpec {
                name: "list_groups".into(),
                description: "List saved host groups with hierarchical paths (e.g. 'ts', 'ts/es') and host counts.".into(),
                scope: "hosts:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            },
            McpToolSpec {
                name: "list_hosts".into(),
                description: "List saved SSH hosts with groupName/groupPath and metadata summary (never returns credentials). Supports filtering by group, query, or tag.".into(),
                scope: "hosts:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "group": { "type": "string", "description": "Optional group name, hierarchical path (e.g. 'ts' or 'ts/es'), or groupId; parent group matches nested child groups" },
                        "query": { "type": "string", "description": "Optional case-insensitive substring match against label, address, groupPath, or tags" },
                        "tag": { "type": "string", "description": "Optional exact tag filter" }
                    }
                }),
            },
            McpToolSpec {
                name: "get_host".into(),
                description: "Get sanitized configuration summary for a host by hostId or label (with optional group disambiguator; never returns credentials).".into(),
                scope: "hosts:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "hostId": { "type": "string" },
                        "label": { "type": "string" },
                        "group": { "type": "string", "description": "Optional group name/path to disambiguate duplicate host labels across groups" }
                    }
                }),
            },
            McpToolSpec {
                name: "list_snippets".into(),
                description: "List saved reusable command snippets with optional query/tag filter.".into(),
                scope: "hosts:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "tag": { "type": "string" }
                    }
                }),
            },
            McpToolSpec {
                name: "list_port_forwards".into(),
                description: "List saved SSH port-forwarding rules merged with live runtime status (needed to obtain ruleId for start/stop_port_forward).".into(),
                scope: "hosts:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            },
            McpToolSpec {
                name: "list_sessions".into(),
                description: "List active local and SSH terminal sessions.".into(),
                scope: "sessions:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            },
            McpToolSpec {
                name: "read_terminal_output".into(),
                description: "Read recent terminal output tail bounded by maxLines and maxBytes (strips ANSI/OSC escape codes by default; sets truncated=true when capped).".into(),
                scope: "sessions:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId"],
                    "properties": {
                        "sessionId": { "type": "string" },
                        "maxLines": { "type": "integer", "minimum": 1, "maximum": 10000 },
                        "maxBytes": { "type": "integer", "minimum": 1, "maximum": 1048576 },
                        "stripAnsi": { "type": "boolean", "description": "Strip ANSI color and OSC control sequences (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "get_host_stats".into(),
                description: "Collect live CPU, memory, root disk usage, load average, and uptime from an active SSH terminal session.".into(),
                scope: "sessions:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId"],
                    "properties": {
                        "sessionId": { "type": "string" }
                    }
                }),
            },
            McpToolSpec {
                name: "get_group_stats".into(),
                description: "Concurrently collect live CPU, memory, root disk usage, and load average across multiple active SSH sessions (by group, hostIds, or sessionIds) and return a cluster summary highlighting peak CPU/memory/disk nodes.".into(),
                scope: "sessions:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "group": { "type": "string", "description": "Group name or path (e.g. 'ts' or 'ts/es')" },
                        "hostIds": { "type": "array", "items": { "type": "string" }, "description": "Optional explicit hostIds list" },
                        "sessionIds": { "type": "array", "items": { "type": "string" }, "description": "Optional explicit active SSH sessionIds list" },
                        "includeSubgroups": { "type": "boolean", "description": "Include hosts in nested child groups (default true)" },
                        "query": { "type": "string", "description": "Filter group hosts by label/address/tag substring" },
                        "tag": { "type": "string", "description": "Filter group hosts by exact tag" },
                        "excludeLabels": { "type": "array", "items": { "type": "string" }, "description": "Exclude hosts matching these labels (e.g. ['gateway'])" },
                        "maxHosts": { "type": "integer", "minimum": 1, "maximum": 24, "description": "Maximum hosts to sample (default 12, max 24)" }
                    }
                }),
            },
            McpToolSpec {
                name: "focus_session".into(),
                description: "Switch the flip UI to a session's tab/pane and optionally bring the flip window to the front for live demonstration.".into(),
                scope: "sessions:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId"],
                    "properties": {
                        "sessionId": { "type": "string" },
                        "bringToFront": { "type": "boolean", "description": "Raise and focus the flip window (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "search_command_history".into(),
                description: "Full-text search local FTS5 command history (secret commands excluded).".into(),
                scope: "history:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "hostId": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                    }
                }),
            },
            McpToolSpec {
                name: "list_session_logs".into(),
                description: "List recorded terminal session logs metadata (never returns encryption keys).".into(),
                scope: "logs:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            },
            McpToolSpec {
                name: "read_session_log".into(),
                description: "Read recorded terminal output text bounded by maxBytes (sets truncated=true when capped).".into(),
                scope: "logs:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["logId"],
                    "properties": {
                        "logId": { "type": "string" },
                        "maxBytes": { "type": "integer", "minimum": 1, "maximum": 1048576 },
                        "stripAnsi": { "type": "boolean", "description": "Strip ANSI/OSC sequences (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "open_local_terminal".into(),
                description: "Open a new local terminal session in flip (appears as an MCP-badged tab).".into(),
                scope: "sessions:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "cwd": { "type": "string" },
                        "cols": { "type": "integer" },
                        "rows": { "type": "integer" },
                        "bringToFront": { "type": "boolean", "description": "Raise the flip window so user can watch live (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "connect_host".into(),
                description: "Connect to a saved SSH host by hostId or label (+ optional group), waits for SSH shell readiness by default, and opens/focuses an MCP-badged tab in flip.".into(),
                scope: "sessions:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "hostId": { "type": "string" },
                        "label": { "type": "string" },
                        "group": { "type": "string", "description": "Optional group name/path (e.g. 'ts') to disambiguate hosts with identical labels" },
                        "reuseExisting": { "type": "boolean", "description": "If true (default), reuse and focus an already-running SSH session for this host instead of opening a duplicate tab" },
                        "bringToFront": { "type": "boolean", "description": "Raise the flip window so user can watch live (default true)" },
                        "waitReadySecs": { "type": "integer", "minimum": 0, "maximum": 60, "description": "Wait up to N seconds for SSH handshake & shell prompt readiness before returning (default 15)" },
                        "cols": { "type": "integer" },
                        "rows": { "type": "integer" }
                    }
                }),
            },
            McpToolSpec {
                name: "open_group_split".into(),
                description: "Concurrently connect multiple SSH hosts (from a group like 'ts' / 'ts/es' or explicit hostIds) and tile them side-by-side into readable split-pane tab(s) in flip (auto-paginating into multiple split tabs when exceeding panesPerTab).".into(),
                scope: "sessions:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "group": { "type": "string", "description": "Group name or path (e.g. 'ts/es' or 'ts')" },
                        "hostIds": { "type": "array", "items": { "type": "string" }, "description": "Optional explicit hostIds list instead of group" },
                        "includeSubgroups": { "type": "boolean", "description": "Include hosts in nested child groups such as 'ts/es' when querying 'ts' (default true)" },
                        "query": { "type": "string", "description": "Optional substring filter on host label, address, or tags" },
                        "tag": { "type": "string", "description": "Optional exact tag filter" },
                        "excludeLabels": { "type": "array", "items": { "type": "string" }, "description": "Optional list of host labels to exclude (e.g. ['gateway'])" },
                        "maxHosts": { "type": "integer", "minimum": 1, "maximum": 24, "description": "Maximum total hosts to connect (default 6, max 24)" },
                        "panesPerTab": { "type": "integer", "minimum": 1, "maximum": 6, "description": "Maximum split panes per tab before auto-paginating into additional split tabs (default 6, max 6)" },
                        "direction": { "type": "string", "enum": ["grid", "horizontal", "vertical"], "description": "Split layout arrangement (default 'grid')" },
                        "reuseExisting": { "type": "boolean", "description": "Reuse already-running SSH sessions for matching hosts (default true)" },
                        "bringToFront": { "type": "boolean", "description": "Raise flip window to front (default true)" },
                        "enableBroadcast": { "type": "boolean", "description": "Enable UI keyboard broadcast mode on the opened split tab(s) so user keystrokes go to all panes (default false)" },
                        "waitReadySecs": { "type": "integer", "minimum": 0, "maximum": 60, "description": "Wait up to N seconds for SSH readiness across all panes (default 15)" }
                    }
                }),
            },
            McpToolSpec {
                name: "close_session".into(),
                description: "Close an active terminal session (requires confirmation).".into(),
                scope: "sessions:write".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId"],
                    "properties": { "sessionId": { "type": "string" } }
                }),
            },
            McpToolSpec {
                name: "run_command".into(),
                description: "Run a shell command in an active session with bounded timeout, real exit code, and clean ANSI-stripped output (requires UI confirmation).".into(),
                scope: "sessions:exec".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId", "command"],
                    "properties": {
                        "sessionId": { "type": "string" },
                        "command": { "type": "string" },
                        "timeoutSecs": { "type": "integer", "minimum": 1, "maximum": 600 },
                        "maxBytes": { "type": "integer", "minimum": 1, "maximum": 1048576 },
                        "stripAnsi": { "type": "boolean", "description": "Strip ANSI/OSC escape sequences and wrapper echo (default true)" },
                        "bringToFront": { "type": "boolean", "description": "Focus this terminal tab & raise flip window so user watches command run live (default false)" }
                    }
                }),
            },
            McpToolSpec {
                name: "broadcast_command".into(),
                description: "Execute a shell command across multiple cluster hosts (by group, hostIds, or sessionIds) with optional auto-connect & auto-split, parallel/canary/serial rollout strategy, single merged approval for mutating commands (auto-approved for read-only checks under smart policy), and automatic output-fingerprint grouping & outlier detection.".into(),
                scope: "sessions:exec".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["command"],
                    "properties": {
                        "command": { "type": "string", "description": "Shell command to run across all target hosts" },
                        "sessionIds": { "type": "array", "items": { "type": "string" }, "description": "Explicit active sessionIds to run on (skips group lookup)" },
                        "group": { "type": "string", "description": "Group name or path (e.g. 'ts' or 'ts/es')" },
                        "hostIds": { "type": "array", "items": { "type": "string" }, "description": "Explicit saved hostIds list" },
                        "includeSubgroups": { "type": "boolean", "description": "Include child groups when targeting a group (default true)" },
                        "query": { "type": "string", "description": "Optional substring filter on host label/address/tags" },
                        "tag": { "type": "string", "description": "Optional exact tag filter" },
                        "excludeLabels": { "type": "array", "items": { "type": "string" }, "description": "Exclude hosts matching these labels (e.g. ['gateway'])" },
                        "maxHosts": { "type": "integer", "minimum": 1, "maximum": 24, "description": "Maximum hosts to target (default 12, max 24)" },
                        "autoConnect": { "type": "boolean", "description": "Automatically SSH-connect group hosts that are not already running (default true)" },
                        "autoSplit": { "type": "boolean", "description": "Tile group hosts into split-pane tab(s) in flip so user watches live (default true)" },
                        "panesPerTab": { "type": "integer", "minimum": 1, "maximum": 6, "description": "Max panes per split tab when autoSplit=true (default 6)" },
                        "direction": { "type": "string", "enum": ["grid", "horizontal", "vertical"], "description": "Split layout when autoSplit=true (default 'grid')" },
                        "waitReadySecs": { "type": "integer", "minimum": 0, "maximum": 60, "description": "Wait up to N seconds for newly opened SSH sessions to reach Running (default 15)" },
                        "strategy": { "type": "string", "enum": ["parallel", "canary", "serial"], "description": "Execution strategy: default 'parallel' for read-only commands, 'canary' (node 0 first, then parallel rest) for mutating commands; 'serial' for one-by-one rolling execution" },
                        "failFast": { "type": "boolean", "description": "Stop before remaining hosts on first failure (default true for canary/serial, false for parallel)" },
                        "timeoutSecs": { "type": "integer", "minimum": 1, "maximum": 600 },
                        "maxBytesPerHost": { "type": "integer", "minimum": 1, "maximum": 262144, "description": "Max output bytes kept per host (default 32768)" },
                        "stripAnsi": { "type": "boolean", "description": "Strip ANSI/OSC escape codes and wrapper echo (default true)" },
                        "bringToFront": { "type": "boolean", "description": "Bring flip window to front so user watches cluster run live (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "send_input".into(),
                description: "Send raw keystrokes to an active session (always requires UI confirmation; never shares command allowlist).".into(),
                scope: "sessions:exec".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId", "data"],
                    "properties": {
                        "sessionId": { "type": "string" },
                        "data": { "type": "string" }
                    }
                }),
            },
            McpToolSpec {
                name: "resize_session".into(),
                description: "Resize terminal columns and rows for an active session.".into(),
                scope: "sessions:exec".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId", "cols", "rows"],
                    "properties": {
                        "sessionId": { "type": "string" },
                        "cols": { "type": "integer", "minimum": 2, "maximum": 1000 },
                        "rows": { "type": "integer", "minimum": 1, "maximum": 500 }
                    }
                }),
            },
            McpToolSpec {
                name: "list_sftp_sessions".into(),
                description: "List active SFTP sessions (returns sftpId, hostId, label, cwd).".into(),
                scope: "sftp:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            },
            McpToolSpec {
                name: "open_sftp".into(),
                description: "Open (or reuse an existing) SFTP session for a saved host by hostId, label (+ optional group), or active SSH sessionId.".into(),
                scope: "sftp:read".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "hostId": { "type": "string" },
                        "label": { "type": "string" },
                        "group": { "type": "string" },
                        "reuseSessionId": { "type": "string", "description": "Optional active SSH sessionId to multiplex the SFTP channel over" }
                    }
                }),
            },
            McpToolSpec {
                name: "close_sftp".into(),
                description: "Close an active SFTP session by sftpId.".into(),
                scope: "sftp:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sftpId"],
                    "properties": { "sftpId": { "type": "string" } }
                }),
            },
            McpToolSpec {
                name: "sftp_list".into(),
                description: "List remote directory entries over an active SFTP session.".into(),
                scope: "sftp:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sftpId", "path"],
                    "properties": {
                        "sftpId": { "type": "string" },
                        "path": { "type": "string" }
                    }
                }),
            },
            McpToolSpec {
                name: "sftp_read_file".into(),
                description: "Read a remote text file over SFTP bounded by maxBytes (default 1 MiB, sets truncated=true when capped).".into(),
                scope: "sftp:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sftpId", "remotePath"],
                    "properties": {
                        "sftpId": { "type": "string" },
                        "remotePath": { "type": "string" },
                        "maxBytes": { "type": "integer", "minimum": 1, "maximum": 4194304 }
                    }
                }),
            },
            McpToolSpec {
                name: "sftp_write_file".into(),
                description: "Write text content to a remote file over SFTP with inline Diff preview in UI confirmation and automatic .bak.<timestamp> backup (backup defaults to true).".into(),
                scope: "sftp:write".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sftpId", "remotePath", "content"],
                    "properties": {
                        "sftpId": { "type": "string" },
                        "remotePath": { "type": "string" },
                        "content": { "type": "string" },
                        "backup": { "type": "boolean", "description": "If true (default) and target file exists, save a timestamped .bak backup before overwriting" }
                    }
                }),
            },
            McpToolSpec {
                name: "sftp_patch_file".into(),
                description: "Safely patch specific text blocks inside an existing remote file over SFTP (exact search-and-replace with uniqueness check, colored Diff approval card, and automatic .bak.<timestamp> backup). Preferred over sftp_write_file for large configs like nginx.conf.".into(),
                scope: "sftp:write".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sftpId", "remotePath"],
                    "properties": {
                        "sftpId": { "type": "string" },
                        "remotePath": { "type": "string" },
                        "oldText": { "type": "string", "description": "Shorthand single edit: exact existing text to replace" },
                        "newText": { "type": "string", "description": "Shorthand single edit: replacement text" },
                        "replaceAll": { "type": "boolean", "description": "For shorthand single edit: replace all occurrences (default false)" },
                        "edits": {
                            "type": "array",
                            "description": "Batch of atomic { oldText, newText, replaceAll? } hunks applied in order",
                            "items": {
                                "type": "object",
                                "required": ["oldText", "newText"],
                                "properties": {
                                    "oldText": { "type": "string" },
                                    "newText": { "type": "string" },
                                    "replaceAll": { "type": "boolean" }
                                }
                            }
                        },
                        "backup": { "type": "boolean", "description": "Save a timestamped .bak backup before applying patch (default true)" }
                    }
                }),
            },
            McpToolSpec {
                name: "broadcast_sftp_patch".into(),
                description: "Cluster-wide exact text patch of the same remote config file across a host group or hostIds over SFTP: pre-validates every host in memory before writing, presents ONE unified Diff approval card, saves automatic .bak.<timestamp> backups, defaults to canary rollout (node 0 first), and optionally runs verifyCommand (e.g. 'nginx -t') with automatic rollback on verification failure.".into(),
                scope: "sftp:write".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["remotePath"],
                    "properties": {
                        "remotePath": { "type": "string", "description": "Remote config file path on each target host (e.g. '/etc/nginx/nginx.conf')" },
                        "group": { "type": "string", "description": "Group name or path (e.g. 'ts' or 'ts/es')" },
                        "hostIds": { "type": "array", "items": { "type": "string" }, "description": "Optional explicit hostIds list" },
                        "includeSubgroups": { "type": "boolean", "description": "Include hosts in nested child groups (default true)" },
                        "query": { "type": "string", "description": "Optional substring filter on host label/address/tags" },
                        "tag": { "type": "string", "description": "Optional exact tag filter" },
                        "excludeLabels": { "type": "array", "items": { "type": "string" }, "description": "Exclude hosts matching these labels" },
                        "maxHosts": { "type": "integer", "minimum": 1, "maximum": 24, "description": "Maximum hosts to patch (default 12, max 24)" },
                        "oldText": { "type": "string", "description": "Shorthand single edit: exact existing text to replace" },
                        "newText": { "type": "string", "description": "Shorthand single edit: replacement text" },
                        "replaceAll": { "type": "boolean", "description": "For shorthand single edit: replace all occurrences (default false)" },
                        "edits": {
                            "type": "array",
                            "description": "Batch of atomic { oldText, newText, replaceAll? } hunks applied in order",
                            "items": {
                                "type": "object",
                                "required": ["oldText", "newText"],
                                "properties": {
                                    "oldText": { "type": "string" },
                                    "newText": { "type": "string" },
                                    "replaceAll": { "type": "boolean" }
                                }
                            }
                        },
                        "backup": { "type": "boolean", "description": "Save a timestamped .bak backup on every host before patching (default true)" },
                        "strategy": { "type": "string", "enum": ["canary", "parallel", "serial"], "description": "Rollout strategy (default 'canary': patch & verify node 0 first, then fan out remaining nodes)" },
                        "failFast": { "type": "boolean", "description": "Stop before remaining hosts if a node fails patch or verification (default true for canary/serial, false for parallel)" },
                        "verifyCommand": { "type": "string", "description": "Optional validation command executed over SSH after patching each host (e.g. 'nginx -t'); requires sessions:exec scope" },
                        "rollbackOnVerifyFail": { "type": "boolean", "description": "If verifyCommand exits non-zero, automatically restore the pre-patch content on that host (default true)" },
                        "timeoutSecs": { "type": "integer", "minimum": 1, "maximum": 300, "description": "Timeout per host for verifyCommand (default 30)" }
                    }
                }),
            },
            McpToolSpec {
                name: "start_port_forward".into(),
                description: "Start a saved SSH port forwarding rule by ruleId (requires UI confirmation).".into(),
                scope: "pf:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["ruleId"],
                    "properties": { "ruleId": { "type": "string" } }
                }),
            },
            McpToolSpec {
                name: "stop_port_forward".into(),
                description: "Stop an active SSH port forwarding rule by ruleId (requires UI confirmation).".into(),
                scope: "pf:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["ruleId"],
                    "properties": { "ruleId": { "type": "string" } }
                }),
            },
        ];

        if expose_config {
            tools.push(McpToolSpec {
                name: "export_config".into(),
                description: "Export sanitized plaintext configuration bundle (never exports secrets via MCP; requires UI confirmation).".into(),
                scope: "config:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["destPath"],
                    "properties": { "destPath": { "type": "string" } }
                }),
            });
            tools.push(McpToolSpec {
                name: "import_config".into(),
                description: "Import a plaintext .flip configuration bundle using merge strategy (requires UI confirmation).".into(),
                scope: "config:write".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["bundlePath"],
                    "properties": { "bundlePath": { "type": "string" } }
                }),
            });
        }

        tools
    }

    pub fn resource_catalog(&self) -> Vec<McpResourceSpec> {
        vec![
            McpResourceSpec {
                uri: "flip://hosts".into(),
                name: "Saved SSH Hosts".into(),
                description: "Sanitized list of saved hosts with groupName and groupPath (no passwords or keys).".into(),
                mime_type: "application/json".into(),
            },
            McpResourceSpec {
                uri: "flip://groups".into(),
                name: "Host Groups".into(),
                description: "Hierarchical host group tree with full paths and member counts.".into(),
                mime_type: "application/json".into(),
            },
            McpResourceSpec {
                uri: "flip://sessions".into(),
                name: "Active Terminal Sessions".into(),
                description: "Currently running local and SSH terminal sessions.".into(),
                mime_type: "application/json".into(),
            },
            McpResourceSpec {
                uri: "flip://sftp".into(),
                name: "Active SFTP Sessions".into(),
                description: "Currently open SFTP sessions (sftpId, hostId, label, cwd).".into(),
                mime_type: "application/json".into(),
            },
            McpResourceSpec {
                uri: "flip://port-forwards".into(),
                name: "Port Forwarding Rules".into(),
                description: "Saved SSH port forwarding rules merged with live runtime status.".into(),
                mime_type: "application/json".into(),
            },
            McpResourceSpec {
                uri: "flip://history/all".into(),
                name: "Recent Command History".into(),
                description: "Recent FTS5 command history (secret commands excluded). Use flip://history/{hostId} for a specific host.".into(),
                mime_type: "application/json".into(),
            },
        ]
    }

    pub fn prompt_catalog(&self) -> Vec<McpPromptSpec> {
        vec![
            McpPromptSpec {
                name: "safe_edit_service_config".into(),
                description: "Safely inspect, patch (with automatic .bak backup & Diff approval), validate (e.g. nginx -t), and reload a remote service config via flip MCP.".into(),
                arguments: vec![
                    McpPromptArgSpec {
                        name: "host".into(),
                        description: "Target host label or hostId (e.g. 'gateway')".into(),
                        required: true,
                    },
                    McpPromptArgSpec {
                        name: "group".into(),
                        description: "Optional host group name or path (e.g. 'ts')".into(),
                        required: false,
                    },
                    McpPromptArgSpec {
                        name: "config_path".into(),
                        description: "Remote configuration file path (e.g. '/etc/nginx/nginx.conf')".into(),
                        required: true,
                    },
                    McpPromptArgSpec {
                        name: "service_name".into(),
                        description: "Optional service name (e.g. 'nginx', 'redis', 'haproxy')".into(),
                        required: false,
                    },
                    McpPromptArgSpec {
                        name: "goal".into(),
                        description: "Desired optimization or change goal".into(),
                        required: true,
                    },
                ],
            },
            McpPromptSpec {
                name: "diagnose_host_health".into(),
                description: "Read-only Linux/macOS host health check (CPU, memory, disk, load, failed services, recent logs) displayed live in flip.".into(),
                arguments: vec![
                    McpPromptArgSpec {
                        name: "host".into(),
                        description: "Target host label or hostId".into(),
                        required: true,
                    },
                    McpPromptArgSpec {
                        name: "group".into(),
                        description: "Optional host group name or path".into(),
                        required: false,
                    },
                ],
            },
            McpPromptSpec {
                name: "multi_host_cluster_check".into(),
                description: "Open all hosts in a flip group (e.g. 'ts/es') side-by-side in a split-pane tab and run read-only cluster comparison checks.".into(),
                arguments: vec![
                    McpPromptArgSpec {
                        name: "group".into(),
                        description: "Target group name or path (e.g. 'ts/es')".into(),
                        required: true,
                    },
                    McpPromptArgSpec {
                        name: "check_command".into(),
                        description: "Optional read-only command to inspect on each host (default: uptime, disk & memory)".into(),
                        required: false,
                    },
                ],
            },
            McpPromptSpec {
                name: "live_terminal_demo".into(),
                description: "Bring flip to the foreground, open/focus the target host, and narrate + run commands step by step for the user to watch live.".into(),
                arguments: vec![
                    McpPromptArgSpec {
                        name: "host".into(),
                        description: "Target host label or hostId".into(),
                        required: true,
                    },
                    McpPromptArgSpec {
                        name: "group".into(),
                        description: "Optional host group name or path".into(),
                        required: false,
                    },
                    McpPromptArgSpec {
                        name: "task".into(),
                        description: "What to demonstrate live on the host".into(),
                        required: true,
                    },
                ],
            },
            McpPromptSpec {
                name: "cluster_rolling_config_update".into(),
                description: "Safely roll out a configuration edit across an entire flip host group with canary SFTP patching, automatic .bak backups, syntax verification + auto-rollback, and rolling service reload.".into(),
                arguments: vec![
                    McpPromptArgSpec {
                        name: "group".into(),
                        description: "Target group name or path (e.g. 'ts' or 'ts/es')".into(),
                        required: true,
                    },
                    McpPromptArgSpec {
                        name: "config_path".into(),
                        description: "Remote configuration file path (e.g. '/etc/nginx/nginx.conf')".into(),
                        required: true,
                    },
                    McpPromptArgSpec {
                        name: "verify_command".into(),
                        description: "Optional validation command after patch (e.g. 'nginx -t')".into(),
                        required: false,
                    },
                    McpPromptArgSpec {
                        name: "reload_command".into(),
                        description: "Optional rolling reload command (e.g. 'nginx -s reload')".into(),
                        required: false,
                    },
                    McpPromptArgSpec {
                        name: "goal".into(),
                        description: "Desired configuration change across the cluster".into(),
                        required: true,
                    },
                ],
            },
        ]
    }

    pub fn render_prompt(
        &self,
        name: &str,
        args: &serde_json::Value,
    ) -> Result<McpPromptRendered, (&'static str, String)> {
        let arg = |k: &str| -> String {
            args.get(k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("")
                .to_string()
        };
        match name {
            "safe_edit_service_config" => {
                let host = arg("host");
                let group = arg("group");
                let config_path = arg("config_path");
                let service = arg("service_name");
                let goal = arg("goal");
                if host.is_empty() || config_path.is_empty() || goal.is_empty() {
                    return Err((
                        "INVALID_ARGUMENT",
                        "safe_edit_service_config requires arguments: host, config_path, goal".into(),
                    ));
                }
                let host_ref = if group.is_empty() {
                    format!("host '{host}'")
                } else {
                    format!("host '{group}/{host}'")
                };
                let svc_hint = if service.is_empty() {
                    "the target service".to_string()
                } else {
                    format!("service '{service}'")
                };
                Ok(McpPromptRendered {
                    description: format!("Safe config edit workflow for {config_path} on {host_ref}"),
                    user_message: format!(
                        "Safely update `{config_path}` on {host_ref} ({svc_hint}) with goal: {goal}.\n\n\
                         Follow this exact flip MCP workflow:\n\
                         1. Locate the exact host with `list_hosts` / `get_host` (passing `group` if provided so there is zero ambiguity).\n\
                         2. Open SFTP with `open_sftp` and read `{config_path}` (and any included sub-configs if relevant) via `sftp_read_file`.\n\
                         3. Summarize the current config issues and proposed changes clearly before editing.\n\
                         4. Apply minimal, targeted edits with `sftp_patch_file(..., backup: true)` so the user reviews an exact colored Diff card and flip automatically writes a `.bak.<timestamp>` rollback file.\n\
                         5. Connect/focus the host in flip with `connect_host(..., bringToFront: true)` and validate config syntax FIRST (e.g. `nginx -t` for nginx) via `run_command(..., bringToFront: true)`.\n\
                         6. ONLY if validation exits with code 0, reload {svc_hint} gracefully (never blind restart without validation). If validation fails, report the error and offer rollback from `backupPath`."
                    ),
                })
            }
            "diagnose_host_health" => {
                let host = arg("host");
                let group = arg("group");
                if host.is_empty() {
                    return Err(("INVALID_ARGUMENT", "diagnose_host_health requires argument: host".into()));
                }
                let host_ref = if group.is_empty() {
                    format!("host '{host}'")
                } else {
                    format!("host '{group}/{host}'")
                };
                Ok(McpPromptRendered {
                    description: format!("Read-only health inspection for {host_ref}"),
                    user_message: format!(
                        "Run a read-only health diagnosis on {host_ref} using flip MCP:\n\
                         1. Resolve the host (`get_host`) and connect/focus it in flip (`connect_host`, `bringToFront: true`).\n\
                         2. Collect live metrics via `get_host_stats`.\n\
                         3. Run bounded read-only checks (`uptime`, `df -h`, `free -h`, top CPU/memory processes, and failed systemd units / recent error logs if applicable) — do NOT mutate system state or restart services.\n\
                         4. Present a concise Chinese summary table highlighting bottlenecks, anomalies, and safe next actions."
                    ),
                })
            }
            "multi_host_cluster_check" => {
                let group = arg("group");
                let cmd = arg("check_command");
                if group.is_empty() {
                    return Err((
                        "INVALID_ARGUMENT",
                        "multi_host_cluster_check requires argument: group".into(),
                    ));
                }
                let inspect = if cmd.is_empty() {
                    "uptime && free -h && df -h /".to_string()
                } else {
                    cmd
                };
                Ok(McpPromptRendered {
                    description: format!("Multi-host split-pane inspection for group '{group}'"),
                    user_message: format!(
                        "Inspect all hosts in flip group '{group}' side-by-side:\n\
                         1. Call `open_group_split(group: \"{group}\", direction: \"grid\", bringToFront: true)` so all cluster nodes connect concurrently and tile into split-pane tab(s) in flip.\n\
                         2. Call `get_group_stats(group: \"{group}\")` to collect live CPU, load, memory, and disk utilization across the whole group.\n\
                         3. Call `broadcast_command(group: \"{group}\", command: \"{inspect}\", strategy: \"parallel\")` to run the read-only check concurrently and inspect `outputGroups` / `outliers`.\n\
                         4. Present a clean per-host comparison table highlighting outliers or unhealthy nodes."
                    ),
                })
            }
            "cluster_rolling_config_update" => {
                let group = arg("group");
                let config_path = arg("config_path");
                let verify_cmd = arg("verify_command");
                let reload_cmd = arg("reload_command");
                let goal = arg("goal");
                if group.is_empty() || config_path.is_empty() || goal.is_empty() {
                    return Err((
                        "INVALID_ARGUMENT",
                        "cluster_rolling_config_update requires arguments: group, config_path, goal"
                            .into(),
                    ));
                }
                let verify_step = if verify_cmd.is_empty() {
                    "include `verifyCommand` if the service provides a syntax check (with `rollbackOnVerifyFail: true`)".to_string()
                } else {
                    format!("pass `verifyCommand: \"{verify_cmd}\"` and `rollbackOnVerifyFail: true`")
                };
                let reload_step = if reload_cmd.is_empty() {
                    "If reload is needed, run it with `broadcast_command(group, command, strategy: \"serial\", failFast: true)` so nodes roll cleanly one by one.".to_string()
                } else {
                    format!(
                        "Roll out reload with `broadcast_command(group: \"{group}\", command: \"{reload_cmd}\", strategy: \"serial\", failFast: true)`."
                    )
                };
                Ok(McpPromptRendered {
                    description: format!("Canary rolling config update for '{config_path}' on group '{group}'"),
                    user_message: format!(
                        "Safely roll out '{goal}' on '{config_path}' across flip group '{group}':\n\
                         1. Call `open_group_split(group: \"{group}\", direction: \"grid\", bringToFront: true)` so all target nodes are connected and visible side-by-side.\n\
                         2. Inspect '{config_path}' on a sample host (via `open_sftp` + `sftp_read_file`) to confirm exact anchor lines.\n\
                         3. Call `broadcast_sftp_patch(group: \"{group}\", remotePath: \"{config_path}\", strategy: \"canary\", backup: true, failFast: true, ...)` and {verify_step}.\n\
                         4. {reload_step}\n\
                         5. Summarize per-host patch status, backup paths, and post-reload verification."
                    ),
                })
            }
            "live_terminal_demo" => {
                let host = arg("host");
                let group = arg("group");
                let task = arg("task");
                if host.is_empty() || task.is_empty() {
                    return Err((
                        "INVALID_ARGUMENT",
                        "live_terminal_demo requires arguments: host, task".into(),
                    ));
                }
                let host_ref = if group.is_empty() {
                    format!("host '{host}'")
                } else {
                    format!("host '{group}/{host}'")
                };
                Ok(McpPromptRendered {
                    description: format!("Foreground live terminal demonstration on {host_ref}"),
                    user_message: format!(
                        "Demonstrate '{task}' live inside flip on {host_ref}:\n\
                         1. Call `connect_host` (with `group` if specified, `bringToFront: true`, `waitReadySecs: 15`) so flip comes to front with an MCP-badged tab ready to watch.\n\
                         2. Before each step, briefly explain what the command checks or does.\n\
                         3. Execute concise, transparent commands with `run_command(..., bringToFront: true)` so the user sees every command and output live in flip.\n\
                         4. Summarize the final verified result clearly."
                    ),
                })
            }
            other => Err(("NOT_FOUND", format!("unknown MCP prompt '{other}'"))),
        }
    }

    async fn request_ui_approval(
        &self,
        detail: McpApprovalKind,
        timeout_secs: u64,
    ) -> Result<McpApprovalDecision, (&'static str, String)> {
        if self.approvals_tx.receiver_count() == 0 {
            return Err((
                "USER_DECLINED",
                "no interactive flip UI attached to approve this MCP request".into(),
            ));
        }
        let req_id = new_uuid_v7();
        let (tx, rx) = oneshot::channel();
        self.pending_approvals
            .lock()
            .unwrap()
            .insert(req_id.clone(), tx);

        let _ = self.approvals_tx.send(McpApprovalRequest {
            request_id: req_id.clone(),
            timeout_secs,
            detail,
        });

        match tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), rx).await {
            Ok(Ok(decision)) => {
                if decision.approved {
                    Ok(decision)
                } else {
                    Err(("USER_DECLINED", "user declined the MCP request".into()))
                }
            }
            Ok(Err(_)) => Err(("SESSION_CLOSED", "approval channel closed".into())),
            Err(_) => {
                self.pending_approvals.lock().unwrap().remove(&req_id);
                Err((
                    "APPROVAL_TIMEOUT",
                    format!("approval timed out after {timeout_secs}s"),
                ))
            }
        }
    }

    async fn ensure_authorized_with_scope(
        &self,
        caller: &McpCallerIdentity,
        action_name: &str,
        required_scope: &str,
        timeout_secs: u64,
    ) -> Result<(String, String), (&'static str, String)> {
        if let Ok(Some(client)) = self
            .store
            .get_active_mcp_client_by_fingerprint(&caller.fingerprint)
        {
            self.store.touch_mcp_client_used(&client.id);
            if !client.scopes.iter().any(|s| s == required_scope) {
                return Err((
                    "SCOPE_DENIED",
                    format!(
                        "client '{}' is missing required scope '{required_scope}' (granted: {})",
                        client.client_name,
                        client.scopes.join(", ")
                    ),
                ));
            }
            return Ok((client.id, client.client_name));
        }

        // First-time or revoked client: must obtain interactive UI authorization!
        if self.approvals_tx.receiver_count() == 0 {
            return Err((
                "UNAUTHORIZED_CLIENT",
                format!(
                    "MCP client '{}' ({}) is not authorized in flip",
                    caller.client_name, caller.fingerprint
                ),
            ));
        }

        let decision = self
            .request_ui_approval(
                McpApprovalKind::ClientAuthorize {
                    caller: caller.clone(),
                    requested_tool: action_name.to_string(),
                    required_scope: required_scope.to_string(),
                    suggested_scopes: crate::mcp::DEFAULT_MINIMAL_SCOPES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                },
                timeout_secs,
            )
            .await?;

        let granted = if decision.granted_scopes.is_empty() {
            crate::mcp::DEFAULT_MINIMAL_SCOPES
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            decision.granted_scopes
        };
        let saved = self
            .store
            .upsert_mcp_client(&caller.client_name, &caller.fingerprint, &granted)
            .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;

        if !saved.scopes.iter().any(|s| s == required_scope) {
            return Err((
                "SCOPE_DENIED",
                format!(
                    "client '{}' authorized with [{}], which does not include '{required_scope}'",
                    saved.client_name,
                    saved.scopes.join(", ")
                ),
            ));
        }
        Ok((saved.id, saved.client_name))
    }

    pub async fn handle_rpc(self: &Arc<Self>, req: McpControlRpcRequest) -> McpControlRpcResponse {
        let settings = match self.store.get_settings() {
            Ok(s) => s.mcp,
            Err(e) => return McpControlRpcResponse::err("STORAGE_ERROR", e.to_string()),
        };

        if !settings.server_enabled {
            let _ = self.store.append_mcp_audit_log(
                &req.caller.client_name,
                &req.method,
                &req.params.to_string(),
                "denied:MCP_DISABLED",
                None,
            );
            return McpControlRpcResponse::err(
                "MCP_DISABLED",
                "MCP Server is disabled in flip Settings -> MCP",
            );
        }

        match req.method.as_str() {
            "tools/list" => {
                let tools = self.tool_catalog();
                McpControlRpcResponse::success(serde_json::to_value(tools).unwrap_or_default())
            }
            "resources/list" => {
                let res = self.resource_catalog();
                McpControlRpcResponse::success(serde_json::to_value(res).unwrap_or_default())
            }
            "prompts/list" => {
                let prompts = self.prompt_catalog();
                McpControlRpcResponse::success(serde_json::to_value(prompts).unwrap_or_default())
            }
            "prompts/get" => {
                let name = req
                    .params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                let args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({}));
                match self.render_prompt(name, &args) {
                    Ok(rendered) => {
                        McpControlRpcResponse::success(serde_json::to_value(rendered).unwrap_or_default())
                    }
                    Err((code, msg)) => McpControlRpcResponse::err(code, msg),
                }
            }
            "resources/read" => self.handle_resource_read(&req.caller, &req.params, &settings).await,
            "tools/call" => self.handle_tool_call(&req.caller, &req.params, &settings).await,
            other => McpControlRpcResponse::err(
                "METHOD_NOT_FOUND",
                format!("unknown control RPC method '{other}'"),
            ),
        }
    }

    async fn handle_resource_read(
        &self,
        caller: &McpCallerIdentity,
        params: &serde_json::Value,
        settings: &crate::store::settings::McpSettings,
    ) -> McpControlRpcResponse {
        let uri = params
            .get("uri")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let required_scope = if uri == "flip://hosts"
            || uri == "flip://groups"
            || uri == "flip://port-forwards"
        {
            "hosts:read"
        } else if uri == "flip://sessions" {
            "sessions:read"
        } else if uri == "flip://sftp" {
            "sftp:read"
        } else if uri.starts_with("flip://history/") {
            "history:read"
        } else {
            return McpControlRpcResponse::err(
                "NOT_FOUND",
                format!("unknown MCP resource URI '{uri}'"),
            );
        };

        let (client_id, _) = match self
            .ensure_authorized_with_scope(
                caller,
                &format!("resource:{uri}"),
                required_scope,
                settings.approval_timeout_secs,
            )
            .await
        {
            Ok(c) => c,
            Err((code, msg)) => {
                let _ = self.store.append_mcp_audit_log(
                    &caller.client_name,
                    &format!("resource:{uri}"),
                    &params.to_string(),
                    &format!("denied:{code}"),
                    None,
                );
                return McpControlRpcResponse::err(code, msg);
            }
        };

        let res: FlipResult<serde_json::Value> = if uri == "flip://hosts" {
            let groups = self.store.list_groups().unwrap_or_default();
            let gmap = build_group_path_map(&groups);
            self.store.list_hosts().map(|hosts| {
                let sanitized: Vec<serde_json::Value> = hosts
                    .into_iter()
                    .map(|h| sanitize_host_for_mcp(h, &gmap))
                    .collect();
                serde_json::json!({ "hosts": sanitized })
            })
        } else if uri == "flip://groups" {
            let hosts = self.store.list_hosts().unwrap_or_default();
            self.store.list_groups().map(|groups| {
                serde_json::json!({ "groups": summarize_groups_for_mcp(&groups, &hosts) })
            })
        } else if uri == "flip://sessions" {
            let sessions = self.sessions.list_sessions();
            Ok(serde_json::json!({ "sessions": sessions }))
        } else if uri == "flip://sftp" {
            let sessions = self.sftp.list_sessions();
            Ok(serde_json::json!({ "sessions": sessions }))
        } else if uri == "flip://port-forwards" {
            let states = self.pf.list_states();
            self.store.list_port_forward_rules().map(|rules| {
                serde_json::json!({ "rules": summarize_pf_rules_for_mcp(rules, &states) })
            })
        } else {
            let host_key = uri.strip_prefix("flip://history/").unwrap_or("all");
            let host_filter = if host_key == "all" || host_key.is_empty() {
                None
            } else {
                Some(host_key)
            };
            self.store
                .search_command_history(None, host_filter, 100)
                .map(|entries| serde_json::json!({ "history": entries }))
        };

        match res {
            Ok(val) => {
                let _ = self.store.append_mcp_audit_log(
                    &client_id,
                    &format!("resource:{uri}"),
                    &params.to_string(),
                    "ok",
                    None,
                );
                McpControlRpcResponse::success(serde_json::json!({
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": serde_json::to_string_pretty(&val).unwrap_or_default()
                }))
            }
            Err(e) => {
                let _ = self.store.append_mcp_audit_log(
                    &client_id,
                    &format!("resource:{uri}"),
                    &params.to_string(),
                    "error",
                    None,
                );
                McpControlRpcResponse::err("TOOL_ERROR", e.to_string())
            }
        }
    }

    async fn handle_tool_call(
        self: &Arc<Self>,
        caller: &McpCallerIdentity,
        params: &serde_json::Value,
        settings: &crate::store::settings::McpSettings,
    ) -> McpControlRpcResponse {
        let _permit = match self.concurrency.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => {
                return McpControlRpcResponse::err("SERVER_SHUTTING_DOWN", "MCP runtime closed");
            }
        };

        let tool_name = params
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        let args_str = args.to_string();
        let session_id_opt = args
            .get("sessionId")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let Some(spec) = self.tool_catalog().into_iter().find(|t| t.name == tool_name) else {
            let _ = self.store.append_mcp_audit_log(
                &caller.client_name,
                tool_name,
                &args_str,
                "error:TOOL_NOT_FOUND",
                session_id_opt.as_deref(),
            );
            return McpControlRpcResponse::err(
                "TOOL_NOT_FOUND",
                format!("unknown or disabled MCP tool '{tool_name}'"),
            );
        };

        let (client_id, client_name) = match self
            .ensure_authorized_with_scope(
                caller,
                tool_name,
                &spec.scope,
                settings.approval_timeout_secs,
            )
            .await
        {
            Ok(c) => c,
            Err((code, msg)) => {
                let _ = self.store.append_mcp_audit_log(
                    &caller.client_name,
                    tool_name,
                    &args_str,
                    &format!("denied:{code}"),
                    session_id_opt.as_deref(),
                );
                return McpControlRpcResponse::err(code, msg);
            }
        };

        // Secondary least-privilege scope checks for composite cluster operations
        let mut secondary_scopes: Vec<&str> = Vec::new();
        if tool_name == "broadcast_command"
            && args
                .get("sessionIds")
                .and_then(|v| v.as_array())
                .is_none_or(|a| a.is_empty())
            && (args.get("group").is_some() || args.get("hostIds").is_some())
            && args
                .get("autoConnect")
                .and_then(|v| v.as_bool())
                .unwrap_or(true)
        {
            secondary_scopes.push("sessions:write");
        } else if tool_name == "broadcast_sftp_patch" {
            secondary_scopes.push("sftp:read");
            if args
                .get("verifyCommand")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
            {
                secondary_scopes.push("sessions:exec");
            }
        }
        for sec_scope in secondary_scopes {
            if let Err((code, msg)) = self
                .ensure_authorized_with_scope(
                    caller,
                    tool_name,
                    sec_scope,
                    settings.approval_timeout_secs,
                )
                .await
            {
                let _ = self.store.append_mcp_audit_log(
                    &caller.client_name,
                    tool_name,
                    &args_str,
                    &format!("denied:{code}"),
                    session_id_opt.as_deref(),
                );
                return McpControlRpcResponse::err(code, msg);
            }
        }

        let outcome = self
            .execute_authorized_tool(
                &client_id,
                &client_name,
                tool_name,
                &args,
                settings,
            )
            .await;

        let audit_status = if outcome.ok {
            "ok".to_string()
        } else {
            format!(
                "error:{}",
                outcome.error_code.as_deref().unwrap_or("UNKNOWN")
            )
        };
        let eff_session_id = session_id_opt.or_else(|| {
            outcome
                .result
                .as_ref()
                .and_then(|r| r.get("sessionId"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
        });
        let _ = self.store.append_mcp_audit_log(
            &client_id,
            tool_name,
            &args_str,
            &audit_status,
            eff_session_id.as_deref(),
        );

        outcome
    }

    async fn confirm_write_op(
        &self,
        client_id: &str,
        client_name: &str,
        tool: &str,
        target_label: String,
        session_id: Option<String>,
        summary: String,
        raw_command_for_allowlist: Option<&str>,
        timeout_secs: u64,
    ) -> Result<(), (&'static str, String)> {
        let policy = self
            .store
            .get_settings()
            .map(|s| s.mcp.approval_policy)
            .unwrap_or_else(|_| "smart".into());
        let client_trusted = self.trusted_clients.lock().unwrap().contains(client_id);
        let catastrophic = raw_command_for_allowlist.is_some_and(is_catastrophic_command);

        // Policy `auto` or explicit runtime client trust: auto-approve everything authorized by scope
        // EXCEPT catastrophic commands and config bundle export/import.
        if (policy == "auto" || client_trusted)
            && !catastrophic
            && tool != "export_config"
            && tool != "import_config"
        {
            return Ok(());
        }

        // Policy `smart` (default): auto-approve non-destructive host/SFTP connections and
        // provably read-only inspection commands (even pipelines with `|`, `;`, `&&`).
        if policy == "smart" {
            if matches!(tool, "connect_host" | "open_group_split" | "open_sftp") {
                return Ok(());
            }
            if matches!(tool, "run_command" | "broadcast_command")
                && raw_command_for_allowlist.is_some_and(is_safe_readonly_command)
            {
                return Ok(());
            }
        }

        let (dangerous, has_meta, can_allow_prefix, suggested_prefix) =
            if tool == "run_command"
                && let Some(cmd) = raw_command_for_allowlist
            {
                let meta = has_shell_metacharacters(cmd);
                let dang = is_dangerous_command(cmd);
                let blocked_bin = is_allowlist_blocked_binary(cmd);
                let first_tok = cmd
                    .split_whitespace()
                    .next()
                    .map(str::to_string)
                    .filter(|s| !s.is_empty());
                let eligible = !meta && !dang && !blocked_bin && first_tok.is_some();

                // Check session prefix allowlist ONLY for clean, non-dangerous, non-blocked `run_command` (§6.16A)!
                if eligible && let Some(ref sid) = session_id {
                    let map = self.session_prefix_allowlist.lock().unwrap();
                    if let Some(prefixes) = map.get(&(client_id.to_string(), sid.clone())) {
                        let cmd_trim = cmd.trim();
                        if prefixes.iter().any(|p| {
                            cmd_trim == p || cmd_trim.starts_with(&format!("{p} "))
                        }) {
                            return Ok(());
                        }
                    }
                }
                (dang, meta, eligible, if eligible { first_tok } else { None })
            } else {
                // `send_input` NEVER shares `run_command`'s allowlist!
                let dang = raw_command_for_allowlist.is_some_and(is_dangerous_command);
                let meta = raw_command_for_allowlist.is_some_and(has_shell_metacharacters);
                (dang, meta, false, None)
            };

        let expected_prefix = suggested_prefix.clone();
        let decision = self
            .request_ui_approval(
                McpApprovalKind::ToolConfirm {
                    client_id: client_id.to_string(),
                    client_name: client_name.to_string(),
                    tool: tool.to_string(),
                    target_label,
                    session_id: session_id.clone(),
                    summary,
                    dangerous,
                    has_metacharacters: has_meta,
                    can_allow_session_prefix: can_allow_prefix,
                    suggested_prefix,
                },
                timeout_secs,
            )
            .await?;

        if decision.trust_client_for_run && !catastrophic {
            self.trusted_clients
                .lock()
                .unwrap()
                .insert(client_id.to_string());
        }

        if can_allow_prefix
            && let (Some(sid), Some(prefix), Some(expected)) =
                (session_id, decision.allow_session_prefix, expected_prefix)
        {
            let p = prefix.trim().to_string();
            // Only allow saving the exact server-computed safe command prefix (blocks prefix spoofing)
            if p == expected
                && !p.is_empty()
                && !has_shell_metacharacters(&p)
                && !is_dangerous_command(&p)
                && !is_allowlist_blocked_binary(&p)
            {
                let mut map = self.session_prefix_allowlist.lock().unwrap();
                let list = map.entry((client_id.to_string(), sid)).or_default();
                if !list.contains(&p) {
                    list.push(p);
                }
            }
        }
        Ok(())
    }

    async fn execute_authorized_tool(
        self: &Arc<Self>,
        client_id: &str,
        client_name: &str,
        tool: &str,
        args: &serde_json::Value,
        settings: &crate::store::settings::McpSettings,
    ) -> McpControlRpcResponse {
        match tool {
            "list_groups" => {
                let hosts = self.store.list_hosts().unwrap_or_default();
                match self.store.list_groups() {
                    Ok(groups) => {
                        let out = summarize_groups_for_mcp(&groups, &hosts);
                        McpControlRpcResponse::success(serde_json::json!({
                            "groups": out,
                            "count": out.len(),
                            "truncated": false
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("STORAGE_ERROR", e.to_string()),
                }
            }
            "list_hosts" => {
                let group_filter = args
                    .get("group")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let query_filter = args
                    .get("query")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty());
                let tag_filter = args
                    .get("tag")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let groups = self.store.list_groups().unwrap_or_default();
                let gmap = build_group_path_map(&groups);
                match self.store.list_hosts() {
                    Ok(hosts) => {
                        let out: Vec<serde_json::Value> = hosts
                            .into_iter()
                            .filter(|h| {
                                if let Some(gf) = group_filter
                                    && !host_matches_group(h, gf, &gmap)
                                {
                                    return false;
                                }
                                if let Some(tg) = tag_filter
                                    && !h.tags.iter().any(|x| x.eq_ignore_ascii_case(tg))
                                {
                                    return false;
                                }
                                if let Some(ref q) = query_filter {
                                    let gpath = h
                                        .group_id
                                        .as_deref()
                                        .and_then(|gid| gmap.get(gid))
                                        .map(|(_, p)| p.as_str())
                                        .unwrap_or("");
                                    let hit = h.label.to_ascii_lowercase().contains(q)
                                        || h.address.to_ascii_lowercase().contains(q)
                                        || gpath.to_ascii_lowercase().contains(q)
                                        || h.tags.iter().any(|t| t.to_ascii_lowercase().contains(q));
                                    if !hit {
                                        return false;
                                    }
                                }
                                true
                            })
                            .map(|h| sanitize_host_for_mcp(h, &gmap))
                            .collect();
                        McpControlRpcResponse::success(serde_json::json!({
                            "hosts": out,
                            "count": out.len(),
                            "truncated": false
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("STORAGE_ERROR", e.to_string()),
                }
            }
            "get_host" => {
                let host_id = args.get("hostId").and_then(|v| v.as_str());
                let label = args.get("label").and_then(|v| v.as_str());
                let group = args.get("group").and_then(|v| v.as_str());
                let groups = self.store.list_groups().unwrap_or_default();
                let gmap = build_group_path_map(&groups);
                match resolve_host_for_mcp(&self.store, host_id, label, group, &gmap) {
                    Ok(h) => McpControlRpcResponse::success(sanitize_host_for_mcp(h, &gmap)),
                    Err((code, msg)) => McpControlRpcResponse::err(code, msg),
                }
            }
            "list_snippets" => {
                let query = args
                    .get("query")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty());
                let tag = args
                    .get("tag")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                match self.store.list_snippets() {
                    Ok(snips) => {
                        let out: Vec<serde_json::Value> = snips
                            .into_iter()
                            .filter(|s| {
                                if let Some(tg) = tag
                                    && !s.tags.iter().any(|x| x.eq_ignore_ascii_case(tg))
                                {
                                    return false;
                                }
                                if let Some(ref q) = query {
                                    let hit = s.label.to_ascii_lowercase().contains(q)
                                        || s.script.to_ascii_lowercase().contains(q)
                                        || s.folder
                                            .as_deref()
                                            .is_some_and(|f| f.to_ascii_lowercase().contains(q))
                                        || s.tags.iter().any(|x| x.to_ascii_lowercase().contains(q));
                                    if !hit {
                                        return false;
                                    }
                                }
                                true
                            })
                            .map(|s| serde_json::to_value(s).unwrap_or_default())
                            .collect();
                        McpControlRpcResponse::success(serde_json::json!({
                            "snippets": out,
                            "count": out.len(),
                            "truncated": false
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("STORAGE_ERROR", e.to_string()),
                }
            }
            "list_port_forwards" => {
                let states = self.pf.list_states();
                match self.store.list_port_forward_rules() {
                    Ok(rules) => {
                        let out = summarize_pf_rules_for_mcp(rules, &states);
                        McpControlRpcResponse::success(serde_json::json!({
                            "rules": out,
                            "count": out.len(),
                            "truncated": false
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("STORAGE_ERROR", e.to_string()),
                }
            }
            "list_sessions" => {
                let sessions = self.sessions.list_sessions();
                McpControlRpcResponse::success(serde_json::json!({
                    "sessions": sessions,
                    "count": sessions.len(),
                    "truncated": false
                }))
            }
            "read_terminal_output" => {
                let Some(sid) = args.get("sessionId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sessionId");
                };
                let max_lines = args
                    .get("maxLines")
                    .and_then(|v| v.as_u64())
                    .map(|v| (v as usize).min(settings.max_output_lines))
                    .unwrap_or(settings.max_output_lines);
                let max_bytes = args
                    .get("maxBytes")
                    .and_then(|v| v.as_u64())
                    .map(|v| (v as usize).min(settings.max_output_bytes))
                    .unwrap_or(settings.max_output_bytes);
                let strip_ansi = args
                    .get("stripAnsi")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                match self.sessions.read_terminal_tail(sid, max_lines, max_bytes) {
                    Ok((raw_output, truncated)) => {
                        let output = if strip_ansi {
                            strip_ansi_and_osc(&raw_output)
                        } else {
                            raw_output
                        };
                        McpControlRpcResponse::success(serde_json::json!({
                            "sessionId": sid,
                            "output": output,
                            "bytes": output.len(),
                            "truncated": truncated,
                            "ansiStripped": strip_ansi
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("SESSION_ERROR", e.to_string()),
                }
            }
            "get_host_stats" => {
                let Some(sid) = args.get("sessionId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sessionId");
                };
                match self.sessions.collect_session_host_stats(sid).await {
                    Ok(stats) => {
                        McpControlRpcResponse::success(serde_json::to_value(stats).unwrap_or_default())
                    }
                    Err(e) => McpControlRpcResponse::err("SESSION_ERROR", e.to_string()),
                }
            }
            "get_group_stats" => {
                let explicit_sids: Vec<String> = dedup_non_empty_strings(args.get("sessionIds"));

                let mut targets: Vec<(String, Option<String>, String)> = Vec::new();
                let mut unconnected: Vec<serde_json::Value> = Vec::new();
                let matched_hosts_count: usize;

                if !explicit_sids.is_empty() {
                    matched_hosts_count = explicit_sids.len();
                    for sid in explicit_sids {
                        match self.sessions.get_session(&sid) {
                            Ok(info) if matches!(info.state, SessionState::Running) => {
                                targets.push((info.session_id, info.host_id, info.title));
                            }
                            Ok(info) => {
                                unconnected.push(serde_json::json!({
                                    "sessionId": sid,
                                    "hostLabel": info.title,
                                    "reason": format!("session state is {:?}", info.state),
                                }));
                            }
                            Err(_) => {
                                unconnected.push(serde_json::json!({
                                    "sessionId": sid,
                                    "reason": "session not found",
                                }));
                            }
                        }
                    }
                } else {
                    let (selected, _total_matched, gmap, _group_arg) =
                        match select_cluster_hosts_from_args(&self.store, args, 12) {
                            Ok(v) => v,
                            Err((code, msg)) => return McpControlRpcResponse::err(code, msg),
                        };
                    matched_hosts_count = selected.len();
                    let active_sessions = self.sessions.list_sessions();
                    for h in selected {
                        let gp = h
                            .group_id
                            .as_deref()
                            .and_then(|gid| gmap.get(gid))
                            .map(|(_, p)| p.clone());
                        if let Some(sess) = active_sessions.iter().find(|s| {
                            s.host_id.as_deref() == Some(h.id.as_str())
                                && matches!(s.state, SessionState::Running)
                        }) {
                            targets.push((sess.session_id.clone(), Some(h.id.clone()), h.label.clone()));
                        } else {
                            unconnected.push(serde_json::json!({
                                "hostId": h.id,
                                "hostLabel": h.label,
                                "groupPath": gp,
                                "address": h.address,
                                "hint": "Call open_group_split or connect_host first to open an active SSH session"
                            }));
                        }
                    }
                }

                let mut join_set = JoinSet::new();
                for (idx, (sid, host_id, label)) in targets.into_iter().enumerate() {
                    let sessions_arc = Arc::clone(&self.sessions);
                    join_set.spawn(async move {
                        let res = sessions_arc.collect_session_host_stats(&sid).await;
                        (idx, sid, host_id, label, res)
                    });
                }

                let mut collected_rows: Vec<(usize, serde_json::Value, Option<crate::ssh::stats::RemoteHostStats>, String)> =
                    Vec::new();
                let mut errors: Vec<serde_json::Value> = Vec::new();
                while let Some(joined) = join_set.join_next().await {
                    if let Ok((idx, sid, host_id, label, res)) = joined {
                        match res {
                            Ok(st) => {
                                let mem_pct = match (st.mem_used_mib, st.mem_total_mib) {
                                    (Some(used), Some(total)) if total > 0 => {
                                        Some(((used as f64 / total as f64) * 1000.0).round() / 10.0)
                                    }
                                    _ => None,
                                };
                                let row = serde_json::json!({
                                    "sessionId": sid,
                                    "hostId": host_id,
                                    "hostLabel": label,
                                    "osName": st.os_name,
                                    "hostname": st.hostname,
                                    "uptimeSecs": st.uptime_secs,
                                    "loadAvg1m": st.load_avg_1m,
                                    "cpuCores": st.cpu_cores,
                                    "cpuUsagePct": st.cpu_usage_pct,
                                    "memUsedMib": st.mem_used_mib,
                                    "memTotalMib": st.mem_total_mib,
                                    "memUsagePct": mem_pct,
                                    "diskRootPct": st.disk_root_pct,
                                    "sampledAt": st.sampled_at,
                                });
                                collected_rows.push((idx, row, Some(st), label));
                            }
                            Err(e) => {
                                errors.push(serde_json::json!({
                                    "sessionId": sid,
                                    "hostId": host_id,
                                    "hostLabel": label,
                                    "error": e.to_string(),
                                }));
                            }
                        }
                    }
                }
                collected_rows.sort_by_key(|(idx, _, _, _)| *idx);

                let mut cpu_sum = 0.0f64;
                let mut cpu_cnt = 0usize;
                let mut max_cpu: Option<(f64, String)> = None;
                let mut max_mem: Option<(f64, String)> = None;
                let mut max_disk: Option<(u8, String)> = None;
                let mut hosts_json = Vec::with_capacity(collected_rows.len());

                for (_, row, st_opt, label) in collected_rows {
                    if let Some(st) = st_opt {
                        if let Some(cpu) = st.cpu_usage_pct {
                            cpu_sum += cpu;
                            cpu_cnt += 1;
                            if max_cpu.as_ref().is_none_or(|(m, _)| cpu > *m) {
                                max_cpu = Some((cpu, label.clone()));
                            }
                        }
                        if let (Some(used), Some(total)) = (st.mem_used_mib, st.mem_total_mib)
                            && total > 0
                        {
                            let pct = ((used as f64 / total as f64) * 1000.0).round() / 10.0;
                            if max_mem.as_ref().is_none_or(|(m, _)| pct > *m) {
                                max_mem = Some((pct, label.clone()));
                            }
                        }
                        if let Some(disk) = st.disk_root_pct
                            && max_disk.as_ref().is_none_or(|(m, _)| disk > *m)
                        {
                            max_disk = Some((disk, label.clone()));
                        }
                    }
                    hosts_json.push(row);
                }

                let avg_cpu = if cpu_cnt > 0 {
                    Some(((cpu_sum / cpu_cnt as f64) * 10.0).round() / 10.0)
                } else {
                    None
                };

                McpControlRpcResponse::success(serde_json::json!({
                    "summary": {
                        "matchedHosts": matched_hosts_count,
                        "collectedCount": hosts_json.len(),
                        "errorCount": errors.len(),
                        "unconnectedCount": unconnected.len(),
                        "avgCpuUsagePct": avg_cpu,
                        "maxCpuUsagePct": max_cpu.as_ref().map(|(v, _)| *v),
                        "maxCpuHost": max_cpu.map(|(_, h)| h),
                        "maxMemUsagePct": max_mem.as_ref().map(|(v, _)| *v),
                        "maxMemHost": max_mem.map(|(_, h)| h),
                        "maxDiskRootPct": max_disk.as_ref().map(|(v, _)| *v),
                        "maxDiskHost": max_disk.map(|(_, h)| h),
                    },
                    "hosts": hosts_json,
                    "errors": errors,
                    "unconnectedHosts": unconnected,
                }))
            }
            "focus_session" => {
                let Some(sid) = args.get("sessionId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sessionId");
                };
                let bring_to_front = args
                    .get("bringToFront")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                match self.sessions.get_session(sid) {
                    Ok(info) => {
                        let _ = self.mcp_focus_tx.send(McpFocusSessionEvent {
                            session_id: sid.to_string(),
                            bring_to_front,
                            client_name: client_name.to_string(),
                        });
                        McpControlRpcResponse::success(serde_json::json!({
                            "sessionId": sid,
                            "title": info.title,
                            "focused": true,
                            "broughtToFront": bring_to_front
                        }))
                    }
                    Err(_) => McpControlRpcResponse::err("NOT_FOUND", "session not found"),
                }
            }
            "search_command_history" => {
                let query = args.get("query").and_then(|v| v.as_str());
                let host_id = args.get("hostId").and_then(|v| v.as_str());
                let limit = args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .map(|n| (n as usize).clamp(1, 200))
                    .unwrap_or(50);
                match self.store.search_command_history(query, host_id, limit) {
                    Ok(entries) => McpControlRpcResponse::success(serde_json::json!({
                        "entries": entries,
                        "count": entries.len(),
                        "truncated": entries.len() >= limit
                    })),
                    Err(e) => McpControlRpcResponse::err("STORAGE_ERROR", e.to_string()),
                }
            }
            "list_session_logs" => match list_session_logs(&self.store) {
                Ok(logs) => McpControlRpcResponse::success(serde_json::json!({
                    "logs": logs,
                    "count": logs.len(),
                    "truncated": false
                })),
                Err(e) => McpControlRpcResponse::err("STORAGE_ERROR", e.to_string()),
            },
            "read_session_log" => {
                let Some(log_id) = args.get("logId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing logId");
                };
                let max_bytes = args
                    .get("maxBytes")
                    .and_then(|v| v.as_u64())
                    .map(|v| (v as usize).min(settings.max_output_bytes))
                    .unwrap_or(settings.max_output_bytes);
                let strip_ansi = args
                    .get("stripAnsi")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                match read_session_log_events(&self.store, &self.data_dir, log_id, None, None, Some(64)) {
                    Ok(slice) => {
                        let mut text = String::new();
                        let mut truncated = slice.next_frame_seq.is_some();
                        for ev in slice.events {
                            if ev.kind == "o" {
                                if text.len() + ev.data.len() > max_bytes {
                                    let remain = max_bytes.saturating_sub(text.len());
                                    let mut cut = remain;
                                    while cut > 0 && !ev.data.is_char_boundary(cut) {
                                        cut -= 1;
                                    }
                                    text.push_str(&ev.data[..cut]);
                                    truncated = true;
                                    break;
                                }
                                text.push_str(&ev.data);
                            }
                        }
                        let final_text = if strip_ansi {
                            strip_ansi_and_osc(&text)
                        } else {
                            text
                        };
                        McpControlRpcResponse::success(serde_json::json!({
                            "logId": log_id,
                            "incomplete": slice.incomplete,
                            "output": final_text,
                            "bytes": final_text.len(),
                            "truncated": truncated,
                            "ansiStripped": strip_ansi
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("LOG_ERROR", e.to_string()),
                }
            }
            "open_local_terminal" => {
                let cwd = args.get("cwd").and_then(|v| v.as_str()).map(str::to_string);
                let cols = args.get("cols").and_then(|v| v.as_u64()).unwrap_or(100) as u16;
                let rows = args.get("rows").and_then(|v| v.as_u64()).unwrap_or(30) as u16;
                let bring_to_front = args
                    .get("bringToFront")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let app_cfg = self.store.get_settings().unwrap_or_default();
                let opts = LocalPtyOptions {
                    shell: app_cfg.terminal.custom_shell,
                    cwd,
                    cols: cols.clamp(2, 1000),
                    rows: rows.clamp(1, 500),
                    enable_shell_integration: app_cfg.terminal.shell_integration_enabled,
                    skip_runtime_shells: app_cfg.terminal.skip_runtime_shells,
                    ..Default::default()
                };
                match self.sessions.create_local_session(opts) {
                    Ok(info) => {
                        let _ = self.mcp_sessions_tx.send(McpSessionOpenedEvent {
                            info: info.clone(),
                            client_name: client_name.to_string(),
                            bring_to_front,
                            group_path: None,
                        });
                        McpControlRpcResponse::success(serde_json::json!({
                            "sessionId": info.session_id,
                            "session": info
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("PTY_ERROR", e.to_string()),
                }
            }
            "connect_host" => {
                let host_id = args.get("hostId").and_then(|v| v.as_str());
                let label = args.get("label").and_then(|v| v.as_str());
                let group = args.get("group").and_then(|v| v.as_str());
                let reuse_existing = args
                    .get("reuseExisting")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let bring_to_front = args
                    .get("bringToFront")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let wait_ready_secs = args
                    .get("waitReadySecs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(15)
                    .min(60);

                let groups = self.store.list_groups().unwrap_or_default();
                let gmap = build_group_path_map(&groups);
                let target = match resolve_host_for_mcp(&self.store, host_id, label, group, &gmap) {
                    Ok(h) => h,
                    Err((code, msg)) => return McpControlRpcResponse::err(code, msg),
                };
                let group_path = target
                    .group_id
                    .as_deref()
                    .and_then(|gid| gmap.get(gid))
                    .map(|(_, p)| p.clone());

                if reuse_existing
                    && let Some(existing) = self.sessions.list_sessions().into_iter().find(|s| {
                        s.host_id.as_deref() == Some(target.id.as_str())
                            && matches!(s.state, SessionState::Running)
                    })
                {
                    let _ = self.mcp_focus_tx.send(McpFocusSessionEvent {
                        session_id: existing.session_id.clone(),
                        bring_to_front,
                        client_name: client_name.to_string(),
                    });
                    return McpControlRpcResponse::success(serde_json::json!({
                        "sessionId": existing.session_id,
                        "hostLabel": target.label,
                        "groupPath": group_path,
                        "reused": true,
                        "ready": true,
                        "session": existing
                    }));
                }

                let display_name = match &group_path {
                    Some(gp) => format!("{gp}/{}", target.label),
                    None => target.label.clone(),
                };
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "connect_host",
                        format!("{display_name} ({}:{})", target.address, target.port),
                        None,
                        format!(
                            "Open SSH connection to saved host '{display_name}' ({}:{})",
                            target.address, target.port
                        ),
                        None,
                        settings.approval_timeout_secs,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }
                let cols = args.get("cols").and_then(|v| v.as_u64()).unwrap_or(100) as u16;
                let rows = args.get("rows").and_then(|v| v.as_u64()).unwrap_or(30) as u16;
                let req = SshConnectRequest {
                    host_id: Some(target.id.clone()),
                    enable_shell_integration: true,
                    cols: cols.clamp(2, 1000),
                    rows: rows.clamp(1, 500),
                    ..Default::default()
                };
                match self.sessions.create_ssh_session(Arc::clone(&self.store), req) {
                    Ok(mut info) => {
                        let _ = self.mcp_sessions_tx.send(McpSessionOpenedEvent {
                            info: info.clone(),
                            client_name: client_name.to_string(),
                            bring_to_front,
                            group_path: group_path.clone(),
                        });

                        let mut ready = info.state == SessionState::Running;
                        if wait_ready_secs > 0 && !ready {
                            let deadline = Instant::now() + Duration::from_secs(wait_ready_secs);
                            let mut reached_running_at: Option<Instant> = None;
                            while Instant::now() < deadline {
                                if let Ok(cur) = self.sessions.get_session(&info.session_id) {
                                    info = cur;
                                    match info.state {
                                        SessionState::Running => {
                                            ready = true;
                                            let off = self
                                                .sessions
                                                .session_output_offset(&info.session_id)
                                                .unwrap_or(0);
                                            if off > 0 {
                                                // Brief settle so remote login banner/prompt finishes printing
                                                tokio::time::sleep(Duration::from_millis(250)).await;
                                                break;
                                            }
                                            let first = *reached_running_at
                                                .get_or_insert_with(Instant::now);
                                            if first.elapsed() >= Duration::from_millis(1200) {
                                                break;
                                            }
                                        }
                                        SessionState::Failed | SessionState::Closed | SessionState::Exited => {
                                            let err_msg = info
                                                .error
                                                .clone()
                                                .unwrap_or_else(|| "SSH connection failed or closed".into());
                                            return McpControlRpcResponse::err("SSH_CONNECT_FAILED", err_msg);
                                        }
                                        SessionState::Starting => {}
                                    }
                                }
                                tokio::time::sleep(Duration::from_millis(80)).await;
                            }
                        }

                        McpControlRpcResponse::success(serde_json::json!({
                            "sessionId": info.session_id,
                            "hostLabel": target.label,
                            "groupPath": group_path,
                            "reused": false,
                            "ready": ready,
                            "session": info
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("SSH_ERROR", e.to_string()),
                }
            }
            "open_group_split" => {
                let (targets, total_matched, gmap, group_arg) =
                    match select_cluster_hosts_from_args(&self.store, args, 6) {
                        Ok(v) => v,
                        Err((code, msg)) => return McpControlRpcResponse::err(code, msg),
                    };
                let panes_per_tab = args
                    .get("panesPerTab")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(6)
                    .clamp(1, 6) as usize;
                let direction = match args.get("direction").and_then(|v| v.as_str()).unwrap_or("grid") {
                    "horizontal" => "horizontal",
                    "vertical" => "vertical",
                    _ => "grid",
                };
                let reuse_existing = args
                    .get("reuseExisting")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let bring_to_front = args
                    .get("bringToFront")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let enable_broadcast = args
                    .get("enableBroadcast")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let wait_ready_secs = args
                    .get("waitReadySecs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(15)
                    .min(60);

                let base_title = group_arg
                    .as_deref()
                    .map(str::to_string)
                    .unwrap_or_else(|| "Cluster".to_string());
                let tab_title = format!("{base_title} ({})", targets.len());
                let planned_tabs = targets.len().div_ceil(panes_per_tab);
                let summary_lines: Vec<String> = targets
                    .iter()
                    .map(|h| {
                        let gp = h
                            .group_id
                            .as_deref()
                            .and_then(|gid| gmap.get(gid))
                            .map(|(_, p)| format!("{p}/"))
                            .unwrap_or_default();
                        format!("  - {gp}{} ({}:{})", h.label, h.address, h.port)
                    })
                    .collect();
                let confirm_summary = format!(
                    "Open {} host(s) across {} {direction} split tab(s) '{tab_title}'{}:\n{}",
                    targets.len(),
                    planned_tabs,
                    if enable_broadcast {
                        " [UI broadcast=ON]"
                    } else {
                        ""
                    },
                    summary_lines.join("\n")
                );

                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "open_group_split",
                        tab_title.clone(),
                        None,
                        confirm_summary,
                        None,
                        settings.approval_timeout_secs,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }

                let outcome = self
                    .open_cluster_sessions_and_split(
                        targets,
                        &gmap,
                        group_arg.as_deref(),
                        client_name,
                        panes_per_tab,
                        direction,
                        reuse_existing,
                        true,
                        false,
                        bring_to_front,
                        enable_broadcast,
                        wait_ready_secs,
                    )
                    .await;

                if outcome.opened.is_empty() {
                    return McpControlRpcResponse::err(
                        "SSH_ERROR",
                        format!(
                            "failed to open any session in split group: {:?}",
                            outcome.failed_hosts
                        ),
                    );
                }

                let mut ready_count = 0usize;
                let items: Vec<serde_json::Value> = outcome
                    .opened
                    .into_iter()
                    .map(|(h, info, reused)| {
                        let ready = info.state == SessionState::Running;
                        if ready {
                            ready_count += 1;
                        }
                        let gp = h
                            .group_id
                            .as_deref()
                            .and_then(|gid| gmap.get(gid))
                            .map(|(_, p)| p.clone());
                        serde_json::json!({
                            "sessionId": info.session_id,
                            "hostId": h.id,
                            "hostLabel": h.label,
                            "groupPath": gp,
                            "reused": reused,
                            "ready": ready,
                            "state": info.state,
                            "error": info.error,
                        })
                    })
                    .collect();

                McpControlRpcResponse::success(serde_json::json!({
                    "title": tab_title,
                    "direction": direction,
                    "tabsOpened": outcome.tabs_opened,
                    "panesPerTab": panes_per_tab,
                    "enableBroadcast": enable_broadcast,
                    "sessions": items,
                    "readyCount": ready_count,
                    "totalOpened": items.len(),
                    "totalMatched": total_matched,
                    "truncated": total_matched > items.len(),
                    "errors": outcome.failed_hosts,
                }))
            }
            "close_session" => {
                let Some(sid) = args.get("sessionId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sessionId");
                };
                let label = self
                    .sessions
                    .get_session(sid)
                    .map(|s| s.title)
                    .unwrap_or_else(|_| sid.to_string());
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "close_session",
                        label,
                        Some(sid.to_string()),
                        format!("Close terminal session {sid}"),
                        None,
                        settings.approval_timeout_secs,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }
                match self.sessions.close_session(sid) {
                    Ok(()) => {
                        self.clear_session_allowlist(sid);
                        McpControlRpcResponse::success(serde_json::json!({
                            "sessionId": sid,
                            "closed": true
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("SESSION_ERROR", e.to_string()),
                }
            }
            "resize_session" => {
                let Some(sid) = args.get("sessionId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sessionId");
                };
                let cols = args.get("cols").and_then(|v| v.as_u64()).unwrap_or(100) as u16;
                let rows = args.get("rows").and_then(|v| v.as_u64()).unwrap_or(30) as u16;
                match self.sessions.resize_session(sid, cols.clamp(2, 1000), rows.clamp(1, 500)) {
                    Ok(()) => McpControlRpcResponse::success(serde_json::json!({
                        "sessionId": sid,
                        "cols": cols,
                        "rows": rows
                    })),
                    Err(e) => McpControlRpcResponse::err("SESSION_ERROR", e.to_string()),
                }
            }
            "send_input" => {
                let Some(sid) = args.get("sessionId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sessionId");
                };
                let Some(data) = args.get("data").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing data");
                };
                let info = match self.sessions.get_session(sid) {
                    Ok(i) => i,
                    Err(_) => return McpControlRpcResponse::err("SESSION_CLOSED", "session not found"),
                };
                if info.state == SessionState::Closed || info.state == SessionState::Exited {
                    return McpControlRpcResponse::err("SESSION_CLOSED", "session is no longer active");
                }
                // `send_input` ALWAYS requires interactive confirmation and NEVER uses prefix allowlist!
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "send_input",
                        info.title,
                        Some(sid.to_string()),
                        format!("Send raw input ({} bytes): {:?}", data.len(), data.chars().take(120).collect::<String>()),
                        Some(data),
                        settings.approval_timeout_secs,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }
                let lock = self.session_write_lock(sid);
                let _guard = lock.lock().await;
                match self.sessions.send_input(sid, data.as_bytes().to_vec()) {
                    Ok(()) => McpControlRpcResponse::success(serde_json::json!({
                        "sessionId": sid,
                        "bytesSent": data.len()
                    })),
                    Err(e) => McpControlRpcResponse::err("SESSION_ERROR", e.to_string()),
                }
            }
            "run_command" => {
                let Some(sid) = args.get("sessionId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sessionId");
                };
                let Some(command) = args.get("command").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing command");
                };
                let cmd_trim = command.trim();
                if cmd_trim.is_empty() {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "command cannot be empty");
                }
                let info = match self.sessions.get_session(sid) {
                    Ok(i) => i,
                    Err(_) => return McpControlRpcResponse::err("SESSION_CLOSED", "session not found"),
                };
                if info.state == SessionState::Closed || info.state == SessionState::Exited {
                    return McpControlRpcResponse::err("SESSION_CLOSED", "session is no longer active");
                }

                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "run_command",
                        info.title.clone(),
                        Some(sid.to_string()),
                        cmd_trim.to_string(),
                        Some(cmd_trim),
                        settings.approval_timeout_secs,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }

                let timeout_secs = args
                    .get("timeoutSecs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(settings.command_timeout_secs)
                    .clamp(1, 600);
                let max_bytes = args
                    .get("maxBytes")
                    .and_then(|v| v.as_u64())
                    .map(|v| (v as usize).min(settings.max_output_bytes))
                    .unwrap_or(settings.max_output_bytes);
                let strip_ansi = args
                    .get("stripAnsi")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let bring_to_front = args
                    .get("bringToFront")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                if bring_to_front {
                    let _ = self.mcp_focus_tx.send(McpFocusSessionEvent {
                        session_id: sid.to_string(),
                        bring_to_front: true,
                        client_name: client_name.to_string(),
                    });
                }

                let lock = self.session_write_lock(sid);
                let res = run_command_in_session_arc(
                    Arc::clone(&self.sessions),
                    lock,
                    sid.to_string(),
                    info.host_id.clone(),
                    info.title.clone(),
                    cmd_trim.to_string(),
                    timeout_secs,
                    max_bytes,
                    strip_ansi,
                )
                .await;

                if let Some(err_msg) = res.error {
                    let err_code = if err_msg.contains("cannot be empty") {
                        "INVALID_ARGUMENT"
                    } else if err_msg.contains("session") && (err_msg.contains("closed") || err_msg.contains("ended") || err_msg.contains("not active")) {
                        "SESSION_CLOSED"
                    } else {
                        "SESSION_ERROR"
                    };
                    return McpControlRpcResponse::err(err_code, err_msg);
                }

                McpControlRpcResponse::success(serde_json::json!({
                    "sessionId": res.session_id,
                    "command": cmd_trim,
                    "exitCode": res.exit_code,
                    "output": res.output,
                    "bytes": res.bytes,
                    "truncated": res.truncated,
                    "timedOut": res.timed_out,
                    "ansiStripped": strip_ansi
                }))
            }
            "broadcast_command" => {
                let Some(command) = args.get("command").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing command");
                };
                let cmd_trim = command.trim();
                if cmd_trim.is_empty()
                    || cmd_trim.trim_end_matches([';', '\r', '\n', ' ']).is_empty()
                {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "command cannot be empty");
                }

                let readonly_cmd = is_safe_readonly_command(cmd_trim);
                let strategy = match args.get("strategy").and_then(|v| v.as_str()) {
                    Some("parallel") => "parallel",
                    Some("canary") => "canary",
                    Some("serial") => "serial",
                    _ => {
                        if readonly_cmd {
                            "parallel"
                        } else {
                            "canary"
                        }
                    }
                };
                let fail_fast = args
                    .get("failFast")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(strategy != "parallel");
                let timeout_secs = args
                    .get("timeoutSecs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(settings.command_timeout_secs)
                    .clamp(1, 600);
                let max_bytes_per_host = args
                    .get("maxBytesPerHost")
                    .and_then(|v| v.as_u64())
                    .map(|v| (v as usize).min(settings.max_output_bytes).clamp(1, 262_144))
                    .unwrap_or_else(|| 32_768.min(settings.max_output_bytes));
                let strip_ansi = args
                    .get("stripAnsi")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let bring_to_front = args
                    .get("bringToFront")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let auto_connect = args
                    .get("autoConnect")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let auto_split = args
                    .get("autoSplit")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let panes_per_tab = args
                    .get("panesPerTab")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(6)
                    .clamp(1, 6) as usize;
                let direction = match args.get("direction").and_then(|v| v.as_str()).unwrap_or("grid") {
                    "horizontal" => "horizontal",
                    "vertical" => "vertical",
                    _ => "grid",
                };
                let wait_ready_secs = args
                    .get("waitReadySecs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(15)
                    .min(60);

                let explicit_sids: Vec<String> = dedup_non_empty_strings(args.get("sessionIds"));

                // Resolve target preview BEFORE approval so the single merged approval card shows exact hosts
                let mut target_preview_lines: Vec<String> = Vec::new();
                let target_title: String;
                let selected_group_hosts: Option<(
                    Vec<crate::store::entities::HostRecord>,
                    HashMap<String, (String, String)>,
                    Option<String>,
                )>;

                if !explicit_sids.is_empty() {
                    let mut valid_count = 0usize;
                    for sid in &explicit_sids {
                        if let Ok(info) = self.sessions.get_session(sid)
                            && matches!(info.state, SessionState::Running)
                        {
                            valid_count += 1;
                            target_preview_lines
                                .push(format!("  - {} (session {})", info.title, &sid[..sid.len().min(8)]));
                        }
                    }
                    if valid_count == 0 {
                        return McpControlRpcResponse::err(
                            "SESSION_CLOSED",
                            "none of the provided sessionIds are currently running",
                        );
                    }
                    target_title = format!("Broadcast ({valid_count} session(s))");
                    selected_group_hosts = None;
                } else {
                    let (hosts, _total_matched, gmap, group_arg) =
                        match select_cluster_hosts_from_args(&self.store, args, 12) {
                            Ok(v) => v,
                            Err((code, msg)) => return McpControlRpcResponse::err(code, msg),
                        };
                    for h in &hosts {
                        let gp = h
                            .group_id
                            .as_deref()
                            .and_then(|gid| gmap.get(gid))
                            .map(|(_, p)| format!("{p}/"))
                            .unwrap_or_default();
                        target_preview_lines.push(format!("  - {gp}{} ({}:{})", h.label, h.address, h.port));
                    }
                    let base = group_arg.as_deref().unwrap_or("Cluster");
                    target_title = format!("{base} ({} host(s))", hosts.len());
                    selected_group_hosts = Some((hosts, gmap, group_arg));
                }

                let confirm_summary = format!(
                    "Cluster Broadcast [{strategy}{}]\nCommand:\n  {cmd_trim}\n\nTargets ({}):\n{}",
                    if fail_fast { ", failFast" } else { "" },
                    target_preview_lines.len(),
                    target_preview_lines.join("\n")
                );

                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "broadcast_command",
                        target_title.clone(),
                        None,
                        confirm_summary,
                        Some(cmd_trim),
                        settings.approval_timeout_secs,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }

                // Resolve active sessions (auto-connecting & auto-splitting group hosts if requested)
                let mut exec_targets: Vec<(String, Option<String>, String)> = Vec::new();
                let mut failed_hosts: Vec<serde_json::Value> = Vec::new();
                let mut tabs_opened = 0usize;

                if !explicit_sids.is_empty() {
                    for sid in explicit_sids {
                        match self.sessions.get_session(&sid) {
                            Ok(info) if matches!(info.state, SessionState::Running) => {
                                exec_targets.push((info.session_id, info.host_id, info.title));
                            }
                            Ok(info) => {
                                failed_hosts.push(serde_json::json!({
                                    "sessionId": sid,
                                    "hostLabel": info.title,
                                    "error": format!("session state is {:?}", info.state),
                                }));
                            }
                            Err(_) => {
                                failed_hosts.push(serde_json::json!({
                                    "sessionId": sid,
                                    "error": "session not found",
                                }));
                            }
                        }
                    }
                    if bring_to_front && let Some((first_sid, _, _)) = exec_targets.first() {
                        let _ = self.mcp_focus_tx.send(McpFocusSessionEvent {
                            session_id: first_sid.clone(),
                            bring_to_front: true,
                            client_name: client_name.to_string(),
                        });
                    }
                } else if let Some((hosts, gmap, group_arg)) = selected_group_hosts {
                    if auto_connect {
                        let outcome = self
                            .open_cluster_sessions_and_split(
                                hosts,
                                &gmap,
                                group_arg.as_deref(),
                                client_name,
                                panes_per_tab,
                                direction,
                                true,
                                auto_split,
                                true,
                                bring_to_front,
                                false,
                                wait_ready_secs,
                            )
                            .await;
                        tabs_opened = outcome.tabs_opened;
                        failed_hosts.extend(outcome.failed_hosts);
                        for (h, info, _) in outcome.opened {
                            if info.state == SessionState::Running {
                                exec_targets.push((info.session_id, Some(h.id), h.label));
                            } else {
                                failed_hosts.push(serde_json::json!({
                                    "sessionId": info.session_id,
                                    "hostId": h.id,
                                    "hostLabel": h.label,
                                    "state": info.state,
                                    "error": info.error.unwrap_or_else(|| "SSH session did not become ready in time".into()),
                                }));
                            }
                        }
                    } else {
                        let active = self.sessions.list_sessions();
                        for h in hosts {
                            if let Some(sess) = active.iter().find(|s| {
                                s.host_id.as_deref() == Some(h.id.as_str())
                                    && matches!(s.state, SessionState::Running)
                            }) {
                                exec_targets.push((sess.session_id.clone(), Some(h.id), h.label));
                            } else {
                                failed_hosts.push(serde_json::json!({
                                    "hostId": h.id,
                                    "hostLabel": h.label,
                                    "error": "host has no running SSH session (set autoConnect=true or call open_group_split first)",
                                }));
                            }
                        }
                        if bring_to_front && let Some((first_sid, _, _)) = exec_targets.first() {
                            let _ = self.mcp_focus_tx.send(McpFocusSessionEvent {
                                session_id: first_sid.clone(),
                                bring_to_front: true,
                                client_name: client_name.to_string(),
                            });
                        }
                    }
                }

                if exec_targets.is_empty() {
                    return McpControlRpcResponse::err(
                        "SESSION_ERROR",
                        format!("no ready sessions available for broadcast: {:?}", failed_hosts),
                    );
                }

                let mut results: Vec<BroadcastHostCommandResult> = Vec::new();
                let mut skipped: Vec<serde_json::Value> = Vec::new();
                let mut aborted_by_fail_fast = false;

                match strategy {
                    "serial" => {
                        for (idx, (sid, host_id, label)) in exec_targets.iter().enumerate() {
                            let lock = self.session_write_lock(sid);
                            let res = run_command_in_session_arc(
                                Arc::clone(&self.sessions),
                                lock,
                                sid.clone(),
                                host_id.clone(),
                                label.clone(),
                                cmd_trim.to_string(),
                                timeout_secs,
                                max_bytes_per_host,
                                strip_ansi,
                            )
                            .await;
                            let ok = res.error.is_none() && !res.timed_out && res.exit_code == Some(0);
                            results.push(res);
                            if !ok && fail_fast && idx + 1 < exec_targets.len() {
                                aborted_by_fail_fast = true;
                                for (rem_sid, rem_hid, rem_label) in &exec_targets[idx + 1..] {
                                    skipped.push(serde_json::json!({
                                        "sessionId": rem_sid,
                                        "hostId": rem_hid,
                                        "hostLabel": rem_label,
                                        "reason": format!("aborted by failFast after failure on '{label}'"),
                                    }));
                                }
                                break;
                            }
                        }
                    }
                    "canary" => {
                        let (first_sid, first_hid, first_label) = &exec_targets[0];
                        let lock = self.session_write_lock(first_sid);
                        let canary_res = run_command_in_session_arc(
                            Arc::clone(&self.sessions),
                            lock,
                            first_sid.clone(),
                            first_hid.clone(),
                            first_label.clone(),
                            cmd_trim.to_string(),
                            timeout_secs,
                            max_bytes_per_host,
                            strip_ansi,
                        )
                        .await;
                        let canary_ok = canary_res.error.is_none()
                            && !canary_res.timed_out
                            && canary_res.exit_code == Some(0);
                        results.push(canary_res);

                        if !canary_ok && fail_fast && exec_targets.len() > 1 {
                            aborted_by_fail_fast = true;
                            for (rem_sid, rem_hid, rem_label) in &exec_targets[1..] {
                                skipped.push(serde_json::json!({
                                    "sessionId": rem_sid,
                                    "hostId": rem_hid,
                                    "hostLabel": rem_label,
                                    "reason": format!("aborted after canary host '{first_label}' failed"),
                                }));
                            }
                        } else if exec_targets.len() > 1 {
                            let mut join_set = JoinSet::new();
                            for (idx, (sid, host_id, label)) in exec_targets.into_iter().enumerate().skip(1) {
                                let sessions_arc = Arc::clone(&self.sessions);
                                let lock = self.session_write_lock(&sid);
                                let cmd_owned = cmd_trim.to_string();
                                join_set.spawn(async move {
                                    let res = run_command_in_session_arc(
                                        sessions_arc,
                                        lock,
                                        sid,
                                        host_id,
                                        label,
                                        cmd_owned,
                                        timeout_secs,
                                        max_bytes_per_host,
                                        strip_ansi,
                                    )
                                    .await;
                                    (idx, res)
                                });
                            }
                            let mut rest: Vec<(usize, BroadcastHostCommandResult)> = Vec::new();
                            while let Some(joined) = join_set.join_next().await {
                                if let Ok(pair) = joined {
                                    rest.push(pair);
                                }
                            }
                            rest.sort_by_key(|(idx, _)| *idx);
                            results.extend(rest.into_iter().map(|(_, r)| r));
                        }
                    }
                    _ => {
                        // parallel
                        let mut join_set = JoinSet::new();
                        for (idx, (sid, host_id, label)) in exec_targets.into_iter().enumerate() {
                            let sessions_arc = Arc::clone(&self.sessions);
                            let lock = self.session_write_lock(&sid);
                            let cmd_owned = cmd_trim.to_string();
                            join_set.spawn(async move {
                                let res = run_command_in_session_arc(
                                    sessions_arc,
                                    lock,
                                    sid,
                                    host_id,
                                    label,
                                    cmd_owned,
                                    timeout_secs,
                                    max_bytes_per_host,
                                    strip_ansi,
                                )
                                .await;
                                (idx, res)
                            });
                        }
                        let mut ordered: Vec<(usize, BroadcastHostCommandResult)> = Vec::new();
                        while let Some(joined) = join_set.join_next().await {
                            if let Ok(pair) = joined {
                                ordered.push(pair);
                            }
                        }
                        ordered.sort_by_key(|(idx, _)| *idx);
                        results.extend(ordered.into_iter().map(|(_, r)| r));
                    }
                }

                let (summary, output_groups, outliers) = summarize_broadcast_results(
                    &results,
                    strategy,
                    skipped.len(),
                    aborted_by_fail_fast,
                );

                McpControlRpcResponse::success(serde_json::json!({
                    "command": cmd_trim,
                    "target": target_title,
                    "tabsOpened": tabs_opened,
                    "ansiStripped": strip_ansi,
                    "summary": summary,
                    "outputGroups": output_groups,
                    "outliers": outliers,
                    "results": results,
                    "skipped": skipped,
                    "failedHosts": failed_hosts,
                }))
            }
            "list_sftp_sessions" => {
                let sessions = self.sftp.list_sessions();
                McpControlRpcResponse::success(serde_json::json!({
                    "sessions": sessions,
                    "count": sessions.len(),
                    "truncated": false
                }))
            }
            "open_sftp" => {
                let host_id_arg = args.get("hostId").and_then(|v| v.as_str());
                let label_arg = args.get("label").and_then(|v| v.as_str());
                let group_arg = args.get("group").and_then(|v| v.as_str());
                let reuse_sid_arg = args.get("reuseSessionId").and_then(|v| v.as_str());

                let inferred_host_id: Option<String> = if host_id_arg.is_none()
                    && label_arg.is_none()
                    && let Some(rsid) = reuse_sid_arg
                {
                    self.sessions
                        .get_session(rsid)
                        .ok()
                        .and_then(|s| s.host_id)
                } else {
                    None
                };

                let groups = self.store.list_groups().unwrap_or_default();
                let gmap = build_group_path_map(&groups);
                let target = match resolve_host_for_mcp(
                    &self.store,
                    host_id_arg.or(inferred_host_id.as_deref()),
                    label_arg,
                    group_arg,
                    &gmap,
                ) {
                    Ok(h) => h,
                    Err((code, msg)) => return McpControlRpcResponse::err(code, msg),
                };

                // Reuse already-open SFTP session to this host if present
                if let Some(existing) = self
                    .sftp
                    .list_sessions()
                    .into_iter()
                    .find(|s| s.host_id.as_deref() == Some(target.id.as_str()))
                {
                    return McpControlRpcResponse::success(serde_json::json!({
                        "sftpId": existing.sftp_id,
                        "reused": true,
                        "session": existing
                    }));
                }

                let group_path = target
                    .group_id
                    .as_deref()
                    .and_then(|gid| gmap.get(gid))
                    .map(|(_, p)| p.clone());
                let display_name = match &group_path {
                    Some(gp) => format!("{gp}/{}", target.label),
                    None => target.label.clone(),
                };
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "open_sftp",
                        format!("{display_name} ({}:{})", target.address, target.port),
                        None,
                        format!(
                            "Open SFTP session to saved host '{display_name}' ({}:{})",
                            target.address, target.port
                        ),
                        None,
                        settings.approval_timeout_secs,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }

                let reuse_handle = reuse_sid_arg
                    .and_then(|sid| self.sessions.get_ssh_handle(sid))
                    .or_else(|| {
                        self.sessions
                            .list_sessions()
                            .into_iter()
                            .find(|s| {
                                s.host_id.as_deref() == Some(target.id.as_str())
                                    && matches!(s.state, SessionState::Running)
                            })
                            .and_then(|s| self.sessions.get_ssh_handle(&s.session_id))
                    });
                let prompt_req = self
                    .sessions
                    .make_prompt_requester(format!("mcp-sftp-{}", new_uuid_v7()));
                let req = SshConnectRequest {
                    host_id: Some(target.id.clone()),
                    ..Default::default()
                };
                match self
                    .sftp
                    .open_sftp_session(Arc::clone(&self.store), req, reuse_handle, prompt_req)
                    .await
                {
                    Ok(info) => McpControlRpcResponse::success(serde_json::json!({
                        "sftpId": info.sftp_id,
                        "reused": false,
                        "session": info
                    })),
                    Err(e) => McpControlRpcResponse::err("SFTP_ERROR", e.to_string()),
                }
            }
            "close_sftp" => {
                let Some(sftp_id) = args.get("sftpId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sftpId");
                };
                match self.sftp.close_sftp_session(sftp_id) {
                    Ok(()) => McpControlRpcResponse::success(serde_json::json!({
                        "sftpId": sftp_id,
                        "closed": true
                    })),
                    Err(e) => McpControlRpcResponse::err("SFTP_ERROR", e.to_string()),
                }
            }
            "sftp_list" => {
                let Some(sftp_id) = args.get("sftpId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sftpId");
                };
                let path = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
                match self.sftp.list_remote_dir(sftp_id, path).await {
                    Ok((resolved_path, entries)) => McpControlRpcResponse::success(serde_json::json!({
                        "sftpId": sftp_id,
                        "path": resolved_path,
                        "entries": entries,
                        "count": entries.len(),
                        "truncated": false
                    })),
                    Err(e) => McpControlRpcResponse::err("SFTP_ERROR", e.to_string()),
                }
            }
            "sftp_read_file" => {
                let Some(sftp_id) = args.get("sftpId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sftpId");
                };
                let Some(remote_path) = args.get("remotePath").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing remotePath");
                };
                let max_bytes = args
                    .get("maxBytes")
                    .and_then(|v| v.as_u64())
                    .map(|v| (v as usize).min(settings.max_sftp_read_bytes))
                    .unwrap_or(settings.max_sftp_read_bytes);
                match self
                    .sftp
                    .read_remote_bytes_bounded(sftp_id, remote_path, max_bytes)
                    .await
                {
                    Ok((bytes, truncated)) => {
                        let text = String::from_utf8_lossy(&bytes).into_owned();
                        McpControlRpcResponse::success(serde_json::json!({
                            "sftpId": sftp_id,
                            "remotePath": remote_path,
                            "content": text,
                            "bytes": bytes.len(),
                            "truncated": truncated
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("SFTP_ERROR", e.to_string()),
                }
            }
            "sftp_write_file" => {
                let Some(sftp_id) = args.get("sftpId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sftpId");
                };
                let Some(remote_path) = args.get("remotePath").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing remotePath");
                };
                let Some(content) = args.get("content").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing content");
                };
                let do_backup = args
                    .get("backup")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);

                // Read existing file (bounded to 4 MiB) so the UI approval card shows an exact diff
                // AND we can save a clean timestamped backup before overwriting.
                let mut existing_truncated = false;
                let mut existing_bytes: Option<Vec<u8>> = None;
                if let Ok((bytes, truncated)) = self
                    .sftp
                    .read_remote_bytes_bounded(sftp_id, remote_path, 4 * 1024 * 1024)
                    .await
                {
                    if truncated {
                        existing_truncated = true;
                    } else {
                        existing_bytes = Some(bytes);
                    }
                }

                let backup_path = if do_backup && existing_bytes.is_some() {
                    Some(format!("{remote_path}.bak.{}", now_iso_utc()))
                } else {
                    None
                };

                let sftp_label = self
                    .sftp
                    .list_sessions()
                    .into_iter()
                    .find(|s| s.sftp_id == sftp_id)
                    .map(|s| s.label)
                    .unwrap_or_else(|| format!("sftp:{sftp_id}"));

                let preview = match &existing_bytes {
                    Some(old) => {
                        let old_str = String::from_utf8_lossy(old);
                        let diff = build_compact_diff_preview(&old_str, content, 55);
                        if let Some(ref bp) = backup_path {
                            format!(
                                "File: {remote_path} ({} B -> {} B)\nBackup: {bp}\n\n{diff}",
                                old.len(),
                                content.len()
                            )
                        } else {
                            format!(
                                "File: {remote_path} ({} B -> {} B)\n\n{diff}",
                                old.len(),
                                content.len()
                            )
                        }
                    }
                    None => {
                        let head: String = content.lines().take(25).collect::<Vec<_>>().join("\n");
                        let warn_line = if existing_truncated {
                            "Warning: existing remote file > 4 MiB; automatic diff & backup skipped.\n"
                        } else {
                            ""
                        };
                        format!(
                            "File: {remote_path} ({} bytes)\n{warn_line}\n{head}",
                            content.len()
                        )
                    }
                };

                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "sftp_write_file",
                        format!("{sftp_label} · {remote_path}"),
                        None,
                        preview,
                        None,
                        settings.approval_timeout_secs,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }

                let tmp_dir = self.data_dir.join("tmp").join(format!("mcp-write-{}", new_uuid_v7()));
                if let Err(e) = std::fs::create_dir_all(&tmp_dir) {
                    return McpControlRpcResponse::err("IO_ERROR", e.to_string());
                }

                let mut saved_backup_path: Option<String> = None;
                if let (Some(bp), Some(old)) = (&backup_path, &existing_bytes) {
                    let bak_tmp = tmp_dir.join("backup.tmp");
                    if let Err(e) = crate::bundle::write_atomic_0600(&bak_tmp, old) {
                        let _ = std::fs::remove_dir_all(&tmp_dir);
                        return McpControlRpcResponse::err(
                            "IO_ERROR",
                            format!("failed to stage backup temp file: {e}"),
                        );
                    }
                    match self
                        .sftp
                        .upload_file(sftp_id, &bak_tmp.display().to_string(), bp)
                        .await
                    {
                        Ok(_) => saved_backup_path = Some(bp.clone()),
                        Err(e) => {
                            let _ = std::fs::remove_dir_all(&tmp_dir);
                            return McpControlRpcResponse::err(
                                "SFTP_BACKUP_ERROR",
                                format!("refused to overwrite without backup '{bp}': {e}"),
                            );
                        }
                    }
                }

                let tmp_file = tmp_dir.join("payload.tmp");
                let res = match crate::bundle::write_atomic_0600(&tmp_file, content.as_bytes()) {
                    Ok(_) => match self
                        .sftp
                        .upload_file(sftp_id, &tmp_file.display().to_string(), remote_path)
                        .await
                    {
                        Ok(prog) => McpControlRpcResponse::success(serde_json::json!({
                            "sftpId": sftp_id,
                            "remotePath": remote_path,
                            "bytesWritten": prog.bytes_transferred,
                            "backupPath": saved_backup_path
                        })),
                        Err(e) => McpControlRpcResponse::err("SFTP_ERROR", e.to_string()),
                    },
                    Err(e) => McpControlRpcResponse::err("IO_ERROR", e.to_string()),
                };
                let _ = std::fs::remove_dir_all(&tmp_dir);
                res
            }
            "sftp_patch_file" => {
                let Some(sftp_id) = args.get("sftpId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sftpId");
                };
                let Some(remote_path) = args.get("remotePath").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing remotePath");
                };
                let do_backup = args
                    .get("backup")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);

                let hunks: Vec<TextPatchHunk> = if let Some(edits_val) = args.get("edits") {
                    match serde_json::from_value::<Vec<TextPatchHunk>>(edits_val.clone()) {
                        Ok(list) => list,
                        Err(e) => {
                            return McpControlRpcResponse::err(
                                "INVALID_ARGUMENT",
                                format!("invalid edits array: {e}"),
                            );
                        }
                    }
                } else if let (Some(old_text), Some(new_text)) = (
                    args.get("oldText").and_then(|v| v.as_str()),
                    args.get("newText").and_then(|v| v.as_str()),
                ) {
                    vec![TextPatchHunk {
                        old_text: old_text.to_string(),
                        new_text: new_text.to_string(),
                        replace_all: args
                            .get("replaceAll")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                    }]
                } else {
                    return McpControlRpcResponse::err(
                        "INVALID_ARGUMENT",
                        "provide either 'edits' array or both 'oldText' and 'newText'",
                    );
                };

                // Read existing remote file (up to 4 MiB); refuse patching truncated/huge files
                let (old_bytes, truncated) = match self
                    .sftp
                    .read_remote_bytes_bounded(sftp_id, remote_path, 4 * 1024 * 1024)
                    .await
                {
                    Ok(v) => v,
                    Err(e) => return McpControlRpcResponse::err("SFTP_ERROR", e.to_string()),
                };
                if truncated {
                    return McpControlRpcResponse::err(
                        "FILE_TOO_LARGE",
                        "remote file exceeds 4 MiB safe patch limit",
                    );
                }
                let Ok(old_str) = String::from_utf8(old_bytes.clone()) else {
                    return McpControlRpcResponse::err(
                        "INVALID_ARGUMENT",
                        "remote file is not valid UTF-8 text; refusing to patch binary file",
                    );
                };

                let (patched_str, replacements) = match apply_text_patches(&old_str, &hunks) {
                    Ok(r) => r,
                    Err(msg) => return McpControlRpcResponse::err("PATCH_FAILED", msg),
                };

                let backup_path = do_backup.then(|| format!("{remote_path}.bak.{}", now_iso_utc()));
                let sftp_label = self
                    .sftp
                    .list_sessions()
                    .into_iter()
                    .find(|s| s.sftp_id == sftp_id)
                    .map(|s| s.label)
                    .unwrap_or_else(|| format!("sftp:{sftp_id}"));

                let diff = build_compact_diff_preview(&old_str, &patched_str, 55);
                let preview = if let Some(ref bp) = backup_path {
                    format!(
                        "File: {remote_path} ({} B -> {} B, {replacements} replacement(s))\nBackup: {bp}\n\n{diff}",
                        old_bytes.len(),
                        patched_str.len()
                    )
                } else {
                    format!(
                        "File: {remote_path} ({} B -> {} B, {replacements} replacement(s))\n\n{diff}",
                        old_bytes.len(),
                        patched_str.len()
                    )
                };

                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "sftp_patch_file",
                        format!("{sftp_label} · {remote_path}"),
                        None,
                        preview,
                        None,
                        settings.approval_timeout_secs,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }

                let tmp_dir = self
                    .data_dir
                    .join("tmp")
                    .join(format!("mcp-patch-{}", new_uuid_v7()));
                if let Err(e) = std::fs::create_dir_all(&tmp_dir) {
                    return McpControlRpcResponse::err("IO_ERROR", e.to_string());
                }

                let mut saved_backup_path: Option<String> = None;
                if let Some(ref bp) = backup_path {
                    let bak_tmp = tmp_dir.join("backup.tmp");
                    if let Err(e) = crate::bundle::write_atomic_0600(&bak_tmp, &old_bytes) {
                        let _ = std::fs::remove_dir_all(&tmp_dir);
                        return McpControlRpcResponse::err(
                            "IO_ERROR",
                            format!("failed to stage backup temp file: {e}"),
                        );
                    }
                    match self
                        .sftp
                        .upload_file(sftp_id, &bak_tmp.display().to_string(), bp)
                        .await
                    {
                        Ok(_) => saved_backup_path = Some(bp.clone()),
                        Err(e) => {
                            let _ = std::fs::remove_dir_all(&tmp_dir);
                            return McpControlRpcResponse::err(
                                "SFTP_BACKUP_ERROR",
                                format!("refused to patch without backup '{bp}': {e}"),
                            );
                        }
                    }
                }

                let tmp_file = tmp_dir.join("patched.tmp");
                let res = match crate::bundle::write_atomic_0600(&tmp_file, patched_str.as_bytes()) {
                    Ok(_) => match self
                        .sftp
                        .upload_file(sftp_id, &tmp_file.display().to_string(), remote_path)
                        .await
                    {
                        Ok(prog) => McpControlRpcResponse::success(serde_json::json!({
                            "sftpId": sftp_id,
                            "remotePath": remote_path,
                            "hunksApplied": hunks.len(),
                            "replacements": replacements,
                            "bytesWritten": prog.bytes_transferred,
                            "backupPath": saved_backup_path
                        })),
                        Err(e) => McpControlRpcResponse::err("SFTP_ERROR", e.to_string()),
                    },
                    Err(e) => McpControlRpcResponse::err("IO_ERROR", e.to_string()),
                };
                let _ = std::fs::remove_dir_all(&tmp_dir);
                res
            }
            "broadcast_sftp_patch" => {
                let Some(remote_path) = args.get("remotePath").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing remotePath");
                };
                if remote_path.trim().is_empty() {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "remotePath cannot be empty");
                }
                let do_backup = args
                    .get("backup")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let strategy = match args.get("strategy").and_then(|v| v.as_str()) {
                    Some("parallel") => "parallel",
                    Some("serial") => "serial",
                    _ => "canary",
                };
                let fail_fast = args
                    .get("failFast")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(strategy != "parallel");
                let verify_cmd: Option<String> = args
                    .get("verifyCommand")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let rollback_on_verify_fail = args
                    .get("rollbackOnVerifyFail")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let verify_timeout_secs = args
                    .get("timeoutSecs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(30)
                    .clamp(1, 300);

                let hunks: Vec<TextPatchHunk> = if let Some(edits_val) = args.get("edits") {
                    match serde_json::from_value::<Vec<TextPatchHunk>>(edits_val.clone()) {
                        Ok(list) => list,
                        Err(e) => {
                            return McpControlRpcResponse::err(
                                "INVALID_ARGUMENT",
                                format!("invalid edits array: {e}"),
                            );
                        }
                    }
                } else if let (Some(old_text), Some(new_text)) = (
                    args.get("oldText").and_then(|v| v.as_str()),
                    args.get("newText").and_then(|v| v.as_str()),
                ) {
                    vec![TextPatchHunk {
                        old_text: old_text.to_string(),
                        new_text: new_text.to_string(),
                        replace_all: args
                            .get("replaceAll")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                    }]
                } else {
                    return McpControlRpcResponse::err(
                        "INVALID_ARGUMENT",
                        "provide either 'edits' array or both 'oldText' and 'newText'",
                    );
                };
                if hunks.is_empty() {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "edits cannot be empty");
                }

                let (targets, _total_matched, gmap, group_arg) =
                    match select_cluster_hosts_from_args(&self.store, args, 12) {
                        Ok(v) => v,
                        Err((code, msg)) => return McpControlRpcResponse::err(code, msg),
                    };

                // Stage 1: Concurrently open/reuse SFTP & pre-validate patch in memory on every host BEFORE writing anything!
                let mut precheck_set = JoinSet::new();
                for (idx, h) in targets.into_iter().enumerate() {
                    let store_arc = Arc::clone(&self.store);
                    let sessions_arc = Arc::clone(&self.sessions);
                    let sftp_arc = Arc::clone(&self.sftp);
                    let remote_path_owned = remote_path.to_string();
                    let hunks_cloned = hunks.clone();
                    let gp = h
                        .group_id
                        .as_deref()
                        .and_then(|gid| gmap.get(gid))
                        .map(|(_, p)| p.clone());
                    let display_name = match &gp {
                        Some(p) => format!("{p}/{}", h.label),
                        None => h.label.clone(),
                    };
                    precheck_set.spawn(async move {
                        let res: Result<PreparedHostPatch, String> = async {
                            let (sftp_id, created_new) = open_or_reuse_host_sftp(
                                store_arc,
                                sessions_arc,
                                Arc::clone(&sftp_arc),
                                &h.id,
                            )
                            .await
                            .map_err(|e| format!("SFTP open failed: {e}"))?;

                            let inner: Result<PreparedHostPatch, String> = async {
                                let (old_bytes, truncated) = sftp_arc
                                    .read_remote_bytes_bounded(
                                        &sftp_id,
                                        &remote_path_owned,
                                        4 * 1024 * 1024,
                                    )
                                    .await
                                    .map_err(|e| format!("SFTP read failed: {e}"))?;
                                if truncated {
                                    return Err("remote file exceeds 4 MiB safe patch limit".into());
                                }
                                let old_str = String::from_utf8(old_bytes.clone())
                                    .map_err(|_| "remote file is not valid UTF-8 text".to_string())?;
                                let (patched_str, replacements) =
                                    apply_text_patches(&old_str, &hunks_cloned)?;
                                let diff = build_compact_diff_preview(&old_str, &patched_str, 45);
                                Ok(PreparedHostPatch {
                                    sftp_id: sftp_id.clone(),
                                    created_new,
                                    old_bytes,
                                    patched_str,
                                    replacements,
                                    diff,
                                })
                            }
                            .await;

                            if inner.is_err() && created_new {
                                let _ = sftp_arc.close_sftp_session(&sftp_id);
                            }
                            inner
                        }
                        .await;
                        (idx, h, display_name, res)
                    });
                }

                let mut precheck_rows = Vec::new();
                while let Some(joined) = precheck_set.join_next().await {
                    if let Ok(item) = joined {
                        precheck_rows.push(item);
                    }
                }
                precheck_rows.sort_by_key(|(idx, _, _, _)| *idx);

                let mut ready_patches: Vec<(crate::store::entities::HostRecord, String, PreparedHostPatch)> =
                    Vec::new();
                let mut failed_hosts: Vec<serde_json::Value> = Vec::new();
                for (_, h, display_name, res) in precheck_rows {
                    match res {
                        Ok(prep) => ready_patches.push((h, display_name, prep)),
                        Err(err) => {
                            failed_hosts.push(serde_json::json!({
                                "hostId": h.id,
                                "hostLabel": h.label,
                                "displayName": display_name,
                                "stage": "precheck",
                                "error": err,
                            }));
                        }
                    }
                }

                if ready_patches.is_empty() {
                    return McpControlRpcResponse::err(
                        "PATCH_FAILED",
                        format!(
                            "no hosts passed patch pre-check for '{remote_path}': {:?}",
                            failed_hosts
                        ),
                    );
                }

                // Stage 2: Build ONE unified cluster Diff approval card
                let host_lines: Vec<String> = ready_patches
                    .iter()
                    .map(|(_, disp, p)| {
                        format!(
                            "  - {disp}: {} B -> {} B ({} replacement(s))",
                            p.old_bytes.len(),
                            p.patched_str.len(),
                            p.replacements
                        )
                    })
                    .collect();
                let first_diff = &ready_patches[0].2.diff;
                let distinct_diffs: std::collections::HashSet<&str> =
                    ready_patches.iter().map(|(_, _, p)| p.diff.as_str()).collect();
                let diff_note = if distinct_diffs.len() == 1 {
                    format!("(identical diff across all {} host(s))", ready_patches.len())
                } else {
                    format!(
                        "(showing sample diff from {}; {} distinct host diffs across cluster)",
                        ready_patches[0].1,
                        distinct_diffs.len()
                    )
                };
                let mut preview = format!(
                    "File: {remote_path} ({} host(s), strategy={strategy}{})\nBackup: {}\n",
                    ready_patches.len(),
                    if fail_fast { ", failFast" } else { "" },
                    if do_backup { "enabled (.bak.<ts>)" } else { "disabled" }
                );
                if let Some(ref vc) = verify_cmd {
                    preview.push_str(&format!(
                        "Verify: {vc} (rollbackOnFail={rollback_on_verify_fail})\n"
                    ));
                }
                preview.push_str(&format!("Targets:\n{}\n", host_lines.join("\n")));
                if !failed_hosts.is_empty() {
                    preview.push_str(&format!(
                        "Pre-check skipped ({} host(s) could not be read or matched)\n",
                        failed_hosts.len()
                    ));
                }
                preview.push_str(&format!("\n{diff_note}\n{first_diff}"));

                let base = group_arg.as_deref().unwrap_or("Cluster");
                let target_label = format!(
                    "{base} ({} host(s)) · {remote_path}",
                    ready_patches.len()
                );

                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "broadcast_sftp_patch",
                        target_label,
                        None,
                        preview,
                        verify_cmd.as_deref(),
                        settings.approval_timeout_secs,
                    )
                    .await
                {
                    // Never leak freshly opened SFTP channels when user declines or times out
                    for (_, _, prep) in &ready_patches {
                        if prep.created_new {
                            let _ = self.sftp.close_sftp_session(&prep.sftp_id);
                        }
                    }
                    return McpControlRpcResponse::err(code, msg);
                }

                // Stage 3: Execute rollout according to strategy (canary / serial / parallel)
                let mut results: Vec<serde_json::Value> = Vec::new();
                let mut skipped: Vec<serde_json::Value> = Vec::new();
                let mut aborted_by_fail_fast = false;
                let mut succeeded = 0usize;
                let mut failed_apply = 0usize;
                let mut rolled_back_count = 0usize;

                let record_outcome = |out: HostPatchOutcome,
                                      results: &mut Vec<serde_json::Value>,
                                      succeeded: &mut usize,
                                      failed_apply: &mut usize,
                                      rolled_back_count: &mut usize|
                 -> bool {
                    if out.ok {
                        *succeeded += 1;
                    } else {
                        *failed_apply += 1;
                    }
                    if out.rolled_back {
                        *rolled_back_count += 1;
                    }
                    let is_ok = out.ok;
                    results.push(serde_json::to_value(out).unwrap_or_default());
                    is_ok
                };

                match strategy {
                    "serial" => {
                        for (idx, (h, _disp, prep)) in ready_patches.iter().enumerate() {
                            let out = apply_and_verify_single_host_patch(
                                Arc::clone(&self.store),
                                Arc::clone(&self.sessions),
                                Arc::clone(&self.sftp),
                                self.data_dir.clone(),
                                self.session_write_lock_map(),
                                h.id.clone(),
                                h.label.clone(),
                                remote_path.to_string(),
                                prep.clone(),
                                do_backup,
                                verify_cmd.clone(),
                                rollback_on_verify_fail,
                                verify_timeout_secs,
                            )
                            .await;
                            let ok = record_outcome(
                                out,
                                &mut results,
                                &mut succeeded,
                                &mut failed_apply,
                                &mut rolled_back_count,
                            );
                            if !ok && fail_fast && idx + 1 < ready_patches.len() {
                                aborted_by_fail_fast = true;
                                for (rem_h, _, _) in &ready_patches[idx + 1..] {
                                    skipped.push(serde_json::json!({
                                        "hostId": rem_h.id,
                                        "hostLabel": rem_h.label,
                                        "reason": format!("aborted by failFast after failure on '{}'", h.label),
                                    }));
                                }
                                break;
                            }
                        }
                    }
                    "canary" => {
                        let (first_h, _, first_prep) = &ready_patches[0];
                        let first_out = apply_and_verify_single_host_patch(
                            Arc::clone(&self.store),
                            Arc::clone(&self.sessions),
                            Arc::clone(&self.sftp),
                            self.data_dir.clone(),
                            self.session_write_lock_map(),
                            first_h.id.clone(),
                            first_h.label.clone(),
                            remote_path.to_string(),
                            first_prep.clone(),
                            do_backup,
                            verify_cmd.clone(),
                            rollback_on_verify_fail,
                            verify_timeout_secs,
                        )
                        .await;
                        let canary_ok = record_outcome(
                            first_out,
                            &mut results,
                            &mut succeeded,
                            &mut failed_apply,
                            &mut rolled_back_count,
                        );
                        if !canary_ok && fail_fast && ready_patches.len() > 1 {
                            aborted_by_fail_fast = true;
                            for (rem_h, _, _) in &ready_patches[1..] {
                                skipped.push(serde_json::json!({
                                    "hostId": rem_h.id,
                                    "hostLabel": rem_h.label,
                                    "reason": format!("aborted after canary host '{}' failed", first_h.label),
                                }));
                            }
                        } else if ready_patches.len() > 1 {
                            let mut join_set = JoinSet::new();
                            for (idx, (h, _, prep)) in ready_patches.into_iter().enumerate().skip(1) {
                                let store_arc = Arc::clone(&self.store);
                                let sessions_arc = Arc::clone(&self.sessions);
                                let sftp_arc = Arc::clone(&self.sftp);
                                let data_dir = self.data_dir.clone();
                                let lock_fn = self.session_write_lock_map();
                                let rpath = remote_path.to_string();
                                let vcmd = verify_cmd.clone();
                                join_set.spawn(async move {
                                    let out = apply_and_verify_single_host_patch(
                                        store_arc,
                                        sessions_arc,
                                        sftp_arc,
                                        data_dir,
                                        lock_fn,
                                        h.id,
                                        h.label,
                                        rpath,
                                        prep,
                                        do_backup,
                                        vcmd,
                                        rollback_on_verify_fail,
                                        verify_timeout_secs,
                                    )
                                    .await;
                                    (idx, out)
                                });
                            }
                            let mut rest = Vec::new();
                            while let Some(joined) = join_set.join_next().await {
                                if let Ok(pair) = joined {
                                    rest.push(pair);
                                }
                            }
                            rest.sort_by_key(|(idx, _)| *idx);
                            for (_, out) in rest {
                                record_outcome(
                                    out,
                                    &mut results,
                                    &mut succeeded,
                                    &mut failed_apply,
                                    &mut rolled_back_count,
                                );
                            }
                        }
                    }
                    _ => {
                        let mut join_set = JoinSet::new();
                        for (idx, (h, _, prep)) in ready_patches.into_iter().enumerate() {
                            let store_arc = Arc::clone(&self.store);
                            let sessions_arc = Arc::clone(&self.sessions);
                            let sftp_arc = Arc::clone(&self.sftp);
                            let data_dir = self.data_dir.clone();
                            let lock_fn = self.session_write_lock_map();
                            let rpath = remote_path.to_string();
                            let vcmd = verify_cmd.clone();
                            join_set.spawn(async move {
                                let out = apply_and_verify_single_host_patch(
                                    store_arc,
                                    sessions_arc,
                                    sftp_arc,
                                    data_dir,
                                    lock_fn,
                                    h.id,
                                    h.label,
                                    rpath,
                                    prep,
                                    do_backup,
                                    vcmd,
                                    rollback_on_verify_fail,
                                    verify_timeout_secs,
                                )
                                .await;
                                (idx, out)
                            });
                        }
                        let mut ordered = Vec::new();
                        while let Some(joined) = join_set.join_next().await {
                            if let Ok(pair) = joined {
                                ordered.push(pair);
                            }
                        }
                        ordered.sort_by_key(|(idx, _)| *idx);
                        for (_, out) in ordered {
                            record_outcome(
                                out,
                                &mut results,
                                &mut succeeded,
                                &mut failed_apply,
                                &mut rolled_back_count,
                            );
                        }
                    }
                }

                McpControlRpcResponse::success(serde_json::json!({
                    "remotePath": remote_path,
                    "strategy": strategy,
                    "backup": do_backup,
                    "verifyCommand": verify_cmd,
                    "rollbackOnVerifyFail": rollback_on_verify_fail,
                    "abortedByFailFast": aborted_by_fail_fast,
                    "summary": {
                        "total": results.len(),
                        "succeeded": succeeded,
                        "failed": failed_apply,
                        "rolledBack": rolled_back_count,
                        "skipped": skipped.len(),
                        "precheckFailed": failed_hosts.len(),
                    },
                    "results": results,
                    "skipped": skipped,
                    "failedHosts": failed_hosts,
                }))
            }
            "start_port_forward" => {
                let Some(rule_id) = args.get("ruleId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing ruleId");
                };
                let rule = match self
                    .store
                    .list_port_forward_rules()
                    .ok()
                    .and_then(|r| r.into_iter().find(|x| x.id == rule_id))
                {
                    Some(r) => r,
                    None => return McpControlRpcResponse::err("NOT_FOUND", "port forward rule not found"),
                };
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "start_port_forward",
                        format!("{}:{}", rule.bind_address, rule.local_port),
                        None,
                        format!(
                            "Start {} forward {}:{} -> {}:{}",
                            rule.rule_type,
                            rule.bind_address,
                            rule.local_port,
                            rule.target_host.as_deref().unwrap_or("*"),
                            rule.target_port.unwrap_or(0)
                        ),
                        None,
                        settings.approval_timeout_secs,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }
                let prompt_req = self.sessions.make_prompt_requester(format!("mcp-pf-{rule_id}"));
                match self
                    .pf
                    .start_rule(Arc::clone(&self.store), rule, None, None, prompt_req)
                    .await
                {
                    Ok(st) => McpControlRpcResponse::success(serde_json::to_value(st).unwrap_or_default()),
                    Err(e) => McpControlRpcResponse::err("PF_ERROR", e.to_string()),
                }
            }
            "stop_port_forward" => {
                let Some(rule_id) = args.get("ruleId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing ruleId");
                };
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "stop_port_forward",
                        rule_id.to_string(),
                        None,
                        format!("Stop port forward rule {rule_id}"),
                        None,
                        settings.approval_timeout_secs,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }
                match self.pf.stop_rule(rule_id, None).await {
                    Ok(st) => McpControlRpcResponse::success(serde_json::to_value(st).unwrap_or_default()),
                    Err(e) => McpControlRpcResponse::err("PF_ERROR", e.to_string()),
                }
            }
            "export_config" => {
                let Some(dest) = args.get("destPath").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing destPath");
                };
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "export_config",
                        dest.to_string(),
                        None,
                        format!("Export sanitized configuration bundle (zero secrets) to '{dest}'"),
                        None,
                        settings.approval_timeout_secs,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }
                // MCP export NEVER exports secrets (§6.16A)!
                let opts = ExportOptions {
                    with_secrets: false,
                    include_history: false,
                    include_logs: false,
                    plaintext_json: false,
                };
                match export_bundle(&self.store, &self.data_dir, &PathBuf::from(dest), &opts, None) {
                    Ok(res) => McpControlRpcResponse::success(serde_json::to_value(res).unwrap_or_default()),
                    Err(e) => McpControlRpcResponse::err("BUNDLE_ERROR", e.to_string()),
                }
            }
            "import_config" => {
                let Some(src) = args.get("bundlePath").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing bundlePath");
                };
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "import_config",
                        src.to_string(),
                        None,
                        format!("Import configuration bundle (merge strategy) from '{src}'"),
                        None,
                        settings.approval_timeout_secs,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }
                match import_bundle(
                    &self.store,
                    &self.data_dir,
                    &PathBuf::from(src),
                    ImportStrategy::Merge,
                    None,
                ) {
                    Ok(res) => McpControlRpcResponse::success(serde_json::to_value(res).unwrap_or_default()),
                    Err(e) => McpControlRpcResponse::err("BUNDLE_ERROR", e.to_string()),
                }
            }
            _ => McpControlRpcResponse::err("TOOL_NOT_FOUND", format!("unhandled tool '{tool}'")),
        }
    }
}

/// Compute `group_id -> (group_name, full_hierarchical_path)` (e.g. `"ts/es"`) with cycle protection.
fn build_group_path_map(
    groups: &[crate::store::entities::GroupRecord],
) -> HashMap<String, (String, String)> {
    let by_id: HashMap<&str, &crate::store::entities::GroupRecord> =
        groups.iter().map(|g| (g.id.as_str(), g)).collect();
    let mut out = HashMap::with_capacity(groups.len());
    for g in groups {
        let mut parts = vec![g.label.clone()];
        let mut cur = g.parent_group_id.as_deref();
        let mut seen = std::collections::HashSet::new();
        seen.insert(g.id.as_str());
        while let Some(pid) = cur {
            if !seen.insert(pid) {
                break;
            }
            if let Some(parent) = by_id.get(pid) {
                parts.push(parent.label.clone());
                cur = parent.parent_group_id.as_deref();
            } else {
                break;
            }
        }
        parts.reverse();
        out.insert(g.id.clone(), (g.label.clone(), parts.join("/")));
    }
    out
}

fn host_matches_group(
    h: &crate::store::entities::HostRecord,
    group_filter: &str,
    gmap: &HashMap<String, (String, String)>,
) -> bool {
    host_matches_group_opts(h, group_filter, gmap, true)
}

fn host_matches_group_opts(
    h: &crate::store::entities::HostRecord,
    group_filter: &str,
    gmap: &HashMap<String, (String, String)>,
    include_subgroups: bool,
) -> bool {
    let gf = group_filter.trim().trim_matches('/');
    if gf.is_empty() {
        return true;
    }
    let Some(gid) = h.group_id.as_deref() else {
        return false;
    };
    if gid == gf {
        return true;
    }
    let Some((gname, gpath)) = gmap.get(gid) else {
        return false;
    };
    let gf_low = gf.to_ascii_lowercase();
    let gname_low = gname.to_ascii_lowercase();
    let gpath_low = gpath.to_ascii_lowercase();
    let direct_name_match = !gf_low.contains('/') && gname_low == gf_low;
    direct_name_match
        || gpath_low == gf_low
        || (include_subgroups && gpath_low.starts_with(&format!("{gf_low}/")))
}

fn dedup_non_empty_strings(val: Option<&serde_json::Value>) -> Vec<String> {
    let mut seen = std::collections::HashSet::<String>::new();
    let mut out = Vec::new();
    if let Some(arr) = val.and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty())
                && seen.insert(s.to_string())
            {
                out.push(s.to_string());
            }
        }
    }
    out
}

fn select_cluster_hosts_from_args(
    store: &Store,
    args: &serde_json::Value,
    default_max: u64,
) -> Result<
    (
        Vec<crate::store::entities::HostRecord>,
        usize,
        HashMap<String, (String, String)>,
        Option<String>,
    ),
    (&'static str, String),
> {
    let group_arg = args
        .get("group")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let host_ids_arg: Vec<String> = dedup_non_empty_strings(args.get("hostIds"));
    let include_subgroups = args
        .get("includeSubgroups")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let query_low = args
        .get("query")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let tag_low = args
        .get("tag")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let exclude_low: std::collections::HashSet<String> = args
        .get("excludeLabels")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_ascii_lowercase()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let max_hosts = args
        .get("maxHosts")
        .and_then(|v| v.as_u64())
        .unwrap_or(default_max)
        .clamp(1, 24) as usize;

    if group_arg.is_none() && host_ids_arg.is_empty() {
        return Err((
            "INVALID_ARGUMENT",
            "provide either 'group' or non-empty 'hostIds'".into(),
        ));
    }

    let groups = store.list_groups().unwrap_or_default();
    let gmap = build_group_path_map(&groups);
    let all_hosts = store
        .list_hosts()
        .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;

    let mut targets: Vec<crate::store::entities::HostRecord> = if !host_ids_arg.is_empty() {
        let mut picked = Vec::new();
        for id in &host_ids_arg {
            if let Some(h) = all_hosts.iter().find(|x| &x.id == id) {
                picked.push(h.clone());
            }
        }
        picked
    } else {
        let gf = group_arg.as_deref().unwrap_or("");
        let mut matched: Vec<_> = all_hosts
            .into_iter()
            .filter(|h| host_matches_group_opts(h, gf, &gmap, include_subgroups))
            .collect();
        matched.sort_by(|a, b| a.label.to_ascii_lowercase().cmp(&b.label.to_ascii_lowercase()));
        matched
    };

    if let Some(ref q) = query_low {
        targets.retain(|h| {
            h.label.to_ascii_lowercase().contains(q)
                || h.address.to_ascii_lowercase().contains(q)
                || h.tags.iter().any(|t| t.to_ascii_lowercase().contains(q))
        });
    }
    if let Some(ref tg) = tag_low {
        targets.retain(|h| h.tags.iter().any(|t| t.to_ascii_lowercase() == *tg));
    }
    if !exclude_low.is_empty() {
        targets.retain(|h| !exclude_low.contains(&h.label.to_ascii_lowercase()));
    }

    let total_matched = targets.len();
    if total_matched == 0 {
        return Err((
            "NOT_FOUND",
            "no saved hosts matched the requested cluster filter".into(),
        ));
    }
    targets.truncate(max_hosts);
    Ok((targets, total_matched, gmap, group_arg))
}

struct ClusterOpenOutcome {
    opened: Vec<(crate::store::entities::HostRecord, SessionInfo, bool)>,
    failed_hosts: Vec<serde_json::Value>,
    tabs_opened: usize,
}

#[derive(Clone)]
struct PreparedHostPatch {
    sftp_id: String,
    created_new: bool,
    old_bytes: Vec<u8>,
    patched_str: String,
    replacements: usize,
    diff: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct HostPatchOutcome {
    host_id: String,
    host_label: String,
    sftp_id: String,
    ok: bool,
    status: String,
    replacements: usize,
    bytes_written: u64,
    backup_path: Option<String>,
    verify_exit_code: Option<i32>,
    verify_output: Option<String>,
    rolled_back: bool,
    error: Option<String>,
}

async fn run_command_in_session_arc(
    sessions: Arc<SessionManager>,
    write_lock: Arc<tokio::sync::Mutex<()>>,
    sid: String,
    host_id: Option<String>,
    host_label: String,
    cmd_trim: String,
    timeout_secs: u64,
    max_bytes: usize,
    strip_ansi: bool,
) -> BroadcastHostCommandResult {
    let started = Instant::now();
    let _guard = write_lock.lock().await;

    let mk_err = |msg: String| BroadcastHostCommandResult {
        session_id: sid.clone(),
        host_id: host_id.clone(),
        host_label: host_label.clone(),
        exit_code: None,
        output: String::new(),
        bytes: 0,
        truncated: false,
        timed_out: false,
        duration_ms: started.elapsed().as_millis() as u64,
        error: Some(msg),
    };

    let start_off = match sessions.session_output_offset(&sid) {
        Ok(o) => o,
        Err(_) => return mk_err("session closed".into()),
    };
    let cmd_exec = cmd_trim.trim_end_matches([';', '\r', '\n', ' ']);
    if cmd_exec.is_empty() {
        return mk_err("command cannot be empty".into());
    }
    let raw_id = new_uuid_v7().replace('-', "");
    let marker_id = raw_id
        .get(raw_id.len().saturating_sub(16)..)
        .unwrap_or(&raw_id);
    let start_marker = format!("__FS_{marker_id}__");
    let end_marker = format!("__FE_{marker_id}__");
    // Format sentinels with `%s` so the echoed command line NEVER matches literal
    // runtime markers even under PTY right-margin wrapping or readline redraws;
    // leading space also honors HISTCONTROL=ignorespace / HIST_IGNORE_SPACE.
    let wrapped = format!(
        " printf '\\n__FS_%s__\\n' '{marker_id}'; {cmd_exec}; printf '\\n__FE_%s__:%d\\n' '{marker_id}' $?\r"
    );
    if let Err(e) = sessions.send_input(&sid, wrapped.as_bytes().to_vec()) {
        return mk_err(e.to_string());
    }

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut offset = start_off;
    let mut collected = Vec::<u8>::new();
    let mut truncated = false;

    while Instant::now() < deadline {
        if let Ok(cur) = sessions.get_session(&sid)
            && matches!(
                cur.state,
                SessionState::Closed | SessionState::Exited | SessionState::Failed
            )
        {
            return mk_err("session ended while running command".into());
        }
        if let Ok((chunk, next_off, gap)) = sessions.read_output_since(&sid, offset) {
            offset = next_off;
            if gap {
                truncated = true;
            }
            if !chunk.is_empty() {
                collected.extend_from_slice(&chunk);
                let text_now = String::from_utf8_lossy(&collected);
                let needle = format!("\n{end_marker}:");
                if let Some(pos) = text_now.rfind(&needle) {
                    let after = &text_now[pos + needle.len()..];
                    if let Some(nl) = after.find('\n') {
                        let code_str = after[..nl].trim();
                        if let Ok(parsed_code) = code_str.parse::<i32>() {
                            let slice_end =
                                if pos > 0 && text_now.as_bytes()[pos - 1] == b'\r' {
                                    pos - 1
                                } else {
                                    pos
                                };
                            let mut final_out = clean_run_command_output(
                                &text_now[..slice_end],
                                Some(&start_marker),
                                &end_marker,
                                strip_ansi,
                            );
                            if final_out.len() > max_bytes {
                                let mut cut = max_bytes;
                                while cut > 0 && !final_out.is_char_boundary(cut) {
                                    cut -= 1;
                                }
                                final_out.truncate(cut);
                                truncated = true;
                            }
                            let bytes = final_out.len();
                            return BroadcastHostCommandResult {
                                session_id: sid,
                                host_id,
                                host_label,
                                exit_code: Some(parsed_code),
                                output: final_out,
                                bytes,
                                truncated,
                                timed_out: false,
                                duration_ms: started.elapsed().as_millis() as u64,
                                error: None,
                            };
                        }
                    }
                }
                if collected.len() > max_bytes.saturating_add(4096) {
                    let keep = max_bytes.saturating_add(1024);
                    let drop_n = collected.len().saturating_sub(keep);
                    collected.drain(..drop_n);
                    truncated = true;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let raw_str = String::from_utf8_lossy(&collected);
    let mut out_str =
        clean_run_command_output(&raw_str, Some(&start_marker), &end_marker, strip_ansi);
    if out_str.len() > max_bytes {
        let mut cut = max_bytes;
        while cut > 0 && !out_str.is_char_boundary(cut) {
            cut -= 1;
        }
        out_str.truncate(cut);
        truncated = true;
    }
    let bytes = out_str.len();
    BroadcastHostCommandResult {
        session_id: sid,
        host_id,
        host_label,
        exit_code: None,
        output: out_str,
        bytes,
        truncated,
        timed_out: true,
        duration_ms: started.elapsed().as_millis() as u64,
        error: None,
    }
}

async fn open_or_reuse_host_sftp(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    sftp: Arc<SftpManager>,
    host_id: &str,
) -> Result<(String, bool), String> {
    if let Some(existing) = sftp
        .list_sessions()
        .into_iter()
        .find(|s| s.host_id.as_deref() == Some(host_id))
    {
        return Ok((existing.sftp_id, false));
    }
    let reuse_handle = sessions
        .list_sessions()
        .into_iter()
        .find(|s| {
            s.host_id.as_deref() == Some(host_id) && matches!(s.state, SessionState::Running)
        })
        .and_then(|s| sessions.get_ssh_handle(&s.session_id));
    let prompt_req = sessions.make_prompt_requester(format!("mcp-sftp-{}", new_uuid_v7()));
    let req = SshConnectRequest {
        host_id: Some(host_id.to_string()),
        ..Default::default()
    };
    sftp.open_sftp_session(store, req, reuse_handle, prompt_req)
        .await
        .map(|info| (info.sftp_id, true))
        .map_err(|e| e.to_string())
}

#[allow(clippy::too_many_arguments)]
async fn apply_and_verify_single_host_patch(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    sftp: Arc<SftpManager>,
    data_dir: PathBuf,
    write_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    host_id: String,
    host_label: String,
    remote_path: String,
    prep: PreparedHostPatch,
    do_backup: bool,
    verify_cmd: Option<String>,
    rollback_on_verify_fail: bool,
    verify_timeout_secs: u64,
) -> HostPatchOutcome {
    let tmp_dir = data_dir
        .join("tmp")
        .join(format!("mcp-bpatch-{}", new_uuid_v7()));
    if let Err(e) = std::fs::create_dir_all(&tmp_dir) {
        return HostPatchOutcome {
            host_id,
            host_label,
            sftp_id: prep.sftp_id,
            ok: false,
            status: "io_error".into(),
            replacements: prep.replacements,
            bytes_written: 0,
            backup_path: None,
            verify_exit_code: None,
            verify_output: None,
            rolled_back: false,
            error: Some(e.to_string()),
        };
    }

    let mut saved_backup_path: Option<String> = None;
    if do_backup {
        let bp = format!("{remote_path}.bak.{}", now_iso_utc());
        let bak_tmp = tmp_dir.join("backup.tmp");
        if let Err(e) = crate::bundle::write_atomic_0600(&bak_tmp, &prep.old_bytes) {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return HostPatchOutcome {
                host_id,
                host_label,
                sftp_id: prep.sftp_id,
                ok: false,
                status: "backup_failed".into(),
                replacements: prep.replacements,
                bytes_written: 0,
                backup_path: None,
                verify_exit_code: None,
                verify_output: None,
                rolled_back: false,
                error: Some(format!("failed to stage backup temp file: {e}")),
            };
        }
        match sftp
            .upload_file(&prep.sftp_id, &bak_tmp.display().to_string(), &bp)
            .await
        {
            Ok(_) => saved_backup_path = Some(bp),
            Err(e) => {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return HostPatchOutcome {
                    host_id,
                    host_label,
                    sftp_id: prep.sftp_id,
                    ok: false,
                    status: "backup_failed".into(),
                    replacements: prep.replacements,
                    bytes_written: 0,
                    backup_path: None,
                    verify_exit_code: None,
                    verify_output: None,
                    rolled_back: false,
                    error: Some(format!("refused to patch without backup: {e}")),
                };
            }
        }
    }

    let tmp_file = tmp_dir.join("patched.tmp");
    let bytes_written = match crate::bundle::write_atomic_0600(&tmp_file, prep.patched_str.as_bytes())
    {
        Ok(_) => match sftp
            .upload_file(&prep.sftp_id, &tmp_file.display().to_string(), &remote_path)
            .await
        {
            Ok(prog) => prog.bytes_transferred,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return HostPatchOutcome {
                    host_id,
                    host_label,
                    sftp_id: prep.sftp_id,
                    ok: false,
                    status: "upload_failed".into(),
                    replacements: prep.replacements,
                    bytes_written: 0,
                    backup_path: saved_backup_path,
                    verify_exit_code: None,
                    verify_output: None,
                    rolled_back: false,
                    error: Some(e.to_string()),
                };
            }
        },
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return HostPatchOutcome {
                host_id,
                host_label,
                sftp_id: prep.sftp_id,
                ok: false,
                status: "io_error".into(),
                replacements: prep.replacements,
                bytes_written: 0,
                backup_path: saved_backup_path,
                verify_exit_code: None,
                verify_output: None,
                rolled_back: false,
                error: Some(e.to_string()),
            };
        }
    };

    let mut verify_exit_code: Option<i32> = None;
    let mut verify_output: Option<String> = None;
    let mut verify_ok = true;
    let mut verify_err: Option<String> = None;

    if let Some(vcmd) = verify_cmd {
        let mut temp_sid: Option<String> = None;
        let active_sid = sessions
            .list_sessions()
            .into_iter()
            .find(|s| {
                s.host_id.as_deref() == Some(host_id.as_str())
                    && matches!(s.state, SessionState::Running)
            })
            .map(|s| s.session_id);

        let sid_to_use = if let Some(existing) = active_sid {
            Ok(existing)
        } else {
            let req = SshConnectRequest {
                host_id: Some(host_id.clone()),
                enable_shell_integration: true,
                cols: 100,
                rows: 30,
                ..Default::default()
            };
            match sessions.create_ssh_session(store, req) {
                Ok(info) => {
                    let sid = info.session_id.clone();
                    temp_sid = Some(sid.clone());
                    let deadline = Instant::now() + Duration::from_secs(15);
                    let mut ready = false;
                    while Instant::now() < deadline {
                        if let Ok(cur) = sessions.get_session(&sid) {
                            if cur.state == SessionState::Running {
                                tokio::time::sleep(Duration::from_millis(220)).await;
                                ready = true;
                                break;
                            }
                            if matches!(
                                cur.state,
                                SessionState::Failed
                                    | SessionState::Closed
                                    | SessionState::Exited
                            ) {
                                break;
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    if ready {
                        Ok(sid)
                    } else {
                        Err("temporary SSH verify session did not become ready".into())
                    }
                }
                Err(e) => Err(format!("failed to open SSH session for verifyCommand: {e}")),
            }
        };

        match sid_to_use {
            Ok(sid) => {
                let lock = {
                    let mut map = write_locks.lock().unwrap();
                    Arc::clone(
                        map.entry(sid.clone())
                            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
                    )
                };
                let vres = run_command_in_session_arc(
                    Arc::clone(&sessions),
                    lock,
                    sid,
                    Some(host_id.clone()),
                    host_label.clone(),
                    vcmd,
                    verify_timeout_secs,
                    16_384,
                    true,
                )
                .await;
                verify_exit_code = vres.exit_code;
                verify_output = Some(vres.output);
                verify_ok = vres.error.is_none() && !vres.timed_out && vres.exit_code == Some(0);
                if !verify_ok {
                    verify_err = vres.error.or_else(|| {
                        if vres.timed_out {
                            Some("verifyCommand timed out".into())
                        } else {
                            Some(format!(
                                "verifyCommand exited with code {:?}",
                                vres.exit_code
                            ))
                        }
                    });
                }
            }
            Err(msg) => {
                verify_ok = false;
                verify_err = Some(msg);
            }
        }

        if let Some(tsid) = temp_sid {
            let _ = sessions.close_session(&tsid);
        }
    }

    let mut rolled_back = false;
    let mut final_error = verify_err;
    let status = if verify_ok {
        "patched".to_string()
    } else if rollback_on_verify_fail {
        let rb_tmp = tmp_dir.join("rollback.tmp");
        match crate::bundle::write_atomic_0600(&rb_tmp, &prep.old_bytes) {
            Ok(_) => match sftp
                .upload_file(&prep.sftp_id, &rb_tmp.display().to_string(), &remote_path)
                .await
            {
                Ok(_) => {
                    rolled_back = true;
                    "rolled_back".to_string()
                }
                Err(e) => {
                    final_error = Some(format!(
                        "{}; rollback upload ALSO failed: {e}",
                        final_error.unwrap_or_default()
                    ));
                    "verify_failed_rollback_error".to_string()
                }
            },
            Err(e) => {
                final_error = Some(format!(
                    "{}; rollback temp file write failed: {e}",
                    final_error.unwrap_or_default()
                ));
                "verify_failed_rollback_error".to_string()
            }
        }
    } else {
        "verify_failed".to_string()
    };

    let _ = std::fs::remove_dir_all(&tmp_dir);

    HostPatchOutcome {
        host_id,
        host_label,
        sftp_id: prep.sftp_id,
        ok: verify_ok,
        status,
        replacements: prep.replacements,
        bytes_written,
        backup_path: saved_backup_path,
        verify_exit_code,
        verify_output,
        rolled_back,
        error: final_error,
    }
}

fn summarize_groups_for_mcp(
    groups: &[crate::store::entities::GroupRecord],
    hosts: &[crate::store::entities::HostRecord],
) -> Vec<serde_json::Value> {
    let gmap = build_group_path_map(groups);
    let mut direct_counts: HashMap<&str, usize> = HashMap::new();
    for h in hosts {
        if let Some(gid) = h.group_id.as_deref() {
            *direct_counts.entry(gid).or_insert(0) += 1;
        }
    }
    let mut items: Vec<(String, serde_json::Value)> = groups
        .iter()
        .map(|g| {
            let path = gmap
                .get(&g.id)
                .map(|(_, p)| p.clone())
                .unwrap_or_else(|| g.label.clone());
            let direct = direct_counts.get(g.id.as_str()).copied().unwrap_or(0);
            let total = hosts
                .iter()
                .filter(|h| host_matches_group(h, &path, &gmap))
                .count();
            (
                path.to_ascii_lowercase(),
                serde_json::json!({
                    "id": g.id,
                    "name": g.label,
                    "path": path,
                    "parentId": g.parent_group_id,
                    "directHostCount": direct,
                    "totalHostCount": total,
                }),
            )
        })
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items.into_iter().map(|(_, v)| v).collect()
}

fn summarize_pf_rules_for_mcp(
    rules: Vec<crate::store::entities::PortForwardRuleRecord>,
    states: &[crate::pf::PortForwardState],
) -> Vec<serde_json::Value> {
    let st_map: HashMap<&str, &crate::pf::PortForwardState> =
        states.iter().map(|s| (s.rule_id.as_str(), s)).collect();
    rules
        .into_iter()
        .map(|r| {
            let st = st_map.get(r.id.as_str());
            serde_json::json!({
                "id": r.id,
                "hostId": r.host_id,
                "ruleType": r.rule_type,
                "bindAddress": r.bind_address,
                "localPort": r.local_port,
                "targetHost": r.target_host,
                "targetPort": r.target_port,
                "autoStart": r.auto_start,
                "status": st.map(|s| serde_json::to_value(&s.status).unwrap_or_default()).unwrap_or_else(|| serde_json::json!("stopped")),
                "activeConnections": st.map(|s| s.active_connections).unwrap_or(0),
                "lastError": st.and_then(|s| s.error.clone()),
            })
        })
        .collect()
}

fn resolve_host_for_mcp(
    store: &Store,
    host_id: Option<&str>,
    label: Option<&str>,
    group: Option<&str>,
    gmap: &HashMap<String, (String, String)>,
) -> Result<crate::store::entities::HostRecord, (&'static str, String)> {
    let hosts = store
        .list_hosts()
        .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
    if let Some(id) = host_id.map(str::trim).filter(|s| !s.is_empty()) {
        return hosts
            .into_iter()
            .find(|h| h.id == id)
            .ok_or(("NOT_FOUND", format!("saved host not found for hostId '{id}'")));
    }
    let Some(lbl) = label.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(("INVALID_ARGUMENT", "provide hostId or label".into()));
    };
    let group_trim = group.map(str::trim).filter(|s| !s.is_empty());
    let matches: Vec<crate::store::entities::HostRecord> = hosts
        .into_iter()
        .filter(|h| {
            h.label.eq_ignore_ascii_case(lbl)
                && group_trim.is_none_or(|gf| host_matches_group(h, gf, gmap))
        })
        .collect();
    match matches.len() {
        0 => Err((
            "NOT_FOUND",
            match group_trim {
                Some(g) => format!("saved host '{lbl}' not found in group '{g}'"),
                None => format!("saved host '{lbl}' not found"),
            },
        )),
        1 => Ok(matches.into_iter().next().unwrap()),
        _ => {
            let candidates: Vec<String> = matches
                .iter()
                .map(|h| {
                    let gp = h
                        .group_id
                        .as_deref()
                        .and_then(|gid| gmap.get(gid))
                        .map(|(_, p)| p.as_str())
                        .unwrap_or("ungrouped");
                    format!("{gp}/{} (id={})", h.label, h.id)
                })
                .collect();
            Err((
                "AMBIGUOUS_HOST",
                format!(
                    "multiple hosts match label '{lbl}'; specify 'group' or 'hostId': {}",
                    candidates.join(", ")
                ),
            ))
        }
    }
}

/// Strictly sanitized Host summary for MCP responses — NEVER exposes passwords, keys, or tokens!
fn sanitize_host_for_mcp(
    h: crate::store::entities::HostRecord,
    gmap: &HashMap<String, (String, String)>,
) -> serde_json::Value {
    let (group_name, group_path) = h
        .group_id
        .as_deref()
        .and_then(|gid| gmap.get(gid))
        .map(|(n, p)| (Some(n.clone()), Some(p.clone())))
        .unwrap_or((None, None));
    serde_json::json!({
        "id": h.id,
        "label": h.label,
        "address": h.address,
        "port": h.port,
        "groupId": h.group_id,
        "groupName": group_name,
        "groupPath": group_path,
        "osName": h.os_name,
        "username": h.ssh_config.username,
        "hasJumpChain": h.ssh_config.host_chain_id.is_some(),
        "hasProxy": h.ssh_config.proxy.is_some(),
        "tags": h.tags,
        "lastUsedAt": h.last_used_at,
    })
}

// =============================================================================
// Minimal, Hardened Loopback HTTP/1.1 Server (127.0.0.1 ONLY, zero external deps)
// =============================================================================

pub struct ParsedHttpRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub async fn read_http_request(stream: &mut TcpStream) -> FlipResult<ParsedHttpRequest> {
    tokio::time::timeout(Duration::from_secs(15), read_http_request_inner(stream))
        .await
        .map_err(|_| FlipError::Cancelled("HTTP request read timed out (15s)".into()))?
}

async fn read_http_request_inner(stream: &mut TcpStream) -> FlipResult<ParsedHttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(FlipError::InvalidArgument("HTTP headers exceed limit".into()));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(FlipError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF reading HTTP headers",
            )));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.lines();
    let req_line = lines
        .next()
        .ok_or_else(|| FlipError::InvalidArgument("empty HTTP request".into()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if content_len > MAX_HTTP_BODY_BYTES {
        return Err(FlipError::InvalidArgument("HTTP body exceeds 4 MiB limit".into()));
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > MAX_HTTP_BODY_BYTES {
            return Err(FlipError::InvalidArgument("HTTP body exceeds limit".into()));
        }
    }
    body.truncate(content_len);

    Ok(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

pub async fn write_http_json_response(
    stream: &mut TcpStream,
    status_code: u16,
    status_text: &str,
    body_json: &[u8],
) -> FlipResult<()> {
    let head = format!(
        "HTTP/1.1 {status_code} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body_json.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body_json).await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_control_http_conn(
    mut stream: TcpStream,
    rt: Arc<McpRuntime>,
    expected_token: &str,
) -> FlipResult<()> {
    let req = read_http_request(&mut stream).await?;

    // 1. Host & Origin loopback validation (rejects DNS rebinding & external browser Origins!)
    if let Err(e) = validate_loopback_http_headers(
        req.headers.get("host").map(String::as_str),
        req.headers.get("origin").map(String::as_str),
    ) {
        let body = serde_json::to_vec(&McpControlRpcResponse::err("FORBIDDEN_ORIGIN", e.to_string()))
            .unwrap_or_default();
        return write_http_json_response(&mut stream, 403, "Forbidden", &body).await;
    }

    // 2. Constant-time Bearer token authentication
    let auth_ok = req
        .headers
        .get("authorization")
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .is_some_and(|tok| ct_eq(tok.trim().as_bytes(), expected_token.as_bytes()));
    if !auth_ok {
        let body = serde_json::to_vec(&McpControlRpcResponse::err(
            "UNAUTHORIZED",
            "invalid or missing Bearer token",
        ))
        .unwrap_or_default();
        return write_http_json_response(&mut stream, 401, "Unauthorized", &body).await;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/v1/health") => {
            let st = rt.status();
            let body = serde_json::to_vec(&serde_json::json!({
                "ok": true,
                "pid": std::process::id(),
                "version": env!("CARGO_PKG_VERSION"),
                "serverEnabled": st.enabled,
                "port": st.port,
            }))
            .unwrap_or_default();
            write_http_json_response(&mut stream, 200, "OK", &body).await
        }
        ("POST", "/v1/mcp/rpc") => {
            let rpc_req: McpControlRpcRequest = match serde_json::from_slice(&req.body) {
                Ok(r) => r,
                Err(e) => {
                    let body = serde_json::to_vec(&McpControlRpcResponse::err(
                        "INVALID_ARGUMENT",
                        format!("invalid RPC JSON: {e}"),
                    ))
                    .unwrap_or_default();
                    return write_http_json_response(&mut stream, 400, "Bad Request", &body).await;
                }
            };
            let resp = rt.handle_rpc(rpc_req).await;
            let body = serde_json::to_vec(&resp).unwrap_or_default();
            write_http_json_response(&mut stream, 200, "OK", &body).await
        }
        _ => {
            let body = serde_json::to_vec(&McpControlRpcResponse::err("NOT_FOUND", "not found"))
                .unwrap_or_default();
            write_http_json_response(&mut stream, 404, "Not Found", &body).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;
    use crate::store::entities::{GroupInput, HostInput};

    #[test]
    fn group_hierarchy_matching_and_ambiguous_host_disambiguation() {
        let dir = std::env::temp_dir().join(format!("flip-mcp-grp-{}", new_uuid_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(
            Store::open(
                &FlipPaths::from_data_dir(dir.clone()),
                Arc::new(InMemoryKeychain::default()),
            )
            .unwrap(),
        );

        let g_ts = store
            .save_group(&GroupInput {
                id: None,
                parent_group_id: None,
                label: "ts".into(),
                ssh_config: Default::default(),
                password: None,
                clear_password: false,
                proxy_password: None,
                clear_proxy_password: false,
            })
            .unwrap();
        let g_es = store
            .save_group(&GroupInput {
                id: None,
                parent_group_id: Some(g_ts.id.clone()),
                label: "es".into(),
                ssh_config: Default::default(),
                password: None,
                clear_password: false,
                proxy_password: None,
                clear_proxy_password: false,
            })
            .unwrap();
        let g_prod = store
            .save_group(&GroupInput {
                id: None,
                parent_group_id: None,
                label: "prod".into(),
                ssh_config: Default::default(),
                password: None,
                clear_password: false,
                proxy_password: None,
                clear_proxy_password: false,
            })
            .unwrap();

        let h_ts_gw = store
            .save_host(&HostInput {
                id: None,
                group_id: Some(g_ts.id.clone()),
                label: "gateway".into(),
                address: "10.0.1.10".into(),
                port: 22,
                ip_version: None,
                os_name: None,
                ssh_config: Default::default(),
                tags: vec!["nginx".into()],
                password: None,
                clear_password: false,
                proxy_password: None,
                clear_proxy_password: false,
            })
            .unwrap();
        let h_es_node = store
            .save_host(&HostInput {
                id: None,
                group_id: Some(g_es.id.clone()),
                label: "es01".into(),
                address: "10.0.1.20".into(),
                port: 22,
                ip_version: None,
                os_name: None,
                ssh_config: Default::default(),
                tags: vec![],
                password: None,
                clear_password: false,
                proxy_password: None,
                clear_proxy_password: false,
            })
            .unwrap();
        let h_prod_gw = store
            .save_host(&HostInput {
                id: None,
                group_id: Some(g_prod.id.clone()),
                label: "gateway".into(),
                address: "10.0.2.10".into(),
                port: 22,
                ip_version: None,
                os_name: None,
                ssh_config: Default::default(),
                tags: vec![],
                password: None,
                clear_password: false,
                proxy_password: None,
                clear_proxy_password: false,
            })
            .unwrap();

        let groups = store.list_groups().unwrap();
        let gmap = build_group_path_map(&groups);
        assert_eq!(gmap.get(&g_ts.id).unwrap().1, "ts");
        assert_eq!(gmap.get(&g_es.id).unwrap().1, "ts/es");

        // Parent group 'ts' matches both direct member 'gateway' and child group member 'es01'
        assert!(host_matches_group(&h_ts_gw, "ts", &gmap));
        assert!(host_matches_group(&h_es_node, "ts", &gmap));
        assert!(host_matches_group(&h_es_node, "ts/es", &gmap));
        assert!(!host_matches_group(&h_prod_gw, "ts", &gmap));

        // Ambiguous label 'gateway' without group MUST return AMBIGUOUS_HOST
        let amb = resolve_host_for_mcp(&store, None, Some("gateway"), None, &gmap).unwrap_err();
        assert_eq!(amb.0, "AMBIGUOUS_HOST");
        assert!(amb.1.contains("ts/gateway") && amb.1.contains("prod/gateway"));

        // With group='ts', resolves cleanly to ts/gateway
        let resolved =
            resolve_host_for_mcp(&store, None, Some("gateway"), Some("ts"), &gmap).unwrap();
        assert_eq!(resolved.id, h_ts_gw.id);

        let sanitized = sanitize_host_for_mcp(resolved, &gmap);
        assert_eq!(sanitized["groupName"], "ts");
        assert_eq!(sanitized["groupPath"], "ts");

        // Verify catalog contains all new ops & SFTP tools and resources
        let sessions = Arc::new(SessionManager::new());
        let sftp = Arc::new(SftpManager::new());
        let pf = Arc::new(PortForwardManager::new());
        let rt = McpRuntime::new(Arc::clone(&store), dir.clone(), sessions, sftp, pf);
        let tool_names: Vec<String> = rt.tool_catalog().into_iter().map(|t| t.name).collect();
        for expected in [
            "list_groups",
            "list_hosts",
            "get_host",
            "list_snippets",
            "list_port_forwards",
            "get_host_stats",
            "get_group_stats",
            "focus_session",
            "connect_host",
            "open_group_split",
            "run_command",
            "broadcast_command",
            "list_sftp_sessions",
            "open_sftp",
            "close_sftp",
            "sftp_write_file",
            "sftp_patch_file",
            "broadcast_sftp_patch",
        ] {
            assert!(
                tool_names.iter().any(|n| n == expected),
                "missing expected MCP tool {expected}"
            );
        }
        // Verify includeSubgroups=false and excludeLabels cluster filters
        assert!(!host_matches_group_opts(&h_es_node, "ts", &gmap, false));
        assert!(host_matches_group_opts(&h_ts_gw, "ts", &gmap, false));
        let (sel_direct, total_direct, _, _) = select_cluster_hosts_from_args(
            &store,
            &serde_json::json!({ "group": "ts", "includeSubgroups": false }),
            12,
        )
        .unwrap();
        assert_eq!(total_direct, 1);
        assert_eq!(sel_direct[0].id, h_ts_gw.id);

        let (sel_excl, total_excl, _, _) = select_cluster_hosts_from_args(
            &store,
            &serde_json::json!({ "group": "ts", "includeSubgroups": true, "excludeLabels": ["gateway"] }),
            12,
        )
        .unwrap();
        assert_eq!(total_excl, 1);
        assert_eq!(sel_excl[0].id, h_es_node.id);

        // Verify duplicate hostIds are deduplicated while preserving first-seen order
        let (sel_dedup, total_dedup, _, _) = select_cluster_hosts_from_args(
            &store,
            &serde_json::json!({ "hostIds": [h_es_node.id, h_ts_gw.id, h_es_node.id] }),
            12,
        )
        .unwrap();
        assert_eq!(total_dedup, 2);
        assert_eq!(sel_dedup[0].id, h_es_node.id);
        assert_eq!(sel_dedup[1].id, h_ts_gw.id);

        let res_uris: Vec<String> = rt.resource_catalog().into_iter().map(|r| r.uri).collect();
        for uri in ["flip://hosts", "flip://groups", "flip://sessions", "flip://sftp", "flip://port-forwards"] {
            assert!(res_uris.iter().any(|u| u == uri), "missing MCP resource {uri}");
        }

        let prompts = rt.prompt_catalog();
        assert_eq!(prompts.len(), 5);
        let rendered_cluster = rt
            .render_prompt(
                "cluster_rolling_config_update",
                &serde_json::json!({
                    "group": "ts",
                    "config_path": "/etc/nginx/nginx.conf",
                    "verify_command": "nginx -t",
                    "reload_command": "nginx -s reload",
                    "goal": "tune keepalive_timeout"
                }),
            )
            .unwrap();
        assert!(rendered_cluster.user_message.contains("broadcast_sftp_patch"));
        assert!(rendered_cluster.user_message.contains("broadcast_command"));
        assert!(rendered_cluster.user_message.contains("nginx -t"));
        let rendered = rt
            .render_prompt(
                "safe_edit_service_config",
                &serde_json::json!({
                    "host": "gateway",
                    "group": "ts",
                    "config_path": "/etc/nginx/nginx.conf",
                    "service_name": "nginx",
                    "goal": "enable gzip and tune worker_processes"
                }),
            )
            .unwrap();
        assert!(rendered.user_message.contains("sftp_patch_file"));
        assert!(rendered.user_message.contains("ts/gateway"));
        assert!(rendered.user_message.contains("/etc/nginx/nginx.conf"));

        // Verify camelCase wire contract for McpApprovalKind struct-variant fields
        let auth_ev = McpApprovalRequest {
            request_id: "req-1".into(),
            timeout_secs: 60,
            detail: McpApprovalKind::ClientAuthorize {
                caller: McpCallerIdentity {
                    client_name: "codex".into(),
                    client_version: "1.0".into(),
                    transport: "stdio".into(),
                    executable_path: Some("/usr/local/bin/codex".into()),
                    ancestor_chain: vec!["zsh".into()],
                    origin: None,
                    fingerprint: "fp123".into(),
                },
                requested_tool: "list_groups".into(),
                required_scope: "hosts:read".into(),
                suggested_scopes: vec!["hosts:read".into(), "sessions:read".into()],
            },
        };
        let v = serde_json::to_value(&auth_ev).unwrap();
        assert_eq!(v["detail"]["kind"], "clientAuthorize");
        assert_eq!(v["detail"]["requestedTool"], "list_groups");
        assert_eq!(v["detail"]["requiredScope"], "hosts:read");
        assert_eq!(v["detail"]["suggestedScopes"][0], "hosts:read");

        let confirm_ev = McpApprovalKind::ToolConfirm {
            client_id: "c1".into(),
            client_name: "codex".into(),
            tool: "run_command".into(),
            target_label: "ts/gateway".into(),
            session_id: Some("s1".into()),
            summary: "nginx -t".into(),
            dangerous: false,
            has_metacharacters: false,
            can_allow_session_prefix: true,
            suggested_prefix: Some("nginx".into()),
        };
        let cv = serde_json::to_value(&confirm_ev).unwrap();
        assert_eq!(cv["kind"], "toolConfirm");
        assert_eq!(cv["clientName"], "codex");
        assert_eq!(cv["targetLabel"], "ts/gateway");
        assert_eq!(cv["canAllowSessionPrefix"], true);
        assert_eq!(cv["suggestedPrefix"], "nginx");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
