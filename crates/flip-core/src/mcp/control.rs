use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, broadcast, oneshot};

use crate::bundle::{
    ExportOptions, ImportStrategy, export_bundle, import_bundle,
};
use crate::error::{FlipError, FlipResult};
use crate::mcp::{
    ControlFile, MAX_GLOBAL_MCP_CONCURRENCY, McpCallerIdentity, ct_eq, has_shell_metacharacters,
    is_allowlist_blocked_binary, is_dangerous_command, validate_loopback_http_headers,
};
use crate::pf::PortForwardManager;
use crate::pty::LocalPtyOptions;
use crate::recording::{list_session_logs, read_session_log_events};
use crate::session::{SessionInfo, SessionManager, SessionState};
use crate::sftp::SftpManager;
use crate::ssh::types::SshConnectRequest;
use crate::store::{Store, new_uuid_v7};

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
#[serde(tag = "kind", rename_all = "camelCase")]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSessionOpenedEvent {
    pub info: SessionInfo,
    pub client_name: String,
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
    session_write_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// `(client_id, session_id) -> allowed command prefixes` (strictly ONLY for clean `run_command`!)
    session_prefix_allowlist: Mutex<HashMap<(String, String), Vec<String>>>,
    approvals_tx: broadcast::Sender<McpApprovalRequest>,
    pending_approvals: Mutex<HashMap<String, oneshot::Sender<McpApprovalDecision>>>,
    mcp_sessions_tx: broadcast::Sender<McpSessionOpenedEvent>,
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
        Arc::new(Self {
            store,
            data_dir,
            sessions,
            sftp,
            pf,
            concurrency: Arc::new(Semaphore::new(MAX_GLOBAL_MCP_CONCURRENCY)),
            session_write_locks: Mutex::new(HashMap::new()),
            session_prefix_allowlist: Mutex::new(HashMap::new()),
            approvals_tx,
            pending_approvals: Mutex::new(HashMap::new()),
            mcp_sessions_tx,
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

    pub fn respond_approval(&self, request_id: &str, decision: McpApprovalDecision) -> bool {
        let tx = self.pending_approvals.lock().unwrap().remove(request_id);
        match tx {
            Some(sender) => sender.send(decision).is_ok(),
            None => false,
        }
    }

    /// Clear any cached session prefix allowlists belonging to a revoked or downgraded client.
    pub fn clear_client_allowlist(&self, client_id: &str) {
        self.session_prefix_allowlist
            .lock()
            .unwrap()
            .retain(|(cid, _), _| cid != client_id);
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
            });
        }
    }

    fn session_write_lock(&self, session_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.session_write_locks.lock().unwrap();
        map.entry(session_id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    pub fn tool_catalog(&self) -> Vec<McpToolSpec> {
        let expose_config = self
            .store
            .get_settings()
            .map(|s| s.mcp.expose_config_tools)
            .unwrap_or(false);

        let mut tools = vec![
            McpToolSpec {
                name: "list_hosts".into(),
                description: "List saved SSH hosts and metadata summary (never returns credentials).".into(),
                scope: "hosts:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "tag": { "type": "string", "description": "Optional tag filter" }
                    }
                }),
            },
            McpToolSpec {
                name: "get_host".into(),
                description: "Get sanitized configuration summary for a host by id or label (never returns credentials).".into(),
                scope: "hosts:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "hostId": { "type": "string" },
                        "label": { "type": "string" }
                    }
                }),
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
                description: "Read recent terminal output tail bounded by maxLines and maxBytes (sets truncated=true when capped).".into(),
                scope: "sessions:read".into(),
                read_only: true,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sessionId"],
                    "properties": {
                        "sessionId": { "type": "string" },
                        "maxLines": { "type": "integer", "minimum": 1, "maximum": 10000 },
                        "maxBytes": { "type": "integer", "minimum": 1, "maximum": 1048576 }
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
                        "maxBytes": { "type": "integer", "minimum": 1, "maximum": 1048576 }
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
                        "rows": { "type": "integer" }
                    }
                }),
            },
            McpToolSpec {
                name: "connect_host".into(),
                description: "Connect to a saved SSH host by hostId or label (appears as an MCP-badged tab).".into(),
                scope: "sessions:write".into(),
                read_only: false,
                destructive: false,
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "hostId": { "type": "string" },
                        "label": { "type": "string" },
                        "cols": { "type": "integer" },
                        "rows": { "type": "integer" }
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
                description: "Run a shell command in an active session with bounded timeout and output cap (requires UI confirmation).".into(),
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
                        "maxBytes": { "type": "integer", "minimum": 1, "maximum": 1048576 }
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
                description: "Write text content to a remote file over SFTP (requires explicit UI confirmation).".into(),
                scope: "sftp:write".into(),
                read_only: false,
                destructive: true,
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["sftpId", "remotePath", "content"],
                    "properties": {
                        "sftpId": { "type": "string" },
                        "remotePath": { "type": "string" },
                        "content": { "type": "string" }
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
                description: "Sanitized list of saved hosts (no passwords or keys).".into(),
                mime_type: "application/json".into(),
            },
            McpResourceSpec {
                uri: "flip://sessions".into(),
                name: "Active Terminal Sessions".into(),
                description: "Currently running local and SSH terminal sessions.".into(),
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
        let required_scope = if uri == "flip://hosts" {
            "hosts:read"
        } else if uri == "flip://sessions" {
            "sessions:read"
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
            self.store.list_hosts().map(|hosts| {
                let sanitized: Vec<serde_json::Value> = hosts
                    .into_iter()
                    .map(sanitize_host_for_mcp)
                    .collect();
                serde_json::json!({ "hosts": sanitized })
            })
        } else if uri == "flip://sessions" {
            let sessions = self.sessions.list_sessions();
            Ok(serde_json::json!({ "sessions": sessions }))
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
            "list_hosts" => {
                let tag_filter = args.get("tag").and_then(|v| v.as_str()).map(str::trim);
                match self.store.list_hosts() {
                    Ok(hosts) => {
                        let out: Vec<serde_json::Value> = hosts
                            .into_iter()
                            .filter(|h| {
                                tag_filter
                                    .is_none_or(|tg| tg.is_empty() || h.tags.iter().any(|x| x == tg))
                            })
                            .map(sanitize_host_for_mcp)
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
                let hosts = match self.store.list_hosts() {
                    Ok(h) => h,
                    Err(e) => return McpControlRpcResponse::err("STORAGE_ERROR", e.to_string()),
                };
                let found = hosts.into_iter().find(|h| {
                    host_id.is_some_and(|id| h.id == id)
                        || label.is_some_and(|l| h.label.eq_ignore_ascii_case(l))
                });
                match found {
                    Some(h) => McpControlRpcResponse::success(sanitize_host_for_mcp(h)),
                    None => McpControlRpcResponse::err("NOT_FOUND", "host not found"),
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
                match self.sessions.read_terminal_tail(sid, max_lines, max_bytes) {
                    Ok((output, truncated)) => McpControlRpcResponse::success(serde_json::json!({
                        "sessionId": sid,
                        "output": output,
                        "bytes": output.len(),
                        "truncated": truncated
                    })),
                    Err(e) => McpControlRpcResponse::err("SESSION_ERROR", e.to_string()),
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
                        McpControlRpcResponse::success(serde_json::json!({
                            "logId": log_id,
                            "incomplete": slice.incomplete,
                            "output": text,
                            "bytes": text.len(),
                            "truncated": truncated
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("LOG_ERROR", e.to_string()),
                }
            }
            "open_local_terminal" => {
                let cwd = args.get("cwd").and_then(|v| v.as_str()).map(str::to_string);
                let cols = args.get("cols").and_then(|v| v.as_u64()).unwrap_or(100) as u16;
                let rows = args.get("rows").and_then(|v| v.as_u64()).unwrap_or(30) as u16;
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
                let hosts = match self.store.list_hosts() {
                    Ok(h) => h,
                    Err(e) => return McpControlRpcResponse::err("STORAGE_ERROR", e.to_string()),
                };
                let Some(target) = hosts.into_iter().find(|h| {
                    host_id.is_some_and(|id| h.id == id)
                        || label.is_some_and(|l| h.label.eq_ignore_ascii_case(l))
                }) else {
                    return McpControlRpcResponse::err("NOT_FOUND", "saved host not found");
                };
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "connect_host",
                        format!("{} ({}:{})", target.label, target.address, target.port),
                        None,
                        format!(
                            "Open SSH connection to saved host '{}' ({}:{})",
                            target.label, target.address, target.port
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
                    Ok(info) => {
                        let _ = self.mcp_sessions_tx.send(McpSessionOpenedEvent {
                            info: info.clone(),
                            client_name: client_name.to_string(),
                        });
                        McpControlRpcResponse::success(serde_json::json!({
                            "sessionId": info.session_id,
                            "hostLabel": target.label,
                            "session": info
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("SSH_ERROR", e.to_string()),
                }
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
                        info.title,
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

                let lock = self.session_write_lock(sid);
                let _guard = lock.lock().await;

                let start_off = match self.sessions.session_output_offset(sid) {
                    Ok(o) => o,
                    Err(_) => return McpControlRpcResponse::err("SESSION_CLOSED", "session closed"),
                };
                let marker_id = new_uuid_v7().replace('-', "");
                let end_marker = format!("__FLIP_MCP_DONE_{marker_id}__");
                let wrapped = format!(
                    "{cmd_trim}; printf '\\n{end_marker}:%d\\n' $?\r"
                );
                if let Err(e) = self.sessions.send_input(sid, wrapped.as_bytes().to_vec()) {
                    return McpControlRpcResponse::err("SESSION_ERROR", e.to_string());
                }

                let deadline = Instant::now() + Duration::from_secs(timeout_secs);
                let mut offset = start_off;
                let mut collected = Vec::<u8>::new();
                let mut truncated = false;
                let mut exit_code: Option<i32> = None;

                while Instant::now() < deadline {
                    if let Ok(cur) = self.sessions.get_session(sid)
                        && matches!(cur.state, SessionState::Closed | SessionState::Exited | SessionState::Failed)
                    {
                        return McpControlRpcResponse::err("SESSION_CLOSED", "session ended while running command");
                    }
                    if let Ok((chunk, next_off, gap)) = self.sessions.read_output_since(sid, offset) {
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
                                    // Require a real numeric exit code so a PTY-wrapped echo containing `%d` never triggers early exit
                                    if let Ok(parsed_code) = code_str.parse::<i32>() {
                                        exit_code = Some(parsed_code);
                                        let mut final_out = text_now[..pos].to_string();
                                        if final_out.len() > max_bytes {
                                            let mut cut = max_bytes;
                                            while cut > 0 && !final_out.is_char_boundary(cut) {
                                                cut -= 1;
                                            }
                                            final_out.truncate(cut);
                                            truncated = true;
                                        }
                                        return McpControlRpcResponse::success(serde_json::json!({
                                            "sessionId": sid,
                                            "command": cmd_trim,
                                            "exitCode": exit_code,
                                            "output": final_out,
                                            "bytes": final_out.len(),
                                            "truncated": truncated,
                                            "timedOut": false
                                        }));
                                    }
                                }
                            }
                            if collected.len() > max_bytes.saturating_add(4096) {
                                // Keep tail window for marker detection, mark truncated
                                let keep = max_bytes.saturating_add(1024);
                                let drop_n = collected.len().saturating_sub(keep);
                                collected.drain(..drop_n);
                                truncated = true;
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }

                let mut out_str = String::from_utf8_lossy(&collected).into_owned();
                if out_str.len() > max_bytes {
                    let mut cut = max_bytes;
                    while cut > 0 && !out_str.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    out_str.truncate(cut);
                    truncated = true;
                }
                McpControlRpcResponse::success(serde_json::json!({
                    "sessionId": sid,
                    "command": cmd_trim,
                    "exitCode": exit_code,
                    "output": out_str,
                    "bytes": out_str.len(),
                    "truncated": truncated,
                    "timedOut": true
                }))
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
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        "sftp_write_file",
                        format!("sftp:{sftp_id}"),
                        None,
                        format!("Write {} bytes to remote file '{remote_path}'", content.len()),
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
                            "bytesWritten": prog.bytes_transferred
                        })),
                        Err(e) => McpControlRpcResponse::err("SFTP_ERROR", e.to_string()),
                    },
                    Err(e) => McpControlRpcResponse::err("IO_ERROR", e.to_string()),
                };
                let _ = std::fs::remove_dir_all(&tmp_dir);
                res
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

/// Strictly sanitized Host summary for MCP responses — NEVER exposes passwords, keys, or tokens!
fn sanitize_host_for_mcp(h: crate::store::entities::HostRecord) -> serde_json::Value {
    serde_json::json!({
        "id": h.id,
        "label": h.label,
        "address": h.address,
        "port": h.port,
        "groupId": h.group_id,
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
