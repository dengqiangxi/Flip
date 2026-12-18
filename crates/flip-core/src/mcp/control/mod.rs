mod catalog;
mod cluster;
mod http;
mod tools;

pub use http::{ParsedHttpRequest, read_http_request, write_http_json_response};
use cluster::{
    build_group_path_map, sanitize_host_for_mcp, summarize_groups_for_mcp, summarize_pf_rules_for_mcp,
};
use http::handle_control_http_conn;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, broadcast, oneshot};

use crate::error::FlipResult;
use crate::mcp::{
    ControlFile, MAX_GLOBAL_MCP_CONCURRENCY, McpCallerIdentity, has_shell_metacharacters,
    is_allowlist_blocked_binary, is_catastrophic_command, is_dangerous_command,
    is_safe_readonly_command,
};
use crate::pf::PortForwardManager;
use crate::session::{SessionInfo, SessionManager};
use crate::sftp::SftpManager;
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

    pub(super) fn session_write_lock(&self, session_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.session_write_locks.lock().unwrap();
        map.entry(session_id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    pub(super) fn session_write_lock_map(
        &self,
    ) -> Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> {
        Arc::clone(&self.session_write_locks)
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

    pub(super) async fn confirm_write_op(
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

}
