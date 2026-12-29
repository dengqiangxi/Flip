mod catalog;
pub(crate) mod cluster;
mod http;
mod tools;

use cluster::{sanitize_host_for_mcp, summarize_groups_for_mcp, summarize_pf_rules_for_mcp};
use http::handle_control_http_conn;
pub use http::{ParsedHttpRequest, read_http_request, write_http_json_response};

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, oneshot};

use crate::cluster::runner::ClusterManager;
use crate::error::FlipResult;
use crate::mcp::policy::{
    HostTargetAccess, McpPolicyDecision, McpVisibilityContext, ResolvedMcpTargets,
    evaluate_host_target_access, evaluate_mcp_policy, is_group_visible_to_client,
    is_history_record_visible_to_client, is_history_record_visible_to_deny,
    is_host_visible_to_client, is_pf_rule_visible_to_client, is_session_visible_to_client,
    is_sftp_visible_to_client, recheck_policy_after_approval, resolve_mcp_targets,
    targets_all_auto_approved,
};
use crate::mcp::runtime_diff::{PendingRuntimeDiff, RuntimeDiffStore};
use crate::mcp::store::{
    McpAuditChangeStats, McpAuditInsert, McpClientPolicy, McpClientRecord, ProdAccessPolicy,
    infer_execution_outcome,
};
use crate::mcp::{
    ControlFile, MAX_GLOBAL_MCP_CONCURRENCY, MAX_PENDING_MCP_APPROVALS, McpCallerIdentity,
    has_shell_metacharacters, is_allowlist_blocked_binary, is_catastrophic_command,
    is_dangerous_command, is_safe_readonly_command, summarize_tool_params_allowlist,
};
use crate::pf::PortForwardManager;
use crate::session::{SessionInfo, SessionManager};
use crate::sftp::SftpManager;
use crate::store::{Store, new_uuid_v7};

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
/// Loopback RPC body cap: leaves headroom above `MAX_SAFE_INTEGRITY_BYTES` (4 MiB)
/// so JSON-escaped 4 MiB text payloads & slightly-over-limit calls reach tool validation
/// cleanly instead of triggering a raw TCP reset (`FLIP_NOT_RUNNING`).
const MAX_HTTP_BODY_BYTES: usize = 12 * 1024 * 1024;
/// Overall MCP tool execution time budget measured from RPC entry (encompassing scope check,
/// interactive approval wait, on-demand connect, and execution) so long serial/canary runs stay
/// cleanly inside `proxy.rs`'s 660s loopback HTTP read timeout (v0.4.0 Rev.2.1).
pub(crate) const MCP_TOTAL_TOOL_BUDGET_SECS: u64 = 600;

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
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec_mode: Option<String>,
        target_label: String,
        session_id: Option<String>,
        summary: String,
        dangerous: bool,
        has_metacharacters: bool,
        can_allow_session_prefix: bool,
        suggested_prefix: Option<String>,
        #[serde(default)]
        is_prod_target: bool,
        #[serde(default)]
        target_environment: Option<String>,
        #[serde(default)]
        affected_hosts: Vec<String>,
        #[serde(default)]
        allow_trust_client: bool,
        #[serde(default)]
        can_grant_interactive_lease: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpApprovalPriority {
    /// PROD writes/exec, unknown-env batch mutations, dangerous ops, or first-time client auth.
    High,
    /// Routine non-PROD operations eligible for non-invasive background queueing in `hybrid` mode.
    Normal,
}

pub fn compute_approval_priority(detail: &McpApprovalKind) -> McpApprovalPriority {
    match detail {
        McpApprovalKind::ClientAuthorize { .. } => McpApprovalPriority::High,
        McpApprovalKind::ToolConfirm {
            tool,
            dangerous,
            is_prod_target,
            target_environment,
            affected_hosts,
            ..
        } => {
            if *is_prod_target || *dangerous {
                return McpApprovalPriority::High;
            }
            let is_unknown = target_environment.as_deref() == Some("unknown");
            let is_batch_mutation = matches!(
                tool.as_str(),
                "broadcast_command" | "broadcast_sftp_patch" | "open_group_split"
            ) || affected_hosts.len() > 1;
            if is_unknown && is_batch_mutation {
                McpApprovalPriority::High
            } else {
                McpApprovalPriority::Normal
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpApprovalRequest {
    pub request_id: String,
    pub queue_seq: u64,
    pub snapshot_version: u64,
    pub created_at_ms: u64,
    pub timeout_secs: u64,
    pub expires_at_ms: u64,
    pub priority: McpApprovalPriority,
    pub detail: McpApprovalKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingApprovalSnapshot {
    pub snapshot_version: u64,
    pub items: Vec<McpApprovalRequest>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchApproveResult {
    pub approved_count: usize,
    pub approved_ids: Vec<String>,
    pub skipped_ids: Vec<String>,
}

/// Only routine, non-PROD, non-dangerous `ToolConfirm` requests are eligible for batch/quick approval.
/// `ClientAuthorize`, PROD targets, dangerous commands, and high-priority unknown-env batch mutations
/// must always be reviewed individually in the full approval modal.
pub fn is_batch_approvable_request(req: &McpApprovalRequest) -> bool {
    if req.priority != McpApprovalPriority::Normal {
        return false;
    }
    matches!(
        &req.detail,
        McpApprovalKind::ToolConfirm {
            is_prod_target: false,
            dangerous: false,
            ..
        }
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpApprovalResolutionReason {
    Responded,
    TimedOut,
    ServerStopped,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpApprovalResolvedEvent {
    pub request_id: String,
    pub queue_seq: u64,
    pub snapshot_version: u64,
    pub reason: McpApprovalResolutionReason,
}

#[derive(Debug, Default)]
pub(super) struct ToolAuditMetadata {
    pub approval_outcome: Option<String>,
    pub change_stats: Option<McpAuditChangeStats>,
    pub rollback_id: Option<String>,
    pub pending_verify_ids: Vec<String>,
    pub runtime_diff: Option<PendingRuntimeDiff>,
    pub execution_outcome_override: Option<String>,
    pub failed_host_count: usize,
    pub unknown_host_count: usize,
    pub pending_verify_count: usize,
}

pub(super) struct ToolCallContext {
    pub rpc_deadline: Instant,
    pub approval_timeout_secs: u64,
    pub exec_permit: Option<OwnedSemaphorePermit>,
    pub audit: ToolAuditMetadata,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpApprovalDecision {
    pub approved: bool,
    #[serde(default)]
    pub granted_scopes: Vec<String>,
    /// Optional initial client policy (PROD access + host/group allowlist/denylist) chosen
    /// directly during first-time client authorization (v0.5 M1 / Rev.2 P1-1).
    #[serde(default)]
    pub granted_policy: Option<McpClientPolicy>,
    #[serde(default)]
    pub allow_session_prefix: Option<String>,
    /// Trust this MCP client for the remainder of the current flip run (auto-approve non-catastrophic ops).
    #[serde(default)]
    pub trust_client_for_run: bool,
    /// Optional duration (seconds, clamped 60..=3600) to grant a time-limited single-session
    /// interactive input lease (`send_input` / `send_and_expect`) for ALL environments.
    #[serde(default)]
    pub grant_interactive_lease_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InteractiveSessionLease {
    pub client_id: String,
    pub client_name: String,
    pub session_id: String,
    pub session_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_environment: Option<String>,
    pub granted_at_ms: u64,
    pub expires_at_ms: u64,
}

// Keep the transport binding private. The public lease DTO remains unchanged.
struct BoundInteractiveLease {
    grant: InteractiveSessionLease,
    ssh_epoch: Option<u64>,
}

impl BoundInteractiveLease {
    fn active(&self, now: u64, ssh_epoch: Option<u64>) -> bool {
        now < self.grant.expires_at_ms && self.ssh_epoch == ssh_epoch
    }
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

struct PendingApprovalEntry {
    request: McpApprovalRequest,
    tx: oneshot::Sender<McpApprovalDecision>,
}

struct PendingApprovalQueueState {
    next_seq: u64,
    snapshot_version: u64,
    entries: HashMap<String, PendingApprovalEntry>,
}

pub struct McpRuntime {
    store: Arc<Store>,
    data_dir: PathBuf,
    sessions: Arc<SessionManager>,
    sftp: Arc<SftpManager>,
    pf: Arc<PortForwardManager>,
    cluster: Arc<ClusterManager>,
    /// Execution concurrency semaphore (4 permits), acquired ONLY during actual tool execution
    /// (explicitly released while waiting for human UI approval; P2-3).
    concurrency: Arc<Semaphore>,
    /// Independent pending approval queue capacity semaphore (16 permits; P2-3).
    approval_queue_semaphore: Arc<Semaphore>,
    /// Run-scoped redacted Diff memory store (32 KiB/entry, 16 MiB / 200 entries FIFO; D2).
    runtime_diffs: Arc<RuntimeDiffStore>,
    session_write_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// `(client_id, session_id) -> allowed command prefixes` (strictly ONLY for clean `run_command`!)
    session_prefix_allowlist: Mutex<HashMap<(String, String), Vec<String>>>,
    /// `(client_id, session_id) -> time-limited interactive input lease` (`send_input` / `send_and_expect`, ALL environments).
    interactive_session_leases: Mutex<HashMap<(String, String), BoundInteractiveLease>>,
    /// Clients explicitly trusted for the remainder of this flip run (bypass non-catastrophic prompts).
    trusted_clients: Mutex<std::collections::HashSet<String>>,
    approvals_tx: broadcast::Sender<McpApprovalRequest>,
    approvals_resolved_tx: broadcast::Sender<McpApprovalResolvedEvent>,
    pending_approvals: Mutex<PendingApprovalQueueState>,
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
        let (approvals_resolved_tx, _) = broadcast::channel(64);
        let (mcp_sessions_tx, _) = broadcast::channel(64);
        let (mcp_focus_tx, _) = broadcast::channel(64);
        let (mcp_split_groups_tx, _) = broadcast::channel(32);
        let cluster = Arc::new(ClusterManager::new());
        cluster.attach_store(Arc::clone(&store));
        Arc::new(Self {
            store,
            data_dir,
            sessions,
            sftp,
            pf,
            cluster,
            concurrency: Arc::new(Semaphore::new(MAX_GLOBAL_MCP_CONCURRENCY)),
            approval_queue_semaphore: Arc::new(Semaphore::new(MAX_PENDING_MCP_APPROVALS)),
            runtime_diffs: Arc::new(RuntimeDiffStore::default()),
            session_write_locks: Arc::new(Mutex::new(HashMap::new())),
            session_prefix_allowlist: Mutex::new(HashMap::new()),
            interactive_session_leases: Mutex::new(HashMap::new()),
            trusted_clients: Mutex::new(std::collections::HashSet::new()),
            approvals_tx,
            approvals_resolved_tx,
            pending_approvals: Mutex::new(PendingApprovalQueueState {
                next_seq: 0,
                snapshot_version: 0,
                entries: HashMap::new(),
            }),
            mcp_sessions_tx,
            mcp_focus_tx,
            mcp_split_groups_tx,
            control: Mutex::new(None),
            shutdown_tx: Mutex::new(None),
        })
    }

    pub fn cluster(&self) -> Arc<ClusterManager> {
        Arc::clone(&self.cluster)
    }

    pub fn runtime_diffs(&self) -> Arc<RuntimeDiffStore> {
        Arc::clone(&self.runtime_diffs)
    }

    pub fn session_write_locks(&self) -> Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> {
        Arc::clone(&self.session_write_locks)
    }

    pub fn subscribe_approvals(&self) -> broadcast::Receiver<McpApprovalRequest> {
        self.approvals_tx.subscribe()
    }

    pub fn subscribe_approval_resolutions(&self) -> broadcast::Receiver<McpApprovalResolvedEvent> {
        self.approvals_resolved_tx.subscribe()
    }

    fn emit_approval_resolved(
        &self,
        request_id: String,
        queue_seq: u64,
        snapshot_version: u64,
        reason: McpApprovalResolutionReason,
    ) {
        let _ = self.approvals_resolved_tx.send(McpApprovalResolvedEvent {
            request_id,
            queue_seq,
            snapshot_version,
            reason,
        });
    }

    /// Return the authoritative pending approval queue sorted ascending by `queue_seq` (P2-1).
    pub fn list_pending_approvals(&self) -> PendingApprovalSnapshot {
        let state = self.pending_approvals.lock().unwrap();
        let mut items: Vec<McpApprovalRequest> =
            state.entries.values().map(|e| e.request.clone()).collect();
        items.sort_by_key(|r| r.queue_seq);
        PendingApprovalSnapshot {
            snapshot_version: state.snapshot_version,
            items,
        }
    }

    pub fn pending_approval_count(&self) -> usize {
        self.pending_approvals.lock().unwrap().entries.len()
    }

    /// Batch-deny all currently pending approval requests cleanly.
    pub fn deny_all_pending_approvals(&self) -> usize {
        let drained: Vec<(PendingApprovalEntry, u64)> = {
            let mut state = self.pending_approvals.lock().unwrap();
            if state.entries.is_empty() {
                return 0;
            }
            let mut entries: Vec<PendingApprovalEntry> =
                state.entries.drain().map(|(_, v)| v).collect();
            entries.sort_by_key(|e| e.request.queue_seq);
            let mut out = Vec::with_capacity(entries.len());
            for entry in entries {
                state.snapshot_version = state.snapshot_version.saturating_add(1);
                out.push((entry, state.snapshot_version));
            }
            out
        };
        let count = drained.len();
        for (entry, ver) in drained {
            let delivered = entry
                .tx
                .send(McpApprovalDecision {
                    approved: false,
                    ..Default::default()
                })
                .is_ok();
            self.emit_approval_resolved(
                entry.request.request_id,
                entry.request.queue_seq,
                ver,
                if delivered {
                    McpApprovalResolutionReason::Responded
                } else {
                    McpApprovalResolutionReason::Cancelled
                },
            );
        }
        count
    }

    /// Batch-approve only the explicitly specified pending request IDs that satisfy
    /// `is_batch_approvable_request` (never approves unrequested, high-priority, PROD,
    /// dangerous, or client-authorization requests, and never sets trust/prefix flags).
    pub fn approve_pending_batch(&self, request_ids: &[String]) -> BatchApproveResult {
        if request_ids.is_empty() {
            return BatchApproveResult::default();
        }
        let mut seen = std::collections::HashSet::with_capacity(request_ids.len());
        let unique_ids: Vec<&str> = request_ids
            .iter()
            .map(String::as_str)
            .filter(|id| !id.is_empty() && seen.insert(*id))
            .collect();

        let mut drained: Vec<(PendingApprovalEntry, u64)> = Vec::new();
        let mut skipped_ids: Vec<String> = Vec::new();
        {
            let mut state = self.pending_approvals.lock().unwrap();
            for req_id in unique_ids {
                let eligible = state
                    .entries
                    .get(req_id)
                    .is_some_and(|e| is_batch_approvable_request(&e.request));
                if !eligible {
                    skipped_ids.push(req_id.to_string());
                    continue;
                }
                if let Some(entry) = state.entries.remove(req_id) {
                    state.snapshot_version = state.snapshot_version.saturating_add(1);
                    drained.push((entry, state.snapshot_version));
                } else {
                    skipped_ids.push(req_id.to_string());
                }
            }
        }
        drained.sort_by_key(|(e, _)| e.request.queue_seq);

        let mut approved_ids = Vec::with_capacity(drained.len());
        for (entry, ver) in drained {
            let req_id = entry.request.request_id;
            let seq = entry.request.queue_seq;
            let delivered = entry
                .tx
                .send(McpApprovalDecision {
                    approved: true,
                    granted_scopes: Vec::new(),
                    granted_policy: None,
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    grant_interactive_lease_secs: None,
                })
                .is_ok();
            self.emit_approval_resolved(
                req_id.clone(),
                seq,
                ver,
                if delivered {
                    McpApprovalResolutionReason::Responded
                } else {
                    McpApprovalResolutionReason::Cancelled
                },
            );
            if delivered {
                approved_ids.push(req_id);
            } else {
                skipped_ids.push(req_id);
            }
        }

        BatchApproveResult {
            approved_count: approved_ids.len(),
            approved_ids,
            skipped_ids,
        }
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

    pub fn cluster_manager(&self) -> Arc<ClusterManager> {
        Arc::clone(&self.cluster)
    }

    pub fn respond_approval(&self, request_id: &str, decision: McpApprovalDecision) -> bool {
        let removed = {
            let mut state = self.pending_approvals.lock().unwrap();
            if let Some(entry) = state.entries.remove(request_id) {
                state.snapshot_version = state.snapshot_version.saturating_add(1);
                Some((entry, state.snapshot_version))
            } else {
                None
            }
        };
        match removed {
            Some((entry, ver)) => {
                let delivered = entry.tx.send(decision).is_ok();
                self.emit_approval_resolved(
                    request_id.to_string(),
                    entry.request.queue_seq,
                    ver,
                    if delivered {
                        McpApprovalResolutionReason::Responded
                    } else {
                        McpApprovalResolutionReason::Cancelled
                    },
                );
                delivered
            }
            None => false,
        }
    }

    /// Clear any cached session prefix allowlists, interactive leases, and runtime trust belonging to a revoked or downgraded client.
    pub fn clear_client_allowlist(&self, client_id: &str) {
        self.session_prefix_allowlist
            .lock()
            .unwrap()
            .retain(|(cid, _), _| cid != client_id);
        self.interactive_session_leases
            .lock()
            .unwrap()
            .retain(|(cid, _), _| cid != client_id);
        self.trusted_clients.lock().unwrap().remove(client_id);
    }

    /// Clear cached prefix allowlists, interactive leases, and write lock for a closed terminal session.
    pub fn clear_session_allowlist(&self, session_id: &str) {
        self.session_prefix_allowlist
            .lock()
            .unwrap()
            .retain(|(_, sid), _| sid != session_id);
        self.interactive_session_leases
            .lock()
            .unwrap()
            .retain(|(_, sid), _| sid != session_id);
        self.session_write_locks.lock().unwrap().remove(session_id);
    }

    /// List all currently active (non-expired) single-session interactive input leases.
    pub fn list_interactive_leases(&self) -> Vec<InteractiveSessionLease> {
        let now = now_unix_ms();
        let mut map = self.interactive_session_leases.lock().unwrap();
        map.retain(|(_, sid), lease| lease.active(now, self.sessions.get_ssh_conn_epoch(sid)));
        let mut out: Vec<InteractiveSessionLease> =
            map.values().map(|lease| lease.grant.clone()).collect();
        out.sort_by_key(|l| l.expires_at_ms);
        out
    }

    /// Revoke an active interactive input lease for `(client_id, session_id)`.
    pub fn revoke_interactive_lease(&self, client_id: &str, session_id: &str) -> bool {
        self.interactive_session_leases
            .lock()
            .unwrap()
            .remove(&(client_id.to_string(), session_id.to_string()))
            .is_some()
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
        // Fail any pending approvals cleanly and notify UI so stale cards are dismissed immediately
        let drained: Vec<(PendingApprovalEntry, u64)> = {
            let mut state = self.pending_approvals.lock().unwrap();
            let mut entries: Vec<PendingApprovalEntry> =
                state.entries.drain().map(|(_, v)| v).collect();
            entries.sort_by_key(|e| e.request.queue_seq);
            let mut out = Vec::with_capacity(entries.len());
            for entry in entries {
                state.snapshot_version = state.snapshot_version.saturating_add(1);
                out.push((entry, state.snapshot_version));
            }
            out
        };
        for (entry, ver) in drained {
            let _ = entry.tx.send(McpApprovalDecision {
                approved: false,
                ..Default::default()
            });
            self.emit_approval_resolved(
                entry.request.request_id,
                entry.request.queue_seq,
                ver,
                McpApprovalResolutionReason::ServerStopped,
            );
        }
    }

    pub(super) async fn acquire_exec_permit(
        &self,
        rpc_deadline: Instant,
    ) -> Result<OwnedSemaphorePermit, (&'static str, String)> {
        let rem = rpc_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err((
                "RPC_BUDGET_EXCEEDED",
                "MCP tool total timeout budget exceeded before execution".into(),
            ));
        }
        match tokio::time::timeout(rem, self.concurrency.clone().acquire_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err(("SERVER_SHUTTING_DOWN", "MCP runtime closed".into())),
            Err(_) => Err((
                "RPC_BUDGET_EXCEEDED",
                "MCP tool total timeout budget exceeded while waiting for execution slot".into(),
            )),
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
        rpc_deadline: Option<Instant>,
    ) -> Result<McpApprovalDecision, (&'static str, String)> {
        if self.approvals_tx.receiver_count() == 0 {
            return Err((
                "USER_DECLINED",
                "no interactive flip UI attached to approve this MCP request".into(),
            ));
        }

        // Bound pending approval wait against remaining RPC total budget (P2-3)
        let effective_timeout_secs = if let Some(deadline) = rpc_deadline {
            let rem_secs = deadline.saturating_duration_since(Instant::now()).as_secs();
            if rem_secs == 0 {
                return Err((
                    "RPC_BUDGET_EXCEEDED",
                    "MCP tool total timeout budget exceeded before approval".into(),
                ));
            }
            timeout_secs.max(1).min(rem_secs)
        } else {
            timeout_secs.max(1)
        };

        // Acquire independent approval queue permit (16 max; NEVER consumes execution concurrency; P2-3)
        let _queue_permit = match self.approval_queue_semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                return Err((
                    "APPROVAL_QUEUE_FULL",
                    format!(
                        "pending MCP approval queue is full (max {MAX_PENDING_MCP_APPROVALS}); resolve existing requests first"
                    ),
                ));
            }
        };

        struct PendingApprovalGuard<'a> {
            runtime: &'a McpRuntime,
            request_id: String,
        }
        impl Drop for PendingApprovalGuard<'_> {
            fn drop(&mut self) {
                let removed = {
                    let mut state = self.runtime.pending_approvals.lock().unwrap();
                    if let Some(entry) = state.entries.remove(&self.request_id) {
                        state.snapshot_version = state.snapshot_version.saturating_add(1);
                        Some((entry.request.queue_seq, state.snapshot_version))
                    } else {
                        None
                    }
                };
                if let Some((seq, ver)) = removed {
                    self.runtime.emit_approval_resolved(
                        self.request_id.clone(),
                        seq,
                        ver,
                        McpApprovalResolutionReason::Cancelled,
                    );
                }
            }
        }

        let created_at_ms = now_unix_ms();
        let expires_at_ms =
            created_at_ms.saturating_add(effective_timeout_secs.saturating_mul(1000));
        let req_id = new_uuid_v7();
        let priority = compute_approval_priority(&detail);
        let (tx, rx) = oneshot::channel();
        let req = {
            let mut state = self.pending_approvals.lock().unwrap();
            state.next_seq = state.next_seq.saturating_add(1);
            state.snapshot_version = state.snapshot_version.saturating_add(1);
            let req = McpApprovalRequest {
                request_id: req_id.clone(),
                queue_seq: state.next_seq,
                snapshot_version: state.snapshot_version,
                created_at_ms,
                timeout_secs: effective_timeout_secs,
                expires_at_ms,
                priority,
                detail,
            };
            state.entries.insert(
                req_id.clone(),
                PendingApprovalEntry {
                    request: req.clone(),
                    tx,
                },
            );
            req
        };
        let _guard = PendingApprovalGuard {
            runtime: self,
            request_id: req_id.clone(),
        };

        let _ = self.approvals_tx.send(req);

        match tokio::time::timeout(Duration::from_secs(effective_timeout_secs), rx).await {
            Ok(Ok(decision)) => {
                if decision.approved {
                    Ok(decision)
                } else {
                    Err(("USER_DECLINED", "user declined the MCP request".into()))
                }
            }
            Ok(Err(_)) => {
                let removed = {
                    let mut state = self.pending_approvals.lock().unwrap();
                    if let Some(entry) = state.entries.remove(&req_id) {
                        state.snapshot_version = state.snapshot_version.saturating_add(1);
                        Some((entry.request.queue_seq, state.snapshot_version))
                    } else {
                        None
                    }
                };
                if let Some((seq, ver)) = removed {
                    self.emit_approval_resolved(
                        req_id,
                        seq,
                        ver,
                        McpApprovalResolutionReason::Cancelled,
                    );
                }
                Err(("SESSION_CLOSED", "approval channel closed".into()))
            }
            Err(_) => {
                let removed = {
                    let mut state = self.pending_approvals.lock().unwrap();
                    if let Some(entry) = state.entries.remove(&req_id) {
                        state.snapshot_version = state.snapshot_version.saturating_add(1);
                        Some((entry.request.queue_seq, state.snapshot_version))
                    } else {
                        None
                    }
                };
                if let Some((seq, ver)) = removed {
                    self.emit_approval_resolved(
                        req_id,
                        seq,
                        ver,
                        McpApprovalResolutionReason::TimedOut,
                    );
                }
                Err((
                    "APPROVAL_TIMEOUT",
                    format!("approval timed out after {effective_timeout_secs}s"),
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
        rpc_deadline: Option<Instant>,
    ) -> Result<McpClientRecord, (&'static str, String)> {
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
            return Ok(client);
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
                rpc_deadline,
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
            .upsert_mcp_client_with_policy(
                &caller.client_name,
                &caller.fingerprint,
                &granted,
                decision.granted_policy.as_ref(),
            )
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
        Ok(saved)
    }

    pub async fn handle_rpc(self: &Arc<Self>, req: McpControlRpcRequest) -> McpControlRpcResponse {
        let settings = match self.store.get_settings() {
            Ok(s) => s.mcp,
            Err(e) => return McpControlRpcResponse::err("STORAGE_ERROR", e.to_string()),
        };

        if !settings.server_enabled {
            let safe_summary = summarize_tool_params_allowlist(&req.method, &req.params);
            let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                actor_kind: "mcp".into(),
                client_id: req.caller.client_name.clone(),
                client_name: Some(req.caller.client_name.clone()),
                tool: req.method.clone(),
                params_summary: safe_summary,
                result_status: "denied:MCP_DISABLED".into(),
                execution_outcome: Some("denied".into()),
                error_code: Some("MCP_DISABLED".into()),
                ..Default::default()
            });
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
                    Ok(rendered) => McpControlRpcResponse::success(
                        serde_json::to_value(rendered).unwrap_or_default(),
                    ),
                    Err((code, msg)) => McpControlRpcResponse::err(code, msg),
                }
            }
            "resources/read" => {
                self.handle_resource_read(&req.caller, &req.params, &settings)
                    .await
            }
            "tools/call" => {
                self.handle_tool_call(&req.caller, &req.params, &settings)
                    .await
            }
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
        let required_scope =
            if uri == "flip://hosts" || uri == "flip://groups" || uri == "flip://port-forwards" {
                "hosts:read"
            } else if uri == "flip://sessions" {
                "sessions:read"
            } else if uri == "flip://sftp" {
                "sftp:read"
            } else if uri.starts_with("flip://history/") {
                "history:read"
            } else if uri.starts_with("flip://knowledge/") {
                "knowledge:read"
            } else {
                return McpControlRpcResponse::err(
                    "NOT_FOUND",
                    format!("unknown MCP resource URI '{uri}'"),
                );
            };

        let started_at = Instant::now();
        let rpc_deadline = started_at + Duration::from_secs(MCP_TOTAL_TOOL_BUDGET_SECS);
        let tool_label = format!("resource:{uri}");
        let safe_params = summarize_tool_params_allowlist(&tool_label, params);

        let client = match self
            .ensure_authorized_with_scope(
                caller,
                &tool_label,
                required_scope,
                settings.approval_timeout_secs,
                Some(rpc_deadline),
            )
            .await
        {
            Ok(c) => c,
            Err((code, msg)) => {
                let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                    actor_kind: "mcp".into(),
                    client_id: caller.client_name.clone(),
                    client_name: Some(caller.client_name.clone()),
                    tool: tool_label,
                    params_summary: safe_params,
                    result_status: format!("denied:{code}"),
                    execution_outcome: Some("denied".into()),
                    duration_ms: Some(started_at.elapsed().as_millis() as u64),
                    error_code: Some(code.to_string()),
                    ..Default::default()
                });
                return McpControlRpcResponse::err(code, msg);
            }
        };
        let client_id = client.id.clone();
        let client_name = client.client_name.clone();
        if client.policy_corrupted {
            let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                actor_kind: "mcp".into(),
                client_id,
                client_name: Some(client_name.clone()),
                tool: tool_label,
                params_summary: safe_params,
                result_status: "denied:MCP_POLICY_CORRUPTED".into(),
                execution_outcome: Some("denied".into()),
                duration_ms: Some(started_at.elapsed().as_millis() as u64),
                error_code: Some("MCP_POLICY_CORRUPTED".into()),
                ..Default::default()
            });
            return McpControlRpcResponse::err(
                "MCP_POLICY_CORRUPTED",
                format!(
                    "MCP client '{}' has corrupted policy JSON; repair policy in Settings -> MCP",
                    client_name
                ),
            );
        }
        let ctx = McpVisibilityContext::build(&self.store);
        let deny_prod = client.policy.prod_access == ProdAccessPolicy::Deny;

        let res: Result<serde_json::Value, (&'static str, String)> = if uri == "flip://hosts" {
            self.store
                .list_hosts()
                .map(|hosts| {
                    let sanitized: Vec<serde_json::Value> = hosts
                        .into_iter()
                        .filter(|h| is_host_visible_to_client(&client, h, &ctx))
                        .map(|h| sanitize_host_for_mcp(h, &ctx.group_path_map))
                        .collect();
                    serde_json::json!({ "hosts": sanitized })
                })
                .map_err(|e| ("TOOL_ERROR", e.to_string()))
        } else if uri == "flip://groups" {
            let hosts: Vec<_> = self
                .store
                .list_hosts()
                .unwrap_or_default()
                .into_iter()
                .filter(|h| is_host_visible_to_client(&client, h, &ctx))
                .collect();
            self.store
                .list_groups()
                .map(|groups| {
                    let visible_groups: Vec<_> = groups
                        .into_iter()
                        .filter(|g| is_group_visible_to_client(&client, g, &ctx))
                        .collect();
                    serde_json::json!({ "groups": summarize_groups_for_mcp(&visible_groups, &hosts) })
                })
                .map_err(|e| ("TOOL_ERROR", e.to_string()))
        } else if uri == "flip://sessions" {
            let sessions: Vec<_> = self
                .sessions
                .list_sessions()
                .into_iter()
                .filter(|s| is_session_visible_to_client(&client, s, &ctx))
                .collect();
            Ok(serde_json::json!({ "sessions": sessions }))
        } else if uri == "flip://sftp" {
            let sessions: Vec<_> = self
                .sftp
                .list_sessions()
                .into_iter()
                .filter(|s| is_sftp_visible_to_client(&client, s, &ctx))
                .collect();
            Ok(serde_json::json!({ "sessions": sessions }))
        } else if uri == "flip://port-forwards" {
            let states = self.pf.list_states();
            self.store
                .list_port_forward_rules()
                .map(|rules| {
                    let filtered: Vec<_> = rules
                        .into_iter()
                        .filter(|r| is_pf_rule_visible_to_client(&client, r, &ctx))
                        .collect();
                    serde_json::json!({ "rules": summarize_pf_rules_for_mcp(filtered, &states) })
                })
                .map_err(|e| ("TOOL_ERROR", e.to_string()))
        } else if let Some(host_id_raw) = uri.strip_prefix("flip://knowledge/") {
            let hid = host_id_raw.trim();
            if hid.is_empty() {
                Err((
                    "INVALID_ARGUMENT",
                    "missing hostId in flip://knowledge/{hostId}".into(),
                ))
            } else {
                match ctx.hosts_by_id.get(hid) {
                    Some(host) => {
                        if let HostTargetAccess::Denied { code, reason } =
                            evaluate_host_target_access(&client, host, &ctx)
                        {
                            let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                                actor_kind: "mcp".into(),
                                client_id,
                                client_name: Some(client_name),
                                tool: tool_label,
                                params_summary: safe_params,
                                result_status: format!("denied:{code}"),
                                execution_outcome: Some("denied".into()),
                                duration_ms: Some(started_at.elapsed().as_millis() as u64),
                                error_code: Some(code.to_string()),
                                ..Default::default()
                            });
                            return McpControlRpcResponse::err(code, reason);
                        }
                        self.store
                            .resolve_host_ops_knowledge(hid)
                            .map(|mut resolved_k| {
                                crate::store::knowledge::redact_resolved_host_knowledge(
                                    &mut resolved_k,
                                );
                                serde_json::to_value(resolved_k).unwrap_or_default()
                            })
                            .map_err(|e| ("TOOL_ERROR", e.to_string()))
                    }
                    None => Err(("NOT_FOUND", format!("saved host not found: {hid}"))),
                }
            }
        } else {
            let host_key = uri.strip_prefix("flip://history/").unwrap_or("all");
            let host_filter = if host_key == "all" || host_key.is_empty() {
                None
            } else {
                Some(host_key)
            };
            if let Some(hid) = host_filter {
                match ctx.hosts_by_id.get(hid) {
                    Some(host) => {
                        if let HostTargetAccess::Denied { code, reason } =
                            evaluate_host_target_access(&client, host, &ctx)
                        {
                            let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                                actor_kind: "mcp".into(),
                                client_id,
                                client_name: Some(client_name),
                                tool: tool_label,
                                params_summary: safe_params,
                                result_status: format!("denied:{code}"),
                                execution_outcome: Some("denied".into()),
                                duration_ms: Some(started_at.elapsed().as_millis() as u64),
                                error_code: Some(code.to_string()),
                                ..Default::default()
                            });
                            return McpControlRpcResponse::err(code, reason);
                        }
                    }
                    None => {
                        if client.policy.has_target_restrictions() {
                            let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                                actor_kind: "mcp".into(),
                                client_id,
                                client_name: Some(client_name.clone()),
                                tool: tool_label,
                                params_summary: safe_params,
                                result_status: "denied:MCP_TARGET_DENIED".into(),
                                execution_outcome: Some("denied".into()),
                                duration_ms: Some(started_at.elapsed().as_millis() as u64),
                                error_code: Some("MCP_TARGET_DENIED".into()),
                                ..Default::default()
                            });
                            return McpControlRpcResponse::err(
                                "MCP_TARGET_DENIED",
                                format!(
                                    "MCP client '{}' cannot read history for deleted/unverified host '{hid}' under target restrictions",
                                    client_name
                                ),
                            );
                        }
                        if deny_prod {
                            let has_restricted = self
                                .store
                                .search_command_history(None, Some(hid), 50)
                                .map(|rows| {
                                    rows.iter().any(|r| {
                                        !is_history_record_visible_to_deny(r, &ctx.host_gov)
                                    })
                                })
                                .unwrap_or(true);
                            if has_restricted {
                                let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                                    actor_kind: "mcp".into(),
                                    client_id,
                                    client_name: Some(client_name.clone()),
                                    tool: tool_label,
                                    params_summary: safe_params,
                                    result_status: "denied:PROD_ACCESS_DENIED".into(),
                                    execution_outcome: Some("denied".into()),
                                    duration_ms: Some(started_at.elapsed().as_millis() as u64),
                                    error_code: Some("PROD_ACCESS_DENIED".into()),
                                    ..Default::default()
                                });
                                return McpControlRpcResponse::err(
                                    "PROD_ACCESS_DENIED",
                                    format!(
                                        "MCP client '{}' has prodAccess=deny and cannot read unverifiable history for deleted host '{hid}'",
                                        client_name
                                    ),
                                );
                            }
                        }
                    }
                }
            }
            self.store
                .search_command_history(None, host_filter, 100)
                .map(|entries| {
                    let filtered: Vec<_> = entries
                        .into_iter()
                        .filter(|e| is_history_record_visible_to_client(&client, e, &ctx))
                        .collect();
                    serde_json::json!({ "history": filtered })
                })
                .map_err(|e| ("TOOL_ERROR", e.to_string()))
        };

        match res {
            Ok(val) => {
                let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                    actor_kind: "mcp".into(),
                    client_id,
                    client_name: Some(client_name),
                    tool: tool_label,
                    params_summary: safe_params,
                    result_status: "ok".into(),
                    execution_outcome: Some("succeeded".into()),
                    duration_ms: Some(started_at.elapsed().as_millis() as u64),
                    ..Default::default()
                });
                McpControlRpcResponse::success(serde_json::json!({
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": serde_json::to_string_pretty(&val).unwrap_or_default()
                }))
            }
            Err((code, msg)) => {
                let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                    actor_kind: "mcp".into(),
                    client_id,
                    client_name: Some(client_name),
                    tool: tool_label,
                    params_summary: safe_params,
                    result_status: format!("error:{code}"),
                    execution_outcome: Some("failed".into()),
                    duration_ms: Some(started_at.elapsed().as_millis() as u64),
                    error_code: Some(code.to_string()),
                    ..Default::default()
                });
                McpControlRpcResponse::err(code, msg)
            }
        }
    }

    /// Unified backend privacy detector covering single `sessionId`, batch `sessionIds[]`,
    /// `sftpId`, explicit `privateMode`, and any resolved private target (v0.5.0 P1-5).
    fn compute_involves_private(
        &self,
        args: &serde_json::Value,
        resolved: Option<&ResolvedMcpTargets>,
        result_session_id: Option<&str>,
    ) -> bool {
        if args
            .get("privateMode")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return true;
        }
        if let Some(sid) = args.get("sessionId").and_then(|v| v.as_str())
            && self.sessions.is_session_private(sid)
        {
            return true;
        }
        if let Some(sids) = args.get("sessionIds").and_then(|v| v.as_array()) {
            for sid in sids.iter().filter_map(|v| v.as_str()) {
                if self.sessions.is_session_private(sid) {
                    return true;
                }
            }
        }
        if let Some(sftp_id) = args.get("sftpId").and_then(|v| v.as_str())
            && self.sftp.is_session_private(sftp_id)
        {
            return true;
        }
        if let Some(sid) = result_session_id
            && self.sessions.is_session_private(sid)
        {
            return true;
        }
        if let Some(res) = resolved {
            for t in &res.targets {
                if let Some(ref sid) = t.session_id
                    && self.sessions.is_session_private(sid)
                {
                    return true;
                }
                if let Some(ref sf) = t.sftp_id
                    && self.sftp.is_session_private(sf)
                {
                    return true;
                }
            }
        }
        false
    }

    async fn handle_tool_call(
        self: &Arc<Self>,
        caller: &McpCallerIdentity,
        params: &serde_json::Value,
        settings: &crate::store::settings::McpSettings,
    ) -> McpControlRpcResponse {
        let started_at = Instant::now();
        let rpc_deadline = started_at + Duration::from_secs(MCP_TOTAL_TOOL_BUDGET_SECS);
        let tool_name = params
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        let safe_params = summarize_tool_params_allowlist(tool_name, &args);
        let session_id_opt = args
            .get("sessionId")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let early_private = self.compute_involves_private(&args, None, None);

        let Some(spec) = self
            .tool_catalog()
            .into_iter()
            .find(|t| t.name == tool_name)
        else {
            let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                actor_kind: "mcp".into(),
                client_id: caller.client_name.clone(),
                client_name: Some(caller.client_name.clone()),
                tool: tool_name.to_string(),
                params_summary: safe_params,
                result_status: "error:TOOL_NOT_FOUND".into(),
                session_id: session_id_opt,
                execution_outcome: Some("failed".into()),
                duration_ms: Some(started_at.elapsed().as_millis() as u64),
                error_code: Some("TOOL_NOT_FOUND".into()),
                private_session: early_private,
                ..Default::default()
            });
            return McpControlRpcResponse::err(
                "TOOL_NOT_FOUND",
                format!("unknown or disabled MCP tool '{tool_name}'"),
            );
        };

        let mut client = match self
            .ensure_authorized_with_scope(
                caller,
                tool_name,
                &spec.scope,
                settings.approval_timeout_secs,
                Some(rpc_deadline),
            )
            .await
        {
            Ok(c) => c,
            Err((code, msg)) => {
                let exec_out = if code == "APPROVAL_TIMEOUT" || code == "RPC_BUDGET_EXCEEDED" {
                    "timed_out"
                } else {
                    "denied"
                };
                let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                    actor_kind: "mcp".into(),
                    client_id: caller.client_name.clone(),
                    client_name: Some(caller.client_name.clone()),
                    tool: tool_name.to_string(),
                    params_summary: safe_params,
                    result_status: format!("denied:{code}"),
                    session_id: session_id_opt,
                    approval_outcome: Some(
                        if code == "APPROVAL_TIMEOUT" {
                            "timed_out"
                        } else {
                            "denied"
                        }
                        .into(),
                    ),
                    execution_outcome: Some(exec_out.into()),
                    duration_ms: Some(started_at.elapsed().as_millis() as u64),
                    error_code: Some(code.to_string()),
                    private_session: early_private,
                    ..Default::default()
                });
                return McpControlRpcResponse::err(code, msg);
            }
        };

        // Secondary least-privilege scope checks for composite cluster operations
        let mut required_scopes: Vec<&str> = vec![spec.scope.as_str()];
        let mut secondary_scopes: Vec<&str> = Vec::new();
        let needs_cluster_session_write = (tool_name == "broadcast_command"
            && args
                .get("sessionIds")
                .and_then(|v| v.as_array())
                .is_none_or(|a| a.is_empty())
            && (args.get("group").is_some() || args.get("hostIds").is_some())
            && args
                .get("autoConnect")
                .and_then(|v| v.as_bool())
                .unwrap_or(true))
            || (tool_name == "get_group_stats"
                && args
                    .get("sessionIds")
                    .and_then(|v| v.as_array())
                    .is_none_or(|a| a.is_empty())
                && (args.get("group").is_some() || args.get("hostIds").is_some())
                && args
                    .get("onDemandConnect")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false));
        if needs_cluster_session_write {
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
            required_scopes.push(sec_scope);
            match self
                .ensure_authorized_with_scope(
                    caller,
                    tool_name,
                    sec_scope,
                    settings.approval_timeout_secs,
                    Some(rpc_deadline),
                )
                .await
            {
                Ok(c) => client = c,
                Err((code, msg)) => {
                    let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                        actor_kind: "mcp".into(),
                        client_id: client.id.clone(),
                        client_name: Some(client.client_name.clone()),
                        tool: tool_name.to_string(),
                        params_summary: safe_params,
                        result_status: format!("denied:{code}"),
                        session_id: session_id_opt,
                        execution_outcome: Some("denied".into()),
                        duration_ms: Some(started_at.elapsed().as_millis() as u64),
                        error_code: Some(code.to_string()),
                        private_session: early_private,
                        ..Default::default()
                    });
                    return McpControlRpcResponse::err(code, msg);
                }
            }
        }

        // Fail-closed immediately if persisted policy JSON is corrupted before resolving targets
        if client.policy_corrupted {
            let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                actor_kind: "mcp".into(),
                client_id: client.id.clone(),
                client_name: Some(client.client_name.clone()),
                tool: tool_name.to_string(),
                params_summary: safe_params,
                result_status: "denied:MCP_POLICY_CORRUPTED".into(),
                session_id: session_id_opt,
                execution_outcome: Some("denied".into()),
                duration_ms: Some(started_at.elapsed().as_millis() as u64),
                error_code: Some("MCP_POLICY_CORRUPTED".into()),
                private_session: early_private,
                ..Default::default()
            });
            return McpControlRpcResponse::err(
                "MCP_POLICY_CORRUPTED",
                format!(
                    "MCP client '{}' has corrupted policy JSON; repair policy in Settings -> MCP",
                    client.client_name
                ),
            );
        }

        // Single authoritative target resolution + full-entry policy evaluation BEFORE execution
        let resolved_targets = match resolve_mcp_targets(
            &self.store,
            &self.sessions,
            &self.sftp,
            &client,
            tool_name,
            &args,
        ) {
            Ok(t) => t,
            Err((code, msg)) => {
                let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                    actor_kind: "mcp".into(),
                    client_id: client.id.clone(),
                    client_name: Some(client.client_name.clone()),
                    tool: tool_name.to_string(),
                    params_summary: safe_params,
                    result_status: format!("error:{code}"),
                    session_id: session_id_opt,
                    execution_outcome: Some("failed".into()),
                    duration_ms: Some(started_at.elapsed().as_millis() as u64),
                    error_code: Some(code.to_string()),
                    private_session: early_private,
                    ..Default::default()
                });
                return McpControlRpcResponse::err(code, msg);
            }
        };

        let target_hosts = resolved_targets.affected_host_labels();
        let max_env = resolved_targets.max_env().map(|e| e.as_str().to_string());
        let resolved_private =
            early_private || self.compute_involves_private(&args, Some(&resolved_targets), None);

        if let McpPolicyDecision::Deny { code, message } =
            evaluate_mcp_policy(&self.store, &client, tool_name, &args, &resolved_targets)
        {
            let _ = self.store.append_rich_mcp_audit_log(McpAuditInsert {
                actor_kind: "mcp".into(),
                client_id: client.id.clone(),
                client_name: Some(client.client_name.clone()),
                tool: tool_name.to_string(),
                params_summary: safe_params,
                result_status: format!("denied:{code}"),
                session_id: session_id_opt,
                target_hosts,
                max_env,
                execution_outcome: Some("denied".into()),
                duration_ms: Some(started_at.elapsed().as_millis() as u64),
                error_code: Some(code.to_string()),
                private_session: resolved_private,
                ..Default::default()
            });
            return McpControlRpcResponse::err(code, message);
        }

        let mut call_ctx = ToolCallContext {
            rpc_deadline,
            approval_timeout_secs: settings.approval_timeout_secs,
            exec_permit: None,
            audit: ToolAuditMetadata::default(),
        };

        let outcome = self
            .execute_authorized_tool(
                &client,
                &required_scopes,
                tool_name,
                &args,
                &resolved_targets,
                settings,
                &mut call_ctx,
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
        let involves_private = resolved_private
            || self.compute_involves_private(
                &args,
                Some(&resolved_targets),
                eff_session_id.as_deref(),
            );
        let execution_outcome = call_ctx
            .audit
            .execution_outcome_override
            .clone()
            .unwrap_or_else(|| {
                if !outcome.ok {
                    match outcome.error_code.as_deref() {
                        Some("USER_DECLINED")
                        | Some("SCOPE_DENIED")
                        | Some("PROD_ACCESS_DENIED")
                        | Some("MCP_TARGET_DENIED")
                        | Some("POLICY_CHANGED_DURING_APPROVAL") => "denied".into(),
                        Some("APPROVAL_TIMEOUT") | Some("RPC_BUDGET_EXCEEDED") => {
                            "timed_out".into()
                        }
                        _ => infer_execution_outcome(&audit_status),
                    }
                } else {
                    "succeeded".into()
                }
            });
        let duration_ms = started_at.elapsed().as_millis() as u64;

        let audit_saved = self.store.append_rich_mcp_audit_log(McpAuditInsert {
            actor_kind: "mcp".into(),
            client_id: client.id.clone(),
            client_name: Some(client.client_name.clone()),
            tool: tool_name.to_string(),
            params_summary: safe_params,
            result_status: audit_status,
            session_id: eff_session_id,
            target_hosts,
            max_env,
            approval_outcome: call_ctx.audit.approval_outcome.take(),
            execution_outcome: Some(execution_outcome),
            failed_host_count: call_ctx.audit.failed_host_count,
            unknown_host_count: call_ctx.audit.unknown_host_count,
            pending_verify_count: call_ctx.audit.pending_verify_count,
            duration_ms: Some(duration_ms),
            change_stats: call_ctx.audit.change_stats.take(),
            rollback_id: call_ctx.audit.rollback_id.take(),
            pending_verify_ids: std::mem::take(&mut call_ctx.audit.pending_verify_ids),
            error_code: outcome.error_code.clone(),
            private_session: involves_private,
        });

        // Store run-scoped redacted Diff ONLY for non-private sessions (D2 / P1-5)
        if !involves_private
            && let (Ok(audit_rec), Some(pending_diff)) =
                (audit_saved, call_ctx.audit.runtime_diff.take())
        {
            self.runtime_diffs
                .insert(audit_rec.id, audit_rec.ts, pending_diff, false);
        }

        outcome
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn confirm_write_op(
        &self,
        client_id: &str,
        client_name: &str,
        required_scopes: &[&str],
        tool: &str,
        args: &serde_json::Value,
        resolved: &ResolvedMcpTargets,
        target_label: String,
        session_id: Option<String>,
        summary: String,
        raw_command_for_allowlist: Option<&str>,
        call_ctx: &mut ToolCallContext,
    ) -> Result<(), (&'static str, String)> {
        let policy = self
            .store
            .get_settings()
            .map(|s| s.mcp.approval_policy)
            .unwrap_or_else(|_| "smart".into());

        // Compute catastrophic & high-risk tool guards BEFORE any allowlist bypass so even an
        // allowlisted host/group cannot skip approval for catastrophic commands, sensitive file
        // reads, or `tmux_send_keys`.
        let catastrophic = raw_command_for_allowlist.is_some_and(is_catastrophic_command);
        let high_risk_approval_required = tool == "sftp_read_file" || tool == "tmux_send_keys";

        // Per-client no-prompt allowlist: when EVERY resolved target matches this client's
        // `auto_approve_host_ids` or `auto_approve_group_ids` (incl. subgroups), skip routine
        // write/exec approvals, EXCEPT catastrophic commands and high-risk tool escalations.
        // Explicit `Deny`/`Readonly` policies and host protection modes are already enforced
        // by `evaluate_mcp_policy` prior to calling `confirm_write_op`.
        if !catastrophic
            && !high_risk_approval_required
            && let Ok(Some(fresh_client)) = self.store.get_mcp_client_by_id(client_id)
            && targets_all_auto_approved(&self.store, &fresh_client, resolved)
        {
            call_ctx.audit.approval_outcome = Some("host_allowlist".into());
            return Ok(());
        }

        let client_trusted = self.trusted_clients.lock().unwrap().contains(client_id);
        let is_prod = resolved.has_prod();
        let is_unknown = resolved.has_unknown();
        let has_forced_approve = resolved.has_forced_approve();
        let affected_hosts = resolved.affected_host_labels();
        let target_environment = resolved.max_env().map(|e| e.as_str().to_string());

        // IRON RULE (M2 + v0.5 M1): PROD targets, Unknown targets, high-risk tool escalations, AND
        // targets with an explicit `Approve` host/group override NEVER bypass interactive UI approval
        // via `auto`, `smart`, `trusted_clients`, or `session_prefix_allowlist`!
        if !is_prod && !is_unknown && !has_forced_approve && !high_risk_approval_required {
            // Policy `auto` or explicit runtime client trust: auto-approve everything authorized by scope
            // EXCEPT catastrophic commands and config bundle export/import.
            if (policy == "auto" || client_trusted)
                && !catastrophic
                && tool != "export_config"
                && tool != "import_config"
            {
                call_ctx.audit.approval_outcome = Some("auto".into());
                return Ok(());
            }

            // Policy `smart` (default): auto-approve non-destructive host/SFTP connections and
            // provably read-only inspection commands (even pipelines with `|`, `;`, `&&`).
            if policy == "smart" {
                if matches!(
                    tool,
                    "connect_host" | "open_group_split" | "open_sftp" | "get_group_stats"
                ) {
                    call_ctx.audit.approval_outcome = Some("auto".into());
                    return Ok(());
                }
                if matches!(tool, "run_command" | "broadcast_command")
                    && raw_command_for_allowlist.is_some_and(is_safe_readonly_command)
                {
                    call_ctx.audit.approval_outcome = Some("auto".into());
                    return Ok(());
                }
            }
        }

        let (dangerous, has_meta, can_allow_prefix, suggested_prefix) = if tool == "run_command"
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
            // PROD, Unknown, and forced-Approve targets NEVER qualify for session prefix allowlist!
            let eligible = !is_prod
                && !is_unknown
                && !has_forced_approve
                && !meta
                && !dang
                && !blocked_bin
                && first_tok.is_some();

            // Check session prefix allowlist ONLY for clean, non-dangerous, non-blocked, non-PROD/Unknown `run_command` (§6.16A)!
            if eligible && let Some(ref sid) = session_id {
                let map = self.session_prefix_allowlist.lock().unwrap();
                if let Some(prefixes) = map.get(&(client_id.to_string(), sid.clone())) {
                    let cmd_trim = cmd.trim();
                    if prefixes
                        .iter()
                        .any(|p| cmd_trim == p || cmd_trim.starts_with(&format!("{p} ")))
                    {
                        call_ctx.audit.approval_outcome = Some("auto".into());
                        return Ok(());
                    }
                }
            }
            (
                dang,
                meta,
                eligible,
                if eligible { first_tok } else { None },
            )
        } else {
            // `send_input` & `tmux_send_keys` NEVER share `run_command`'s allowlist;
            // sensitive SFTP reads & `tmux_send_keys` escalate to high priority.
            let dang = high_risk_approval_required
                || raw_command_for_allowlist.is_some_and(is_dangerous_command);
            let meta = raw_command_for_allowlist.is_some_and(has_shell_metacharacters);
            (dang, meta, false, None)
        };

        let is_interactive_tool = matches!(tool, "send_input" | "send_and_expect");
        // An automatic SSH reconnect can preserve the session id. Capture the
        // connection before consulting the lease or waiting for human approval.
        let ssh_epoch = session_id
            .as_deref()
            .and_then(|sid| self.sessions.get_ssh_conn_epoch(sid));
        let dangerous_input = raw_command_for_allowlist.is_some_and(is_dangerous_command);
        let can_grant_interactive_lease =
            is_interactive_tool && session_id.is_some() && !dangerous_input && !catastrophic;

        // Time-limited single-session interactive input lease (ALL environments including PROD/UNKNOWN).
        // Still respects host protection modes and prod_access=deny/readonly (enforced before entry),
        // and drops back to interactive approval on dangerous or catastrophic input.
        if can_grant_interactive_lease && let Some(ref sid) = session_id {
            let now = now_unix_ms();
            let mut leases = self.interactive_session_leases.lock().unwrap();
            let key = (client_id.to_string(), sid.clone());
            if let Some(lease) = leases.get(&key) {
                if lease.active(now, ssh_epoch)
                    && lease.grant.target_environment == target_environment
                {
                    call_ctx.audit.approval_outcome = Some("interactive_lease".into());
                    return Ok(());
                }
                leases.remove(&key);
            }
        }

        let allow_trust_client =
            !is_prod && !is_unknown && !has_forced_approve && !dangerous && !catastrophic;
        let expected_prefix = suggested_prefix.clone();
        let lease_target_label = target_label.clone();
        let lease_target_env = target_environment.clone();

        // Decouple execution concurrency from approval queue (P2-3): release execution slot while
        // waiting on human approval so pending approvals NEVER starve concurrent read-only tools!
        drop(call_ctx.exec_permit.take());

        let decision = match self
            .request_ui_approval(
                McpApprovalKind::ToolConfirm {
                    client_id: client_id.to_string(),
                    client_name: client_name.to_string(),
                    tool: tool.to_string(),
                    exec_mode: (tool == "run_command").then(|| {
                        args.get("execMode")
                            .and_then(|v| v.as_str())
                            .unwrap_or("pty")
                            .to_owned()
                    }),
                    target_label,
                    session_id: session_id.clone(),
                    summary,
                    dangerous,
                    has_metacharacters: has_meta,
                    can_allow_session_prefix: can_allow_prefix,
                    suggested_prefix,
                    is_prod_target: is_prod,
                    target_environment,
                    affected_hosts,
                    allow_trust_client,
                    can_grant_interactive_lease,
                },
                call_ctx.approval_timeout_secs,
                Some(call_ctx.rpc_deadline),
            )
            .await
        {
            Ok(d) => {
                call_ctx.audit.approval_outcome = Some("approved".into());
                d
            }
            Err((code, msg)) => {
                call_ctx.audit.approval_outcome = Some(
                    match code {
                        "APPROVAL_TIMEOUT" | "RPC_BUDGET_EXCEEDED" => "timed_out",
                        "SESSION_CLOSED" => "cancelled",
                        _ => "denied",
                    }
                    .into(),
                );
                return Err((code, msg));
            }
        };

        // Re-acquire execution slot bounded by remaining RPC budget before post-approval execution
        call_ctx.exec_permit = Some(self.acquire_exec_permit(call_ctx.rpc_deadline).await?);

        // Mandatory post-approval per-target re-check (prevents TOCTOU drift while user was deciding)
        recheck_policy_after_approval(
            &self.store,
            &self.sessions,
            &self.sftp,
            client_id,
            required_scopes,
            tool,
            args,
            resolved,
        )?;

        if let Some(sid) = session_id.as_deref()
            && ssh_epoch != self.sessions.get_ssh_conn_epoch(sid)
        {
            return Err((
                "POLICY_CHANGED_DURING_APPROVAL",
                "SSH connection changed during approval; request fresh confirmation".into(),
            ));
        }

        // Explicitly granted time-limited single-session interactive input lease (ALL environments).
        if can_grant_interactive_lease
            && let (Some(sid), Some(raw_secs)) =
                (&session_id, decision.grant_interactive_lease_secs)
            && raw_secs > 0
        {
            let secs = raw_secs.clamp(60, 3600);
            let now = now_unix_ms();
            self.interactive_session_leases.lock().unwrap().insert(
                (client_id.to_string(), sid.clone()),
                BoundInteractiveLease {
                    ssh_epoch,
                    grant: InteractiveSessionLease {
                        client_id: client_id.to_string(),
                        client_name: client_name.to_string(),
                        session_id: sid.clone(),
                        session_label: lease_target_label,
                        target_environment: lease_target_env,
                        granted_at_ms: now,
                        expires_at_ms: now.saturating_add(secs.saturating_mul(1000)),
                    },
                },
            );
        }

        // PROD / forced-Approve approvals strictly ignore `trust_client_for_run` and `allow_session_prefix`!
        if allow_trust_client
            && decision.trust_client_for_run
            && !catastrophic
            && !is_prod
            && !has_forced_approve
        {
            self.trusted_clients
                .lock()
                .unwrap()
                .insert(client_id.to_string());
        }

        if can_allow_prefix
            && !is_prod
            && !is_unknown
            && !has_forced_approve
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;
    use crate::pf::PortForwardManager;
    use crate::session::SessionManager;
    use crate::sftp::SftpManager;
    use crate::store::Store;

    fn make_test_runtime() -> (Arc<McpRuntime>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("flip-mcp-appr-test-{}", new_uuid_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(
            Store::open(
                &FlipPaths::from_data_dir(dir.clone()),
                Arc::new(InMemoryKeychain::default()),
            )
            .unwrap(),
        );
        let sessions = Arc::new(SessionManager::new());
        let sftp = Arc::new(SftpManager::new());
        let pf = Arc::new(PortForwardManager::new());
        let rt = McpRuntime::new(store, dir.clone(), sessions, sftp, pf);
        (rt, dir)
    }

    fn sample_tool_confirm() -> McpApprovalKind {
        McpApprovalKind::ToolConfirm {
            client_id: "client-1".into(),
            client_name: "codex".into(),
            tool: "run_command".into(),
            exec_mode: Some("pty".into()),
            target_label: "prod-01".into(),
            session_id: Some("sess-1".into()),
            summary: "systemctl reload nginx".into(),
            dangerous: false,
            has_metacharacters: false,
            can_allow_session_prefix: false,
            suggested_prefix: None,
            is_prod_target: true,
            target_environment: Some("prod".into()),
            affected_hosts: vec!["prod-01 [PROD]".into()],
            allow_trust_client: false,
            can_grant_interactive_lease: false,
        }
    }

    #[tokio::test]
    async fn approval_timeout_emits_resolved_event_and_rejects_late_response() {
        let (rt, dir) = make_test_runtime();
        let mut rx_req = rt.subscribe_approvals();
        let mut rx_res = rt.subscribe_approval_resolutions();

        let before_ms = now_unix_ms();
        let rt_c = Arc::clone(&rt);
        let waiter = tokio::spawn(async move {
            rt_c.request_ui_approval(sample_tool_confirm(), 1, None)
                .await
        });

        let req = tokio::time::timeout(Duration::from_secs(2), rx_req.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req.timeout_secs, 1);
        assert!(req.expires_at_ms >= before_ms + 900);

        let resolved = tokio::time::timeout(Duration::from_secs(3), rx_res.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resolved.request_id, req.request_id);
        assert_eq!(resolved.reason, McpApprovalResolutionReason::TimedOut);

        let err = waiter.await.unwrap().unwrap_err();
        assert_eq!(err.0, "APPROVAL_TIMEOUT");

        // Late click after expiry MUST return false so UI notifies user
        let accepted = rt.respond_approval(
            &req.request_id,
            McpApprovalDecision {
                approved: true,
                ..Default::default()
            },
        );
        assert!(!accepted);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn approval_stop_cancel_and_respond_emit_exact_resolution_reasons() {
        let (rt, dir) = make_test_runtime();
        let mut rx_req = rt.subscribe_approvals();
        let mut rx_res = rt.subscribe_approval_resolutions();

        // 1. Normal response emits `Responded` and rejects duplicate clicks
        let rt_c = Arc::clone(&rt);
        let w1 = tokio::spawn(async move {
            rt_c.request_ui_approval(sample_tool_confirm(), 30, None)
                .await
        });
        let req1 = rx_req.recv().await.unwrap();
        assert!(rt.respond_approval(
            &req1.request_id,
            McpApprovalDecision {
                approved: true,
                ..Default::default()
            },
        ));
        assert!(!rt.respond_approval(
            &req1.request_id,
            McpApprovalDecision {
                approved: true,
                ..Default::default()
            },
        ));
        let ev1 = rx_res.recv().await.unwrap();
        assert_eq!(ev1.request_id, req1.request_id);
        assert_eq!(ev1.reason, McpApprovalResolutionReason::Responded);
        assert!(w1.await.unwrap().is_ok());

        // 2. Stopping MCP control server emits `ServerStopped` and fails waiter
        let rt_c = Arc::clone(&rt);
        let w2 = tokio::spawn(async move {
            rt_c.request_ui_approval(sample_tool_confirm(), 30, None)
                .await
        });
        let req2 = rx_req.recv().await.unwrap();
        rt.stop_control_server();
        let ev2 = rx_res.recv().await.unwrap();
        assert_eq!(ev2.request_id, req2.request_id);
        assert_eq!(ev2.reason, McpApprovalResolutionReason::ServerStopped);
        assert!(w2.await.unwrap().is_err());
        assert!(!rt.respond_approval(
            &req2.request_id,
            McpApprovalDecision {
                approved: true,
                ..Default::default()
            },
        ));

        // 3. Dropping/aborting waiter task emits `Cancelled` via Drop guard
        let rt_c = Arc::clone(&rt);
        let w3 = tokio::spawn(async move {
            rt_c.request_ui_approval(sample_tool_confirm(), 30, None)
                .await
        });
        let req3 = rx_req.recv().await.unwrap();
        w3.abort();
        let _ = w3.await;
        let ev3 = tokio::time::timeout(Duration::from_secs(2), rx_res.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev3.request_id, req3.request_id);
        assert_eq!(ev3.reason, McpApprovalResolutionReason::Cancelled);
        assert!(!rt.respond_approval(
            &req3.request_id,
            McpApprovalDecision {
                approved: true,
                ..Default::default()
            },
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn approve_pending_batch_only_approves_explicit_eligible_normal_requests() {
        let (rt, dir) = make_test_runtime();
        let mut rx_req = rt.subscribe_approvals();
        let mut rx_res = rt.subscribe_approval_resolutions();

        let make_normal = |cmd: &str| McpApprovalKind::ToolConfirm {
            client_id: "client-1".into(),
            client_name: "codex".into(),
            tool: "run_command".into(),
            exec_mode: Some("pty".into()),
            target_label: "dev-01".into(),
            session_id: Some("sess-1".into()),
            summary: cmd.into(),
            dangerous: false,
            has_metacharacters: false,
            can_allow_session_prefix: true,
            suggested_prefix: Some("echo".into()),
            is_prod_target: false,
            target_environment: Some("dev".into()),
            affected_hosts: vec!["dev-01 [DEV]".into()],
            allow_trust_client: true,
            can_grant_interactive_lease: false,
        };
        let make_dangerous = || McpApprovalKind::ToolConfirm {
            client_id: "client-1".into(),
            client_name: "codex".into(),
            tool: "run_command".into(),
            exec_mode: Some("pty".into()),
            target_label: "dev-01".into(),
            session_id: Some("sess-1".into()),
            summary: "sudo rm -rf /tmp/x".into(),
            dangerous: true,
            has_metacharacters: false,
            can_allow_session_prefix: false,
            suggested_prefix: None,
            is_prod_target: false,
            target_environment: Some("dev".into()),
            affected_hosts: vec!["dev-01 [DEV]".into()],
            allow_trust_client: false,
            can_grant_interactive_lease: false,
        };
        let make_client_auth = || McpApprovalKind::ClientAuthorize {
            caller: McpCallerIdentity {
                client_name: "new-agent".into(),
                client_version: "1.0.0".into(),
                transport: "stdio".into(),
                origin: None,
                executable_path: None,
                ancestor_chain: vec![],
                fingerprint: "fp-1".into(),
            },
            requested_tool: "list_hosts".into(),
            required_scope: "hosts:read".into(),
            suggested_scopes: vec!["hosts:read".into()],
        };

        let rt1 = Arc::clone(&rt);
        let w_n1 = tokio::spawn(async move {
            rt1.request_ui_approval(make_normal("echo one"), 30, None)
                .await
        });
        let rt2 = Arc::clone(&rt);
        let w_n2 = tokio::spawn(async move {
            rt2.request_ui_approval(make_normal("echo two"), 30, None)
                .await
        });
        let rt3 = Arc::clone(&rt);
        let w_unrequested = tokio::spawn(async move {
            rt3.request_ui_approval(make_normal("echo three"), 30, None)
                .await
        });
        let rt4 = Arc::clone(&rt);
        let w_prod = tokio::spawn(async move {
            rt4.request_ui_approval(sample_tool_confirm(), 30, None)
                .await
        });
        let rt5 = Arc::clone(&rt);
        let w_danger =
            tokio::spawn(async move { rt5.request_ui_approval(make_dangerous(), 30, None).await });
        let rt6 = Arc::clone(&rt);
        let w_auth =
            tokio::spawn(
                async move { rt6.request_ui_approval(make_client_auth(), 30, None).await },
            );

        let mut reqs = Vec::new();
        for _ in 0..6 {
            reqs.push(
                tokio::time::timeout(Duration::from_secs(2), rx_req.recv())
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        let find_id = |pred: &dyn Fn(&McpApprovalKind) -> bool| {
            reqs.iter()
                .find(|r| pred(&r.detail))
                .unwrap()
                .request_id
                .clone()
        };
        let id_n1 = find_id(
            &|d| matches!(d, McpApprovalKind::ToolConfirm { summary, .. } if summary == "echo one"),
        );
        let id_n2 = find_id(
            &|d| matches!(d, McpApprovalKind::ToolConfirm { summary, .. } if summary == "echo two"),
        );
        let id_unreq = find_id(
            &|d| matches!(d, McpApprovalKind::ToolConfirm { summary, .. } if summary == "echo three"),
        );
        let id_prod = find_id(&|d| {
            matches!(
                d,
                McpApprovalKind::ToolConfirm {
                    is_prod_target: true,
                    ..
                }
            )
        });
        let id_danger = find_id(&|d| {
            matches!(
                d,
                McpApprovalKind::ToolConfirm {
                    dangerous: true,
                    ..
                }
            )
        });
        let id_auth = find_id(&|d| matches!(d, McpApprovalKind::ClientAuthorize { .. }));

        // Attempt to batch-approve two normal items (with duplicate), plus PROD, dangerous, clientAuth, and missing ID.
        // Leave `id_unreq` out of the request list to prove no unrequested items get approved.
        let res = rt.approve_pending_batch(&[
            id_n1.clone(),
            id_n1.clone(),
            id_n2.clone(),
            id_prod.clone(),
            id_danger.clone(),
            id_auth.clone(),
            "missing-id".into(),
        ]);
        assert_eq!(res.approved_count, 2);
        assert!(res.approved_ids.contains(&id_n1));
        assert!(res.approved_ids.contains(&id_n2));
        assert!(res.skipped_ids.contains(&id_prod));
        assert!(res.skipped_ids.contains(&id_danger));
        assert!(res.skipped_ids.contains(&id_auth));
        assert!(res.skipped_ids.contains(&"missing-id".to_string()));

        // Verify the two approved waiters got approved=true without trust/prefix flags
        let d1 = w_n1.await.unwrap().unwrap();
        let d2 = w_n2.await.unwrap().unwrap();
        assert!(d1.approved && !d1.trust_client_for_run && d1.allow_session_prefix.is_none());
        assert!(d2.approved && !d2.trust_client_for_run && d2.allow_session_prefix.is_none());

        // Verify resolution events fired for both
        let mut resolved_ids = Vec::new();
        for _ in 0..2 {
            let ev = tokio::time::timeout(Duration::from_secs(2), rx_res.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ev.reason, McpApprovalResolutionReason::Responded);
            resolved_ids.push(ev.request_id);
        }
        assert!(resolved_ids.contains(&id_n1));
        assert!(resolved_ids.contains(&id_n2));

        // Unrequested normal + PROD + dangerous + client auth must still be pending!
        let remaining = rt.list_pending_approvals();
        let rem_ids: Vec<&str> = remaining
            .items
            .iter()
            .map(|r| r.request_id.as_str())
            .collect();
        assert_eq!(rem_ids.len(), 4);
        assert!(rem_ids.contains(&id_unreq.as_str()));
        assert!(rem_ids.contains(&id_prod.as_str()));
        assert!(rem_ids.contains(&id_danger.as_str()));
        assert!(rem_ids.contains(&id_auth.as_str()));

        // Cleanup remaining waiters
        assert_eq!(rt.deny_all_pending_approvals(), 4);
        assert!(w_unrequested.await.unwrap().is_err());
        assert!(w_prod.await.unwrap().is_err());
        assert!(w_danger.await.unwrap().is_err());
        assert!(w_auth.await.unwrap().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn interactive_lease_tracks_connection_even_if_session_id_survives_reconnect() {
        let (rt, dir) = make_test_runtime();
        let now = now_unix_ms();
        let lease = BoundInteractiveLease {
            ssh_epoch: Some(12),
            grant: InteractiveSessionLease {
                client_id: "client".into(),
                client_name: "codex".into(),
                session_id: "ssh".into(),
                session_label: "prod-01".into(),
                target_environment: Some("prod".into()),
                granted_at_ms: now,
                expires_at_ms: now + 300_000,
            },
        };
        assert!(lease.active(now, Some(12)));
        assert!(!lease.active(now, Some(13)));
        assert!(!lease.active(now, None));
        assert!(!lease.active(now + 300_000, Some(12)));
        rt.interactive_session_leases
            .lock()
            .unwrap()
            .insert(("client".into(), "ssh".into()), lease);
        assert!(rt.list_interactive_leases().is_empty());
        assert!(!rt.revoke_interactive_lease("client", "ssh"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn interactive_session_lease_works_on_prod_skips_dangerous_and_revokes() {
        use crate::cluster::ConnectionIdentitySnapshot;
        use crate::mcp::policy::{ResolvedMcpTarget, TargetRiskEnv};
        use crate::store::entities::{
            HostEnvironment, HostInput, HostProtectionMode, SshConfigData,
        };

        let (rt, dir) = make_test_runtime();
        let mut rx_req = rt.subscribe_approvals();

        let client = rt
            .store
            .upsert_mcp_client("codex", "fp-lease-test", &["sessions:exec".into()])
            .unwrap();
        let cid = client.id.clone();
        let prod_host = rt
            .store
            .save_host(&HostInput {
                id: None,
                label: "prod-01".into(),
                group_id: None,
                address: "10.0.2.10".into(),
                port: 22,
                environment: Some(HostEnvironment::Prod),
                protection_mode: Some(HostProtectionMode::Standard),
                ip_version: None,
                os_name: None,
                is_favorite: false,
                notes: None,
                owner: None,
                purpose: None,
                ssh_config: SshConfigData::default(),
                password: None,
                clear_password: false,
                proxy_password: None,
                clear_proxy_password: false,
                tags: vec![],
            })
            .unwrap();
        let conn_hash = ConnectionIdentitySnapshot::for_host(&rt.store, &prod_host.id)
            .unwrap()
            .identity_hash;

        let prod_resolved = ResolvedMcpTargets {
            targets: vec![ResolvedMcpTarget {
                host_id: Some(prod_host.id.clone()),
                session_id: None,
                sftp_id: None,
                rule_id: None,
                log_id: None,
                display_label: "prod-01".into(),
                env: TargetRiskEnv::Prod,
                protection: HostProtectionMode::Standard,
                is_local: false,
                forced_policy: None,
                connection_identity_hash: Some(conn_hash),
            }],
            host_records: vec![prod_host],
            group_path_map: HashMap::new(),
            group_arg: None,
            total_matched: 1,
            explicit_session_ids: vec![],
            resolved_pf_rule: None,
        };

        let make_ctx = || ToolCallContext {
            rpc_deadline: Instant::now() + Duration::from_secs(30),
            approval_timeout_secs: 30,
            exec_permit: None,
            audit: ToolAuditMetadata::default(),
        };

        // 1. First PROD send_and_expect requires UI approval and exposes `can_grant_interactive_lease=true`
        //    while keeping `allow_trust_client=false` and `can_allow_session_prefix=false`.
        let rt1 = Arc::clone(&rt);
        let prod1 = prod_resolved.clone();
        let cid1 = cid.clone();
        let w1 = tokio::spawn(async move {
            let mut ctx = make_ctx();
            let res = rt1
                .confirm_write_op(
                    &cid1,
                    "codex",
                    &["sessions:exec"],
                    "send_and_expect",
                    &serde_json::json!({ "sessionId": "sess-prod-1", "data": "mysql\r" }),
                    &prod1,
                    "prod-01".into(),
                    Some("sess-prod-1".into()),
                    "mysql".into(),
                    Some("mysql\r"),
                    &mut ctx,
                )
                .await;
            (res, ctx.audit.approval_outcome)
        });
        let req1 = tokio::time::timeout(Duration::from_secs(2), rx_req.recv())
            .await
            .unwrap()
            .unwrap();
        match &req1.detail {
            McpApprovalKind::ToolConfirm {
                is_prod_target,
                allow_trust_client,
                can_allow_session_prefix,
                can_grant_interactive_lease,
                ..
            } => {
                assert!(*is_prod_target);
                assert!(!*allow_trust_client);
                assert!(!*can_allow_session_prefix);
                assert!(*can_grant_interactive_lease);
            }
            _ => panic!("expected ToolConfirm"),
        }
        assert!(rt.respond_approval(
            &req1.request_id,
            McpApprovalDecision {
                approved: true,
                grant_interactive_lease_secs: Some(600),
                ..Default::default()
            },
        ));
        let (r1, o1) = w1.await.unwrap();
        assert!(r1.is_ok(), "unexpected error: {r1:?}");
        assert_eq!(o1.as_deref(), Some("approved"));
        assert_eq!(rt.list_interactive_leases().len(), 1);
        assert_eq!(
            rt.list_interactive_leases()[0]
                .target_environment
                .as_deref(),
            Some("prod")
        );

        // 2. Follow-up safe interactive input on the SAME PROD session bypasses prompt via lease.
        let mut ctx2 = make_ctx();
        let r2 = rt
            .confirm_write_op(
                &cid,
                "codex",
                &["sessions:exec"],
                "send_input",
                &serde_json::json!({ "sessionId": "sess-prod-1", "data": "y\n" }),
                &prod_resolved,
                "prod-01".into(),
                Some("sess-prod-1".into()),
                "y".into(),
                Some("y\n"),
                &mut ctx2,
            )
            .await;
        assert!(r2.is_ok());
        assert_eq!(
            ctx2.audit.approval_outcome.as_deref(),
            Some("interactive_lease")
        );

        // 3. Dangerous input on the leased PROD session still drops back to UI approval!
        let rt3 = Arc::clone(&rt);
        let prod3 = prod_resolved.clone();
        let cid3 = cid.clone();
        let w3 = tokio::spawn(async move {
            let mut ctx = make_ctx();
            rt3.confirm_write_op(
                &cid3,
                "codex",
                &["sessions:exec"],
                "send_input",
                &serde_json::json!({ "sessionId": "sess-prod-1", "data": "sudo rm -rf /tmp/x\r" }),
                &prod3,
                "prod-01".into(),
                Some("sess-prod-1".into()),
                "sudo rm -rf /tmp/x".into(),
                Some("sudo rm -rf /tmp/x\r"),
                &mut ctx,
            )
            .await
        });
        let req3 = tokio::time::timeout(Duration::from_secs(2), rx_req.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(rt.respond_approval(
            &req3.request_id,
            McpApprovalDecision {
                approved: false,
                ..Default::default()
            },
        ));
        assert!(w3.await.unwrap().is_err());

        // 4. Revoking the lease restores prompting on subsequent safe input.
        assert!(rt.revoke_interactive_lease(&cid, "sess-prod-1"));
        assert!(rt.list_interactive_leases().is_empty());

        // Both an environment escalation and a disconnected SSH lease on the
        // same PROD session id must prompt again and evict the stale grant.
        for (env, ssh_epoch) in [("dev", None), ("prod", Some(17))] {
            let now = now_unix_ms();
            rt.interactive_session_leases.lock().unwrap().insert(
                (cid.clone(), "sess-prod-1".into()),
                BoundInteractiveLease {
                    ssh_epoch,
                    grant: InteractiveSessionLease {
                        client_id: cid.clone(),
                        client_name: "codex".into(),
                        session_id: "sess-prod-1".into(),
                        session_label: "prod-01".into(),
                        target_environment: Some(env.into()),
                        granted_at_ms: now,
                        expires_at_ms: now + 600_000,
                    },
                },
            );
            let rt_esc = Arc::clone(&rt);
            let prod_esc = prod_resolved.clone();
            let cid_esc = cid.clone();
            let w_esc = tokio::spawn(async move {
                let mut ctx = make_ctx();
                rt_esc
                    .confirm_write_op(
                        &cid_esc,
                        "codex",
                        &["sessions:exec"],
                        "send_input",
                        &serde_json::json!({ "sessionId": "sess-prod-1", "data": "y\n" }),
                        &prod_esc,
                        "prod-01".into(),
                        Some("sess-prod-1".into()),
                        "y".into(),
                        Some("y\n"),
                        &mut ctx,
                    )
                    .await
            });
            let req_esc = tokio::time::timeout(Duration::from_secs(2), rx_req.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(rt.respond_approval(
                &req_esc.request_id,
                McpApprovalDecision {
                    approved: false,
                    ..Default::default()
                },
            ));
            assert!(w_esc.await.unwrap().is_err());
            assert!(rt.list_interactive_leases().is_empty());
        }

        // 5. Verify send_and_expect audit redaction never leaks `data`.
        let summary = summarize_tool_params_allowlist(
            "send_and_expect",
            &serde_json::json!({
                "sessionId": "sess-prod-1",
                "data": "SUPER_SECRET_PASSWORD_123\r",
                "until": "pattern",
                "pattern": "mysql>"
            }),
        );
        assert!(!summary.contains("SUPER_SECRET_PASSWORD_123"));
        assert!(summary.contains("\"hasPattern\":true"));

        // 6. Verify secret prompt detection helper accuracy.
        assert!(crate::session::detect_secret_input_prompt(
            "[sudo] password for alice:"
        ));
        assert!(crate::session::detect_secret_input_prompt(
            "Enter passphrase for key '/Users/a/.ssh/id_ed25519':"
        ));
        assert!(crate::session::detect_secret_input_prompt(
            "Verification code:"
        ));
        assert!(crate::session::detect_secret_input_prompt("OTP:"));
        assert!(!crate::session::detect_secret_input_prompt(
            "INFO password rotated successfully"
        ));
        assert!(!crate::session::detect_secret_input_prompt("spin:"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wait_for_session_pattern_and_incremental_read_work() {
        let mgr = SessionManager::new();
        let info = mgr
            .create_local_session(crate::pty::LocalPtyOptions {
                shell: Some("/bin/sh".into()),
                cwd: None,
                cols: 80,
                rows: 24,
                enable_shell_integration: false,
                ..Default::default()
            })
            .unwrap();
        let sid = info.session_id.clone();

        // Capture offset before sending interactive prompt sequence
        let base_off = mgr.session_output_offset(&sid).unwrap();
        mgr.send_input(&sid, b"printf 'STEP1_%s>\\n' READY\n".to_vec())
            .unwrap();

        let outcome = mgr
            .wait_for_session_with_options(
                &sid,
                crate::session::WaitForSessionCondition::Pattern,
                500,
                Instant::now() + Duration::from_secs(5),
                4096,
                crate::session::WaitForSessionOptions {
                    since_offset: Some(base_off),
                    pattern: Some(r"STEP1_READY>".into()),
                    strip_ansi: true,
                },
            )
            .await
            .unwrap();
        assert!(outcome.satisfied);
        assert!(outcome.matched_pattern);
        assert_eq!(outcome.reason, "pattern_matched");
        assert!(outcome.tail_output.contains("STEP1_READY>"));
        assert!(outcome.next_offset > base_off);

        // Follow-up incremental read returns only new output after `outcome.next_offset`
        mgr.send_input(&sid, b"printf 'STEP2_%s\\n' DONE\n".to_vec())
            .unwrap();
        let outcome2 = mgr
            .wait_for_session_with_options(
                &sid,
                crate::session::WaitForSessionCondition::Pattern,
                500,
                Instant::now() + Duration::from_secs(5),
                4096,
                crate::session::WaitForSessionOptions {
                    since_offset: Some(outcome.next_offset),
                    pattern: Some(r"STEP2_DONE".into()),
                    strip_ansi: true,
                },
            )
            .await
            .unwrap();
        assert!(outcome2.satisfied);
        assert!(outcome2.tail_output.contains("STEP2_DONE"));
        assert!(!outcome2.tail_output.contains("STEP1_READY>"));

        // Invalid regex is rejected cleanly with InvalidArgument
        let bad = mgr
            .wait_for_session_with_options(
                &sid,
                crate::session::WaitForSessionCondition::Pattern,
                500,
                Instant::now() + Duration::from_secs(2),
                4096,
                crate::session::WaitForSessionOptions {
                    since_offset: Some(outcome2.next_offset),
                    pattern: Some("[unclosed".into()),
                    strip_ansi: true,
                },
            )
            .await;
        assert!(matches!(
            bad,
            Err(crate::error::FlipError::InvalidArgument(_))
        ));

        let _ = mgr.close_session(&sid);
    }

    #[tokio::test]
    async fn client_host_and_group_auto_approve_allowlist_skips_all_command_prompts() {
        use crate::cluster::ConnectionIdentitySnapshot;
        use crate::mcp::policy::{ResolvedMcpTarget, TargetRiskEnv};
        use crate::store::entities::{
            GroupInput, HostEnvironment, HostInput, HostProtectionMode, SshConfigData,
        };

        let (rt, dir) = make_test_runtime();
        let mut rx_req = rt.subscribe_approvals();

        let parent_group = rt
            .store
            .save_group(&GroupInput {
                id: None,
                label: "infra".into(),
                parent_group_id: None,
                environment: None,
                protection_mode: None,
                ssh_config: SshConfigData::default(),
                password: None,
                clear_password: false,
                proxy_password: None,
                clear_proxy_password: false,
            })
            .unwrap();
        let child_group = rt
            .store
            .save_group(&GroupInput {
                id: None,
                label: "prod-web".into(),
                parent_group_id: Some(parent_group.id.clone()),
                environment: Some(HostEnvironment::Prod),
                protection_mode: Some(HostProtectionMode::Standard),
                ssh_config: SshConfigData::default(),
                password: None,
                clear_password: false,
                proxy_password: None,
                clear_proxy_password: false,
            })
            .unwrap();

        let mk_host = |label: &str, addr: &str, group_id: Option<String>, env: HostEnvironment| {
            rt.store
                .save_host(&HostInput {
                    id: None,
                    label: label.into(),
                    group_id,
                    address: addr.into(),
                    port: 22,
                    environment: Some(env),
                    protection_mode: Some(HostProtectionMode::Standard),
                    ip_version: None,
                    os_name: None,
                    is_favorite: false,
                    notes: None,
                    owner: None,
                    purpose: None,
                    ssh_config: SshConfigData::default(),
                    password: None,
                    clear_password: false,
                    proxy_password: None,
                    clear_proxy_password: false,
                    tags: vec![],
                })
                .unwrap()
        };

        let h_prod_direct = mk_host("prod-direct", "10.0.9.1", None, HostEnvironment::Prod);
        let h_prod_child = mk_host(
            "prod-sub",
            "10.0.9.2",
            Some(child_group.id.clone()),
            HostEnvironment::Prod,
        );
        let h_other = mk_host("other-dev", "10.0.9.3", None, HostEnvironment::Dev);

        let c1 = rt
            .store
            .upsert_mcp_client("codex", "fp-allow-1", &["sessions:exec".into()])
            .unwrap();
        let c2 = rt
            .store
            .upsert_mcp_client("claude", "fp-allow-2", &["sessions:exec".into()])
            .unwrap();

        rt.store
            .patch_mcp_client_policy(
                &c1.id,
                crate::mcp::store::McpClientPolicyPatch {
                    auto_approve_host_ids: Some(vec![h_prod_direct.id.clone()]),
                    auto_approve_group_ids: Some(vec![parent_group.id.clone()]),
                    ..Default::default()
                },
            )
            .unwrap();

        let mk_resolved = |hosts: Vec<crate::store::entities::HostRecord>| {
            let targets = hosts
                .iter()
                .map(|h| {
                    let hash = ConnectionIdentitySnapshot::for_host(&rt.store, &h.id)
                        .unwrap()
                        .identity_hash;
                    ResolvedMcpTarget {
                        host_id: Some(h.id.clone()),
                        session_id: None,
                        sftp_id: None,
                        rule_id: None,
                        log_id: None,
                        display_label: h.label.clone(),
                        env: TargetRiskEnv::from_host_env(h.effective_environment),
                        protection: h.effective_protection_mode,
                        is_local: false,
                        forced_policy: None,
                        connection_identity_hash: Some(hash),
                    }
                })
                .collect();
            let total = hosts.len();
            ResolvedMcpTargets {
                targets,
                host_records: hosts,
                group_path_map: HashMap::new(),
                group_arg: None,
                total_matched: total,
                explicit_session_ids: vec![],
                resolved_pf_rule: None,
            }
        };
        let mk_ctx = || ToolCallContext {
            rpc_deadline: Instant::now() + Duration::from_secs(30),
            approval_timeout_secs: 30,
            exec_permit: None,
            audit: ToolAuditMetadata::default(),
        };

        // 1. Direct allowlisted PROD host skips approval for routine commands...
        let mut ctx1 = mk_ctx();
        let r1 = rt
            .confirm_write_op(
                &c1.id,
                "codex",
                &["sessions:exec"],
                "run_command",
                &serde_json::json!({ "command": "nginx -s reload" }),
                &mk_resolved(vec![h_prod_direct.clone()]),
                "prod-direct".into(),
                Some("s1".into()),
                "nginx -s reload".into(),
                Some("nginx -s reload"),
                &mut ctx1,
            )
            .await;
        assert!(r1.is_ok());
        assert_eq!(
            ctx1.audit.approval_outcome.as_deref(),
            Some("host_allowlist")
        );

        // 1b. ...but NEVER bypasses catastrophic commands even on an allowlisted PROD host!
        let rt_cat = Arc::clone(&rt);
        let c1_cat_id = c1.id.clone();
        let res_cat = mk_resolved(vec![h_prod_direct.clone()]);
        let w_cat = tokio::spawn(async move {
            let mut ctx = mk_ctx();
            let res = rt_cat
                .confirm_write_op(
                    &c1_cat_id,
                    "codex",
                    &["sessions:exec"],
                    "run_command",
                    &serde_json::json!({ "command": "rm -rf /tmp/test" }),
                    &res_cat,
                    "prod-direct".into(),
                    Some("s1".into()),
                    "rm -rf /tmp/test".into(),
                    Some("rm -rf /tmp/test"),
                    &mut ctx,
                )
                .await;
            (res, ctx.audit.approval_outcome)
        });
        let req_cat = tokio::time::timeout(Duration::from_secs(2), rx_req.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req_cat.priority, McpApprovalPriority::High);
        assert!(rt.respond_approval(
            &req_cat.request_id,
            McpApprovalDecision {
                approved: false,
                granted_scopes: vec![],
                granted_policy: None,
                allow_session_prefix: None,
                trust_client_for_run: false,
                grant_interactive_lease_secs: None,
            },
        ));
        let (r_cat, cat_outcome) = w_cat.await.unwrap();
        assert!(r_cat.is_err());
        assert_eq!(cat_outcome.as_deref(), Some("denied"));

        // 2. Host inside a nested child group of an allowlisted parent group also skips approval for non-catastrophic input!
        let mut ctx2 = mk_ctx();
        let r2 = rt
            .confirm_write_op(
                &c1.id,
                "codex",
                &["sessions:exec"],
                "send_input",
                &serde_json::json!({ "data": "systemctl status nginx\r" }),
                &mk_resolved(vec![h_prod_child.clone()]),
                "prod-sub".into(),
                Some("s2".into()),
                "systemctl status nginx".into(),
                Some("systemctl status nginx\r"),
                &mut ctx2,
            )
            .await;
        assert!(r2.is_ok());
        assert_eq!(
            ctx2.audit.approval_outcome.as_deref(),
            Some("host_allowlist")
        );

        // 3. Another client (c2) is NOT covered by c1's allowlist -> still prompts!
        let rt_c2 = Arc::clone(&rt);
        let c2_id = c2.id.clone();
        let res_c2 = mk_resolved(vec![h_prod_direct.clone()]);
        let w_c2 = tokio::spawn(async move {
            let mut ctx = mk_ctx();
            rt_c2
                .confirm_write_op(
                    &c2_id,
                    "claude",
                    &["sessions:exec"],
                    "run_command",
                    &serde_json::json!({ "command": "ls" }),
                    &res_c2,
                    "prod-direct".into(),
                    Some("s1".into()),
                    "ls".into(),
                    Some("ls"),
                    &mut ctx,
                )
                .await
        });
        let req_c2 = tokio::time::timeout(Duration::from_secs(2), rx_req.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(rt.respond_approval(
            &req_c2.request_id,
            McpApprovalDecision {
                approved: false,
                ..Default::default()
            }
        ));
        assert!(w_c2.await.unwrap().is_err());

        // 4. Mixed batch containing a non-allowlisted host MUST still prompt!
        let rt_mix = Arc::clone(&rt);
        let c1_id = c1.id.clone();
        let res_mix = mk_resolved(vec![h_prod_direct.clone(), h_other.clone()]);
        let w_mix = tokio::spawn(async move {
            let mut ctx = mk_ctx();
            rt_mix
                .confirm_write_op(
                    &c1_id,
                    "codex",
                    &["sessions:exec"],
                    "broadcast_command",
                    &serde_json::json!({ "command": "uptime" }),
                    &res_mix,
                    "mix".into(),
                    None,
                    "uptime".into(),
                    Some("uptime"),
                    &mut ctx,
                )
                .await
        });
        let req_mix = tokio::time::timeout(Duration::from_secs(2), rx_req.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(rt.respond_approval(
            &req_mix.request_id,
            McpApprovalDecision {
                approved: false,
                ..Default::default()
            }
        ));
        assert!(w_mix.await.unwrap().is_err());

        // 5. Removing the host from `auto_approve_host_ids` immediately restores prompting!
        rt.store
            .patch_mcp_client_policy(
                &c1.id,
                crate::mcp::store::McpClientPolicyPatch {
                    auto_approve_host_ids: Some(vec![]),
                    ..Default::default()
                },
            )
            .unwrap();
        let rt_rev = Arc::clone(&rt);
        let c1_id2 = c1.id.clone();
        let res_rev = mk_resolved(vec![h_prod_direct]);
        let w_rev = tokio::spawn(async move {
            let mut ctx = mk_ctx();
            rt_rev
                .confirm_write_op(
                    &c1_id2,
                    "codex",
                    &["sessions:exec"],
                    "run_command",
                    &serde_json::json!({ "command": "echo hi" }),
                    &res_rev,
                    "prod-direct".into(),
                    Some("s1".into()),
                    "echo hi".into(),
                    Some("echo hi"),
                    &mut ctx,
                )
                .await
        });
        let req_rev = tokio::time::timeout(Duration::from_secs(2), rx_req.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(rt.respond_approval(
            &req_rev.request_id,
            McpApprovalDecision {
                approved: false,
                ..Default::default()
            }
        ));
        assert!(w_rev.await.unwrap().is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn plan4_tmux_send_keys_requires_high_priority_approval_and_blocks_strict_readonly() {
        use crate::cluster::ConnectionIdentitySnapshot;
        use crate::mcp::policy::{
            McpPolicyDecision, ResolvedMcpTarget, TargetRiskEnv, evaluate_mcp_policy,
        };
        use crate::store::entities::{
            HostEnvironment, HostInput, HostProtectionMode, SshConfigData,
        };

        let (rt, dir) = make_test_runtime();
        let mut rx_req = rt.subscribe_approvals();

        let mk_host = |label: &str, addr: &str, prot: HostProtectionMode| {
            rt.store
                .save_host(&HostInput {
                    id: None,
                    label: label.into(),
                    group_id: None,
                    address: addr.into(),
                    port: 22,
                    environment: Some(HostEnvironment::Dev),
                    protection_mode: Some(prot),
                    ip_version: None,
                    os_name: None,
                    is_favorite: false,
                    notes: None,
                    owner: None,
                    purpose: None,
                    ssh_config: SshConfigData::default(),
                    password: None,
                    clear_password: false,
                    proxy_password: None,
                    clear_proxy_password: false,
                    tags: vec![],
                })
                .unwrap()
        };

        let h_allow = mk_host("dev-tmux", "10.0.2.10", HostProtectionMode::Standard);
        let h_ro = mk_host("ro-tmux", "10.0.2.11", HostProtectionMode::StrictReadonly);

        let client = rt
            .store
            .upsert_mcp_client(
                "codex-tmux",
                "fp-tmux-1",
                &["sessions:read".into(), "sessions:exec".into()],
            )
            .unwrap();
        // Put `h_allow` on the client's no-prompt host allowlist.
        rt.store
            .patch_mcp_client_policy(
                &client.id,
                crate::mcp::store::McpClientPolicyPatch {
                    auto_approve_host_ids: Some(vec![h_allow.id.clone()]),
                    ..Default::default()
                },
            )
            .unwrap();
        let fresh_client = rt.store.get_mcp_client_by_id(&client.id).unwrap().unwrap();

        let mk_resolved = |h: &crate::store::entities::HostRecord| {
            let hash = ConnectionIdentitySnapshot::for_host(&rt.store, &h.id)
                .unwrap()
                .identity_hash;
            ResolvedMcpTargets {
                targets: vec![ResolvedMcpTarget {
                    host_id: Some(h.id.clone()),
                    session_id: None,
                    sftp_id: None,
                    rule_id: None,
                    log_id: None,
                    display_label: h.label.clone(),
                    env: TargetRiskEnv::from_host_env(h.effective_environment),
                    protection: h.effective_protection_mode,
                    is_local: false,
                    forced_policy: None,
                    connection_identity_hash: Some(hash),
                }],
                host_records: vec![h.clone()],
                group_path_map: HashMap::new(),
                group_arg: None,
                total_matched: 1,
                explicit_session_ids: vec![],
                resolved_pf_rule: None,
            }
        };

        // 1. Catalog exposes the 3 tmux_* tools and run_command.execMode enum.
        let tools = rt.tool_catalog();
        let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
        assert!(names.contains(&"tmux_list_sessions"));
        assert!(names.contains(&"tmux_capture_pane"));
        assert!(names.contains(&"tmux_send_keys"));
        let run_cmd_schema = tools.iter().find(|t| t.name == "run_command").unwrap();
        let exec_modes = run_cmd_schema
            .input_schema
            .pointer("/properties/execMode/enum")
            .and_then(|v| v.as_array())
            .unwrap();
        assert_eq!(exec_modes.len(), 2);

        // 2. Policy denies `tmux_send_keys` on StrictReadonly host even in Dev.
        let ro_resolved = mk_resolved(&h_ro);
        let policy_res = evaluate_mcp_policy(
            &rt.store,
            &fresh_client,
            "tmux_send_keys",
            &serde_json::json!({ "hostId": h_ro.id, "target": "main:0.0", "keys": "echo hi" }),
            &ro_resolved,
        );
        assert!(matches!(policy_res, McpPolicyDecision::Deny { .. }));

        // 3. Even on an allowlisted Dev host, `tmux_send_keys` MUST NOT auto-approve and MUST
        //    prompt with High priority (`dangerous = true`, `allow_trust_client = false`).
        let allow_resolved = mk_resolved(&h_allow);
        let rt_c = Arc::clone(&rt);
        let client_id = client.id.clone();
        let w = tokio::spawn(async move {
            let mut ctx = ToolCallContext {
                rpc_deadline: Instant::now() + Duration::from_secs(30),
                approval_timeout_secs: 30,
                exec_permit: None,
                audit: ToolAuditMetadata::default(),
            };
            let res = rt_c
                .confirm_write_op(
                    &client_id,
                    "codex-tmux",
                    &["sessions:exec"],
                    "tmux_send_keys",
                    &serde_json::json!({ "hostId": h_allow.id, "target": "main:0.0", "keys": "echo hi" }),
                    &allow_resolved,
                    "dev-tmux".into(),
                    None,
                    "tmux send-keys -> main:0.0 (7 chars, enter=true)".into(),
                    None,
                    &mut ctx,
                )
                .await;
            (res, ctx.audit.approval_outcome)
        });
        let req = tokio::time::timeout(Duration::from_secs(2), rx_req.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req.priority, McpApprovalPriority::High);
        if let McpApprovalKind::ToolConfirm {
            dangerous,
            allow_trust_client,
            can_grant_interactive_lease,
            ..
        } = req.detail
        {
            assert!(dangerous);
            assert!(!allow_trust_client);
            assert!(!can_grant_interactive_lease);
        } else {
            panic!("expected ToolConfirm");
        }
        assert!(rt.respond_approval(
            &req.request_id,
            McpApprovalDecision {
                approved: false,
                ..Default::default()
            }
        ));
        let (res, outcome) = w.await.unwrap();
        assert!(res.is_err());
        assert_eq!(outcome.as_deref(), Some("denied"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
