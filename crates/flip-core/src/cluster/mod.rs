//! Unified cluster operations foundation (v0.4.0 M1+).
//!
//! Provides the canonical target-freezing, connection-identity snapshot, scoped task
//! authorization, per-host governance re-validation, strict result completeness verification,
//! and bounded in-memory task history shared across GUI Cluster Workbench and MCP cluster tools.

pub mod command;
pub mod custom_lens;
pub mod exec;
pub mod health;
pub mod patch;
pub mod runner;
pub mod structured;

use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{FlipError, FlipResult};
use crate::session::{SessionKind, SessionManager};
use crate::store::Store;
use crate::store::entities::{
    HostEnvironment, HostProtectionMode, HostRecord, ProxyConfig,
};

/// Maximum number of non-private cluster task reports retained in memory.
pub const MAX_CLUSTER_HISTORY_ENTRIES: usize = 20;
/// Maximum total estimated bytes retained across all in-memory cluster history entries (16 MiB).
pub const MAX_CLUSTER_HISTORY_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Maximum estimated bytes accepted for a single cluster task history entry (2 MiB).
pub const MAX_CLUSTER_SINGLE_TASK_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterExecMode {
    /// Prefer independent SSH `exec` channel; fall back to idle non-private PTY ONLY when `exec`
    /// is explicitly rejected before command start and strict idle-prompt checks pass.
    Auto,
    /// Strictly use independent SSH `exec` channel (zero PTY injection / zero terminal noise).
    ExecOnly,
    /// Execute inside an interactive PTY session using marker-wrapped capture.
    InteractivePty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterCallSource {
    McpBroadcastDefault,
    ExplicitSessionIds,
    GuiBuiltinPreset,
    GuiFreeformHostBatch,
    ClusterHealthCheck,
    LocalTerminal,
}

impl ClusterExecMode {
    /// Canonical default channel mode matrix (Rev.2 P1-4): preserves existing MCP PTY semantics.
    pub fn default_for_source(source: ClusterCallSource) -> Self {
        match source {
            ClusterCallSource::McpBroadcastDefault
            | ClusterCallSource::ExplicitSessionIds
            | ClusterCallSource::LocalTerminal => ClusterExecMode::InteractivePty,
            ClusterCallSource::GuiBuiltinPreset | ClusterCallSource::ClusterHealthCheck => {
                ClusterExecMode::ExecOnly
            }
            ClusterCallSource::GuiFreeformHostBatch => ClusterExecMode::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterStrategy {
    Parallel,
    Canary,
    Serial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterOperationKind {
    /// Rust built-in, hardcoded, zero-write read-only health probe.
    BuiltinHealthProbe,
    /// Arbitrary command execution (CLI / preset / user input).
    CommandExec,
    /// Multi-host SFTP configuration patch write.
    SftpPatch,
    /// Manual rollback of a previously applied SFTP patch.
    ManualRollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterHostStatus {
    Pending,
    Running,
    Succeeded,
    Failed,
    TimedOut,
    CompletedMissingExit,
    OutcomeUnknown,
    CancelledBeforeStart,
    CancelledOutcomeUnknown,
    SkippedByFailFast,
    NeedsManualAuth,
    ExecRejectedBeforeSend,
    BlockedByPolicy,
    ConnectFailed,
}

impl ClusterHostStatus {
    pub fn is_terminal(self) -> bool {
        !matches!(self, ClusterHostStatus::Pending | ClusterHostStatus::Running)
    }

    pub fn counts_as_succeeded(self) -> bool {
        matches!(self, ClusterHostStatus::Succeeded)
    }

    /// True if the host completed execution with a definitive exit code (regardless of 0 vs non-0),
    /// assuming output itself was not truncated.
    pub fn has_definitive_completion(self) -> bool {
        matches!(self, ClusterHostStatus::Succeeded | ClusterHostStatus::Failed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterChannelUsed {
    Exec,
    Pty,
    None,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterParseStatus {
    Parsed,
    FallbackRaw,
    SkippedIncomplete,
    #[default]
    NotApplicable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterConsensus {
    Identical,
    MajorityWithOutliers,
    Split,
    Single,
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClusterActor {
    HumanGui { owner_window: String },
    McpClient { client_id: String, client_name: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HopIdentity {
    pub host_id: String,
    pub address: String,
    pub port: u16,
}

/// Immutable snapshot of a target's effective connection identity captured when a cluster task or
/// approval is frozen (Rev.2.1 P1-3). Prevents silent target hijacking if a host's address, port,
/// proxy, jump chain, or session binding is edited while a long-running task or approval is pending.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionIdentitySnapshot {
    pub host_id: Option<String>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub identity_id: Option<String>,
    pub ssh_key_id: Option<String>,
    pub host_key_alias: Option<String>,
    pub strict_host_key_checking: bool,
    pub host_chain_id: Option<String>,
    pub chain_hops: Vec<HopIdentity>,
    pub proxy_type: Option<String>,
    pub proxy_host: Option<String>,
    pub proxy_port: Option<u16>,
    pub proxy_username: Option<String>,
    pub proxy_command: Option<String>,
    pub session_id: Option<String>,
    pub ssh_generation: Option<u64>,
    pub identity_hash: String,
}

impl ConnectionIdentitySnapshot {
    fn compute_hash(
        host_id: Option<&str>,
        address: Option<&str>,
        port: Option<u16>,
        username: Option<&str>,
        identity_id: Option<&str>,
        ssh_key_id: Option<&str>,
        host_key_alias: Option<&str>,
        strict_host_key_checking: bool,
        host_chain_id: Option<&str>,
        chain_hops: &[HopIdentity],
        proxy: Option<&ProxyConfig>,
        proxy_command: Option<&str>,
        session_id: Option<&str>,
        ssh_generation: Option<u64>,
    ) -> String {
        let mut h = Sha256::new();
        let mut feed = |k: &str, v: &str| {
            h.update(k.as_bytes());
            h.update(b"=");
            h.update(v.len().to_be_bytes());
            h.update(b":");
            h.update(v.as_bytes());
            h.update(b"\n");
        };
        feed("host_id", host_id.unwrap_or(""));
        feed("address", address.unwrap_or(""));
        feed("port", &port.map(|p| p.to_string()).unwrap_or_default());
        feed("username", username.unwrap_or(""));
        feed("identity_id", identity_id.unwrap_or(""));
        feed("ssh_key_id", ssh_key_id.unwrap_or(""));
        feed("host_key_alias", host_key_alias.unwrap_or(""));
        feed(
            "strict_host_key_checking",
            if strict_host_key_checking { "1" } else { "0" },
        );
        feed("host_chain_id", host_chain_id.unwrap_or(""));
        for hop in chain_hops {
            feed(
                "hop",
                &format!("{}|{}:{}", hop.host_id, hop.address, hop.port),
            );
        }
        if let Some(p) = proxy {
            let ptype = serde_json::to_string(&p.proxy_type).unwrap_or_default();
            feed(
                "proxy",
                &format!(
                    "{ptype}|{}:{}|{}",
                    p.host,
                    p.port,
                    p.username.as_deref().unwrap_or("")
                ),
            );
        } else {
            feed("proxy", "");
        }
        feed("proxy_command", proxy_command.unwrap_or(""));
        feed("session_id", session_id.unwrap_or(""));
        feed(
            "ssh_generation",
            &ssh_generation.map(|g| g.to_string()).unwrap_or_default(),
        );
        HEXLOWER.encode(&h.finalize())
    }

    pub fn for_host(store: &Store, host_id: &str) -> FlipResult<Self> {
        let merged = store.resolve_merged_host_config(host_id)?;
        let mut chain_hops = Vec::new();
        if let Some(ref chain_id) = merged.host_chain_id
            && let Ok(chain) = store.get_host_chain(chain_id)
        {
            for hop_id in &chain.hop_host_ids {
                if let Ok(hop_host) = store.get_host(hop_id) {
                    chain_hops.push(HopIdentity {
                        host_id: hop_host.id,
                        address: hop_host.address,
                        port: hop_host.port,
                    });
                } else {
                    chain_hops.push(HopIdentity {
                        host_id: hop_id.clone(),
                        address: "<missing>".into(),
                        port: 0,
                    });
                }
            }
        }
        let identity_hash = Self::compute_hash(
            Some(&merged.host_id),
            Some(&merged.address),
            Some(merged.port),
            merged.username.as_deref(),
            merged.identity_id.as_deref(),
            merged.ssh_key_id.as_deref(),
            merged.host_key_alias.as_deref(),
            merged.strict_host_key_checking,
            merged.host_chain_id.as_deref(),
            &chain_hops,
            merged.proxy.as_ref(),
            merged.proxy_command.as_deref(),
            None,
            None,
        );
        let (proxy_type, proxy_host, proxy_port, proxy_username) = match merged.proxy {
            Some(p) => (
                Some(
                    serde_json::to_string(&p.proxy_type)
                        .unwrap_or_default()
                        .trim_matches('"')
                        .to_string(),
                ),
                Some(p.host),
                Some(p.port),
                p.username,
            ),
            None => (None, None, None, None),
        };
        Ok(Self {
            host_id: Some(merged.host_id),
            address: Some(merged.address),
            port: Some(merged.port),
            username: merged.username,
            identity_id: merged.identity_id,
            ssh_key_id: merged.ssh_key_id,
            host_key_alias: merged.host_key_alias,
            strict_host_key_checking: merged.strict_host_key_checking,
            host_chain_id: merged.host_chain_id,
            chain_hops,
            proxy_type,
            proxy_host,
            proxy_port,
            proxy_username,
            proxy_command: merged.proxy_command,
            session_id: None,
            ssh_generation: None,
            identity_hash,
        })
    }

    pub fn for_session(
        store: &Store,
        sessions: &SessionManager,
        session_id: &str,
    ) -> FlipResult<Self> {
        let info = sessions.get_session(session_id)?;
        let ssh_generation = sessions.get_ssh_generation(session_id);
        if let Some(ref hid) = info.host_id {
            let mut snap = Self::for_host(store, hid)?;
            snap.session_id = Some(session_id.to_string());
            snap.ssh_generation = ssh_generation;
            let merged = store.resolve_merged_host_config(hid)?;
            snap.identity_hash = Self::compute_hash(
                Some(&merged.host_id),
                Some(&merged.address),
                Some(merged.port),
                merged.username.as_deref(),
                merged.identity_id.as_deref(),
                merged.ssh_key_id.as_deref(),
                merged.host_key_alias.as_deref(),
                merged.strict_host_key_checking,
                merged.host_chain_id.as_deref(),
                &snap.chain_hops,
                merged.proxy.as_ref(),
                merged.proxy_command.as_deref(),
                Some(session_id),
                ssh_generation,
            );
            Ok(snap)
        } else {
            let identity_hash = Self::compute_hash(
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                &[],
                None,
                None,
                Some(session_id),
                ssh_generation,
            );
            Ok(Self {
                host_id: None,
                address: None,
                port: None,
                username: None,
                identity_id: None,
                ssh_key_id: None,
                host_key_alias: None,
                strict_host_key_checking: false,
                host_chain_id: None,
                chain_hops: Vec::new(),
                proxy_type: None,
                proxy_host: None,
                proxy_port: None,
                proxy_username: None,
                proxy_command: None,
                session_id: Some(session_id.to_string()),
                ssh_generation,
                identity_hash,
            })
        }
    }
}

/// Re-resolve a frozen host's effective connection identity and verify zero drift.
pub fn verify_host_connection_identity_unchanged(
    store: &Store,
    expected: &ConnectionIdentitySnapshot,
) -> Result<(), String> {
    let Some(ref hid) = expected.host_id else {
        return Ok(());
    };
    let fresh = ConnectionIdentitySnapshot::for_host(store, hid)
        .map_err(|e| format!("target host '{hid}' could not be resolved: {e}"))?;
    // Compare host-level fields (ignoring session_id/ssh_generation which are checked separately)
    let expected_host_only = ConnectionIdentitySnapshot::compute_hash(
        expected.host_id.as_deref(),
        expected.address.as_deref(),
        expected.port,
        expected.username.as_deref(),
        expected.identity_id.as_deref(),
        expected.ssh_key_id.as_deref(),
        expected.host_key_alias.as_deref(),
        expected.strict_host_key_checking,
        expected.host_chain_id.as_deref(),
        &expected.chain_hops,
        expected.proxy_type.as_deref().and_then(|pt| {
            let proxy_type = serde_json::from_str(&format!("\"{pt}\"")).ok()?;
            Some(ProxyConfig {
                proxy_type,
                host: expected.proxy_host.clone().unwrap_or_default(),
                port: expected.proxy_port.unwrap_or(0),
                username: expected.proxy_username.clone(),
            })
        }).as_ref(),
        expected.proxy_command.as_deref(),
        None,
        None,
    );
    if fresh.identity_hash != expected_host_only {
        return Err(format!(
            "connection identity for host '{hid}' changed since task/approval freeze (expected {:?}:{:?}, now {:?}:{:?})",
            expected.address, expected.port, fresh.address, fresh.port
        ));
    }
    Ok(())
}

/// Re-resolve a frozen target (session binding, SSH generation, and host connection identity).
pub fn verify_frozen_target_unchanged(
    store: &Store,
    sessions: &SessionManager,
    target: &FrozenClusterTarget,
) -> Result<(), String> {
    if let Some(ref sid) = target.session_id {
        let fresh = ConnectionIdentitySnapshot::for_session(store, sessions, sid)
            .map_err(|e| format!("target session '{sid}' is no longer available: {e}"))?;
        if fresh.identity_hash != target.connection_identity.identity_hash {
            return Err(format!(
                "connection identity or SSH generation for session '{sid}' changed since task freeze"
            ));
        }
        return Ok(());
    }
    verify_host_connection_identity_unchanged(store, &target.connection_identity)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrozenClusterTarget {
    pub index: usize,
    /// Stable unique key for 1-to-1 result completeness checks (`host:<id>` or `session:<sid>`).
    pub target_key: String,
    pub host_id: Option<String>,
    pub session_id: Option<String>,
    pub host_label: String,
    pub environment: HostEnvironment,
    pub protection_mode: HostProtectionMode,
    pub private_mode: bool,
    pub is_local_session: bool,
    pub connection_identity: ConnectionIdentitySnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrozenTargetSet {
    pub targets: Vec<FrozenClusterTarget>,
    pub private_task: bool,
    pub target_set_hash: String,
}

impl FrozenTargetSet {
    fn compute_set_hash(targets: &[FrozenClusterTarget]) -> String {
        let mut h = Sha256::new();
        for t in targets {
            h.update(t.target_key.as_bytes());
            h.update(b"|");
            h.update(t.connection_identity.identity_hash.as_bytes());
            h.update(b"\n");
        }
        HEXLOWER.encode(&h.finalize())
    }

    pub fn from_hosts(store: &Store, hosts: &[HostRecord]) -> FlipResult<Self> {
        let mut seen = HashSet::new();
        let mut targets = Vec::with_capacity(hosts.len());
        for host in hosts {
            if !seen.insert(host.id.as_str()) {
                continue;
            }
            let snap = ConnectionIdentitySnapshot::for_host(store, &host.id)?;
            let gov = store.resolve_host_governance(&host.id)?;
            targets.push(FrozenClusterTarget {
                index: targets.len(),
                target_key: format!("host:{}", host.id),
                host_id: Some(host.id.clone()),
                session_id: None,
                host_label: host.label.clone(),
                environment: gov.environment,
                protection_mode: gov.protection_mode,
                private_mode: false,
                is_local_session: false,
                connection_identity: snap,
            });
        }
        let target_set_hash = Self::compute_set_hash(&targets);
        Ok(Self {
            targets,
            private_task: false,
            target_set_hash,
        })
    }

    /// Freeze an explicit list of active sessions, enforcing `MIXED_PRIVATE_BATCH_DENIED`.
    pub fn from_sessions(
        store: &Store,
        sessions: &SessionManager,
        session_ids: &[String],
    ) -> FlipResult<Self> {
        let mut seen = HashSet::new();
        let mut targets = Vec::with_capacity(session_ids.len());
        let mut any_private = false;
        let mut any_non_private = false;

        for sid in session_ids {
            if !seen.insert(sid.as_str()) {
                continue;
            }
            let info = sessions.get_session(sid)?;
            if info.private_mode {
                any_private = true;
            } else {
                any_non_private = true;
            }
            let (env, prot) = sessions.resolve_session_governance(sid);
            let snap = ConnectionIdentitySnapshot::for_session(store, sessions, sid)?;
            targets.push(FrozenClusterTarget {
                index: targets.len(),
                target_key: format!("session:{sid}"),
                host_id: info.host_id.clone(),
                session_id: Some(sid.clone()),
                host_label: info.title.clone(),
                environment: env,
                protection_mode: prot,
                private_mode: info.private_mode,
                is_local_session: info.kind == SessionKind::Local,
                connection_identity: snap,
            });
        }

        if any_private && any_non_private {
            return Err(FlipError::PolicyDenied {
                code: "MIXED_PRIVATE_BATCH_DENIED".into(),
                stage: "privacy".into(),
                message: "Cannot mix private-mode sessions with non-private sessions in the same cluster task.".into(),
            });
        }

        let private_task = any_private && !targets.is_empty();
        let target_set_hash = Self::compute_set_hash(&targets);
        Ok(Self {
            targets,
            private_task,
            target_set_hash,
        })
    }

    /// Verify that EVERY frozen target appears strictly once with a terminal status (Rev.2.1).
    pub fn verify_result_completeness(&self, results: &[ClusterHostResult]) -> Result<(), String> {
        let expected: HashSet<&str> = self.targets.iter().map(|t| t.target_key.as_str()).collect();
        let mut seen: HashSet<&str> = HashSet::with_capacity(results.len());
        for r in results {
            if !expected.contains(r.target_key.as_str()) {
                return Err(format!(
                    "unexpected result target_key '{}' not in frozen target set",
                    r.target_key
                ));
            }
            if !seen.insert(r.target_key.as_str()) {
                return Err(format!(
                    "duplicate result for frozen target_key '{}'",
                    r.target_key
                ));
            }
            if !r.status.is_terminal() {
                return Err(format!(
                    "result for frozen target_key '{}' is non-terminal ({:?})",
                    r.target_key, r.status
                ));
            }
        }
        if seen.len() != expected.len() {
            let missing: Vec<&str> = expected.difference(&seen).copied().collect();
            return Err(format!(
                "missing final result(s) for frozen targets: {}",
                missing.join(", ")
            ));
        }
        Ok(())
    }
}

/// Compute a canonical SHA-256 hex digest for command/payload binding in task authorizations.
pub fn sha256_hex_str(text: &str) -> String {
    let mut h = Sha256::new();
    h.update(text.as_bytes());
    HEXLOWER.encode(&h.finalize())
}

/// Scoped, single-run GUI task authorization for protected hosts (`Guarded` / `StrictReadonly`)
/// when executing host-targeted cluster tasks without an explicit unlocked session (Rev.2 P1-3).
///
/// Strictly bound to `HumanGui`, `task_id`, `owner_window`, `target_set_hash`, `command_hash`,
/// `exec_mode`, and explicit `authorized_host_ids`. NEVER modifies `SessionManager::temp_unlocks`
/// and NEVER grants permissions to `ClusterActor::McpClient`.
#[derive(Debug, Clone)]
pub struct ClusterTaskAuthorization {
    pub task_id: String,
    pub owner_window: String,
    pub target_set_hash: String,
    pub command_hash: String,
    pub exec_mode: ClusterExecMode,
    pub authorized_host_ids: HashSet<String>,
    pub expires_at: Instant,
}

impl ClusterTaskAuthorization {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        task_id: String,
        owner_window: String,
        target_set_hash: String,
        command_hash: String,
        exec_mode: ClusterExecMode,
        authorized_host_ids: HashSet<String>,
        ttl: Duration,
    ) -> Self {
        Self {
            task_id,
            owner_window,
            target_set_hash,
            command_hash,
            exec_mode,
            authorized_host_ids,
            expires_at: Instant::now() + ttl,
        }
    }

    pub fn is_valid_for(
        &self,
        owner_window: &str,
        target_set_hash: &str,
        command_hash: &str,
        exec_mode: ClusterExecMode,
        host_id: &str,
    ) -> bool {
        Instant::now() < self.expires_at
            && self.owner_window == owner_window
            && self.target_set_hash == target_set_hash
            && self.command_hash == command_hash
            && self.exec_mode == exec_mode
            && self.authorized_host_ids.contains(host_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetPolicyDecision {
    Allow,
    Deny { code: &'static str, reason: String },
}

/// Per-host pre-execution governance & connection-identity guard (Rev.2 P1-3 + Rev.2.1 P1-3).
///
/// Must be called RIGHT BEFORE each target executes (including inside `serial` / `canary` loops)
/// so mid-run protection tightening, unlock expiration, or host address edits are caught immediately.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_target_execution_policy(
    store: &Store,
    sessions: &SessionManager,
    frozen_set: &FrozenTargetSet,
    target: &FrozenClusterTarget,
    op_kind: ClusterOperationKind,
    actor: &ClusterActor,
    exec_mode: ClusterExecMode,
    task_auth: Option<&ClusterTaskAuthorization>,
    command_hash: &str,
) -> TargetPolicyDecision {
    // 1. Verify frozen connection identity has not drifted (address, port, proxy, chain, ssh gen).
    if let Err(reason) = verify_frozen_target_unchanged(store, sessions, target) {
        return TargetPolicyDecision::Deny {
            code: "CONNECTION_IDENTITY_DRIFT",
            reason,
        };
    }

    // 1b. For MCP actors, re-read fresh client authorization & fine-grained host/group policy
    //     right before each target executes (catches mid-run revocations, allowlist/denylist edits,
    //     or group migrations during serial/canary queues — Rev.2 P1-3).
    if let ClusterActor::McpClient {
        client_id,
        client_name,
    } = actor
    {
        let fresh_client = match store.get_mcp_client_by_id(client_id) {
            Ok(Some(c)) => c,
            Ok(None) => {
                return TargetPolicyDecision::Deny {
                    code: "MCP_CLIENT_REVOKED",
                    reason: format!("MCP client '{client_name}' authorization no longer exists"),
                };
            }
            Err(e) => {
                return TargetPolicyDecision::Deny {
                    code: "MCP_POLICY_CHECK_FAILED",
                    reason: format!("failed to re-check MCP client '{client_name}': {e}"),
                };
            }
        };
        if fresh_client.revoked_at.is_some() {
            return TargetPolicyDecision::Deny {
                code: "MCP_CLIENT_REVOKED",
                reason: format!("MCP client '{client_name}' was revoked mid-run"),
            };
        }
        if fresh_client.policy_corrupted {
            return TargetPolicyDecision::Deny {
                code: "MCP_POLICY_CORRUPTED",
                reason: format!("MCP client '{client_name}' policy JSON is corrupted"),
            };
        }
        let ctx = crate::mcp::policy::McpVisibilityContext::build(store);
        if let Some(ref hid) = target.host_id {
            match ctx.hosts_by_id.get(hid) {
                Some(host) => match crate::mcp::policy::evaluate_host_target_access(
                    &fresh_client,
                    host,
                    &ctx,
                ) {
                    crate::mcp::policy::HostTargetAccess::Denied { code, reason } => {
                        return TargetPolicyDecision::Deny { code, reason };
                    }
                    crate::mcp::policy::HostTargetAccess::Allowed {
                        forced_rule: Some(crate::mcp::store::ProdAccessPolicy::Readonly),
                        readonly_from_prod,
                    } => {
                        let is_mutating_op = !matches!(
                            op_kind,
                            ClusterOperationKind::BuiltinHealthProbe
                        );
                        if is_mutating_op {
                            return TargetPolicyDecision::Deny {
                                code: if readonly_from_prod {
                                    "PROD_ACCESS_DENIED"
                                } else {
                                    "MCP_TARGET_READONLY_DENIED"
                                },
                                reason: format!(
                                    "MCP client '{client_name}' is restricted to readonly on '{}'",
                                    target.host_label
                                ),
                            };
                        }
                    }
                    crate::mcp::policy::HostTargetAccess::Allowed { .. } => {}
                },
                None => {
                    return TargetPolicyDecision::Deny {
                        code: "TARGET_HOST_UNAVAILABLE",
                        reason: format!("Target host '{hid}' no longer exists"),
                    };
                }
            }
        } else if target.session_id.is_some() && !fresh_client.policy.allow_local_sessions {
            return TargetPolicyDecision::Deny {
                code: "MCP_TARGET_DENIED",
                reason: format!(
                    "MCP client '{client_name}' is not permitted to access local terminal sessions"
                ),
            };
        }
    }

    // 2. Re-evaluate live host protection mode (catches mid-run tightening during serial/canary runs).
    let live_protection = if let Some(ref sid) = target.session_id {
        sessions.resolve_session_governance(sid).1
    } else if let Some(ref hid) = target.host_id {
        match store.resolve_host_governance(hid) {
            Ok(g) => g.protection_mode,
            Err(e) => {
                return TargetPolicyDecision::Deny {
                    code: "TARGET_HOST_UNAVAILABLE",
                    reason: format!("failed to re-check governance for host '{hid}': {e}"),
                };
            }
        }
    } else {
        target.protection_mode
    };

    // 3. Built-in hardcoded read-only health probe (Decision 1):
    //    Allowed on Standard, Guarded, and StrictReadonly ONLY under `ExecOnly` (no custom cmds, no PTY fallback).
    if op_kind == ClusterOperationKind::BuiltinHealthProbe {
        if exec_mode != ClusterExecMode::ExecOnly {
            return TargetPolicyDecision::Deny {
                code: "HEALTH_PROBE_EXEC_ONLY",
                reason: "Built-in cluster health probe must run strictly with exec_mode=exec_only (no PTY fallback).".into(),
            };
        }
        return TargetPolicyDecision::Allow;
    }

    // 4. Unprotected hosts pass protection checks.
    if !live_protection.is_protected() {
        return TargetPolicyDecision::Allow;
    }

    let prot_code = if live_protection == HostProtectionMode::StrictReadonly {
        "HOST_STRICT_READONLY_DENIED"
    } else {
        "HOST_PROTECTED_DENIED"
    };

    // 5. Protected hosts (`Guarded` / `StrictReadonly`): strictly enforce actor & unlock scope!
    match actor {
        ClusterActor::McpClient { client_name, .. } => TargetPolicyDecision::Deny {
            code: prot_code,
            reason: format!(
                "MCP client '{client_name}' is blocked from {:?} on '{}' ({}): MCP never inherits human unlocks.",
                op_kind,
                target.host_label,
                live_protection.as_str()
            ),
        },
        ClusterActor::HumanGui { owner_window } => {
            if let Some(ref sid) = target.session_id {
                // Explicit session target: ONLY that exact session's active human unlock counts.
                // NEVER fall back to another session on the same host!
                if sessions.has_active_human_unlock(sid) {
                    TargetPolicyDecision::Allow
                } else {
                    TargetPolicyDecision::Deny {
                        code: prot_code,
                        reason: format!(
                            "Session '{sid}' ('{}') is in '{}' protection mode and has no active temporary unlock.",
                            target.host_label,
                            live_protection.as_str()
                        ),
                    }
                }
            } else if let Some(ref hid) = target.host_id {
                // Independent host-targeted GUI task: requires a matching scoped task authorization.
                if let Some(auth) = task_auth
                    && auth.is_valid_for(
                        owner_window,
                        &frozen_set.target_set_hash,
                        command_hash,
                        exec_mode,
                        hid,
                    )
                {
                    TargetPolicyDecision::Allow
                } else {
                    TargetPolicyDecision::Deny {
                        code: prot_code,
                        reason: format!(
                            "Host '{}' is in '{}' protection mode and requires an explicit scoped task authorization.",
                            target.host_label,
                            live_protection.as_str()
                        ),
                    }
                }
            } else {
                TargetPolicyDecision::Deny {
                    code: prot_code,
                    reason: format!(
                        "Protected target '{}' lacks identifiable host/session scope.",
                        target.host_label
                    ),
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterHostResult {
    pub index: usize,
    pub target_key: String,
    pub host_id: Option<String>,
    pub session_id: Option<String>,
    pub host_label: String,
    pub environment: HostEnvironment,
    pub status: ClusterHostStatus,
    pub channel_used: ClusterChannelUsed,
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_signal: Option<String>,
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub truncated: bool,
    #[serde(default)]
    pub parse_status: ClusterParseStatus,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ClusterHostResult {
    pub fn estimated_bytes(&self) -> usize {
        self.target_key.len()
            + self.host_label.len()
            + self.stdout.len()
            + self.stderr.len()
            + self.error.as_ref().map_or(0, String::len)
            + 256
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterTaskProgressEvent {
    pub task_id: String,
    pub owner_window: String,
    pub seq: u64,
    pub host_index: usize,
    pub target_key: String,
    pub host_label: String,
    pub status: ClusterHostStatus,
    pub channel_used: ClusterChannelUsed,
    pub done_count: usize,
    pub total_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterTaskSummary {
    pub target_total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub timed_out: usize,
    pub truncated: usize,
    pub unknown_outcome: usize,
    pub missing_exit: usize,
    pub cancelled: usize,
    pub skipped: usize,
    pub blocked_by_policy: usize,
    pub connect_failed: usize,
    pub all_complete: bool,
    pub all_identical: bool,
    pub consensus: ClusterConsensus,
    pub parse_status: ClusterParseStatus,
    pub strategy: ClusterStrategy,
    pub aborted_by_fail_fast: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterTaskReport {
    pub task_id: String,
    pub owner_window: String,
    pub created_at: String,
    pub command: String,
    pub exec_mode: ClusterExecMode,
    pub private_task: bool,
    pub summary: ClusterTaskSummary,
    pub results: Vec<ClusterHostResult>,
    #[serde(default)]
    pub output_groups: Vec<runner::ClusterOutputGroup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured: Option<structured::StructuredTable>,
    pub outliers: Vec<String>,
    pub truncated_hosts: Vec<String>,
    pub unknown_outcome_hosts: Vec<String>,
}

impl ClusterTaskReport {
    pub fn estimated_bytes(&self) -> usize {
        let group_bytes: usize = self
            .output_groups
            .iter()
            .map(|g| g.sample_output.len() + g.sample_stderr.len() + g.hosts.len() * 24 + 64)
            .sum();
        let structured_bytes = self
            .structured
            .as_ref()
            .map_or(0, structured::StructuredTable::estimated_bytes);
        self.task_id.len()
            + self.owner_window.len()
            + self.command.len()
            + self
                .results
                .iter()
                .map(ClusterHostResult::estimated_bytes)
                .sum::<usize>()
            + group_bytes
            + structured_bytes
            + 512
    }
}

/// Bounded in-memory cluster task history (Decision 2):
/// enforces entry count cap, global total byte cap, single-task byte cap, and strict exclusion
/// of private-mode tasks.
pub struct ClusterHistoryStore {
    max_entries: usize,
    max_total_bytes: usize,
    max_single_bytes: usize,
    inner: Mutex<ClusterHistoryInner>,
}

struct ClusterHistoryInner {
    entries: VecDeque<(ClusterTaskReport, usize)>,
    total_bytes: usize,
}

impl Default for ClusterHistoryStore {
    fn default() -> Self {
        Self::new(
            MAX_CLUSTER_HISTORY_ENTRIES,
            MAX_CLUSTER_HISTORY_TOTAL_BYTES,
            MAX_CLUSTER_SINGLE_TASK_BYTES,
        )
    }
}

impl ClusterHistoryStore {
    pub fn new(max_entries: usize, max_total_bytes: usize, max_single_bytes: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_total_bytes: max_total_bytes.max(1024),
            max_single_bytes: max_single_bytes.max(1024),
            inner: Mutex::new(ClusterHistoryInner {
                entries: VecDeque::new(),
                total_bytes: 0,
            }),
        }
    }

    /// Record a completed report. Returns `false` if skipped (private task or exceeds single-task cap).
    pub fn push(&self, report: ClusterTaskReport) -> bool {
        if report.private_task {
            return false;
        }
        let size = report.estimated_bytes();
        if size > self.max_single_bytes || size > self.max_total_bytes {
            return false;
        }
        let mut inner = self.inner.lock().unwrap();
        while inner.entries.len() >= self.max_entries
            || inner.total_bytes.saturating_add(size) > self.max_total_bytes
        {
            if let Some((_, oldest_size)) = inner.entries.pop_front() {
                inner.total_bytes = inner.total_bytes.saturating_sub(oldest_size);
            } else {
                break;
            }
        }
        inner.total_bytes = inner.total_bytes.saturating_add(size);
        inner.entries.push_back((report, size));
        true
    }

    /// List retained task reports newest-first for a specific `owner_window` (window isolation).
    pub fn list_for_window(&self, owner_window: &str) -> Vec<ClusterTaskReport> {
        let inner = self.inner.lock().unwrap();
        inner
            .entries
            .iter()
            .rev()
            .filter(|(r, _)| r.owner_window == owner_window)
            .map(|(r, _)| r.clone())
            .collect()
    }

    pub fn get_for_window(&self, owner_window: &str, task_id: &str) -> Option<ClusterTaskReport> {
        let inner = self.inner.lock().unwrap();
        inner
            .entries
            .iter()
            .find(|(r, _)| r.owner_window == owner_window && r.task_id == task_id)
            .map(|(r, _)| r.clone())
    }

    pub fn clear_for_window(&self, owner_window: &str) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let before = inner.entries.len();
        let mut kept = VecDeque::with_capacity(before);
        let mut new_total = 0usize;
        for (rep, sz) in inner.entries.drain(..) {
            if rep.owner_window != owner_window {
                new_total = new_total.saturating_add(sz);
                kept.push_back((rep, sz));
            }
        }
        let removed = before.saturating_sub(kept.len());
        inner.entries = kept;
        inner.total_bytes = new_total;
        removed
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn total_bytes(&self) -> usize {
        self.inner.lock().unwrap().total_bytes
    }

    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.entries.clear();
        inner.total_bytes = 0;
    }

    pub fn clear_window(&self, owner_window: &str) {
        let mut inner = self.inner.lock().unwrap();
        let mut new_total = 0usize;
        inner.entries.retain(|(r, sz)| {
            if r.owner_window == owner_window {
                false
            } else {
                new_total = new_total.saturating_add(*sz);
                true
            }
        });
        inner.total_bytes = new_total;
    }
}

/// Export helper: neutralize CSV/spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`).
pub fn sanitize_csv_cell(raw: &str) -> String {
    let trimmed_start = raw.trim_start_matches(' ');
    let needs_prefix = raw.starts_with(['\t', '\r'])
        || trimmed_start.starts_with(['=', '+', '-', '@']);
    let neutralized = if needs_prefix {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    if neutralized.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

/// Group-size consensus helper ensuring equal-sized splits (e.g. 2 vs 2) report `Split` instead
/// of arbitrarily blaming one side as an outlier.
pub fn determine_consensus(
    group_counts_desc: &[usize],
    all_complete: bool,
    all_succeeded: bool,
) -> ClusterConsensus {
    if !all_complete || group_counts_desc.is_empty() {
        return ClusterConsensus::Incomplete;
    }
    if group_counts_desc.len() == 1 {
        let total = group_counts_desc[0];
        if total <= 1 {
            return ClusterConsensus::Single;
        }
        return if all_succeeded {
            ClusterConsensus::Identical
        } else {
            ClusterConsensus::MajorityWithOutliers
        };
    }
    let top = group_counts_desc[0];
    let second = group_counts_desc[1];
    let sum: usize = group_counts_desc.iter().sum();
    if top > second && top * 2 > sum {
        ClusterConsensus::MajorityWithOutliers
    } else {
        ClusterConsensus::Split
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;
    use crate::pty::LocalPtyOptions;
    use crate::store::entities::{HostInput, ProxyType, SshConfigData};
    use crate::store::new_uuid_v7;

    fn make_store() -> (Arc<Store>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("flip-cluster-m1-{}", new_uuid_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(
            Store::open(
                &FlipPaths::from_data_dir(dir.clone()),
                Arc::new(InMemoryKeychain::default()),
            )
            .unwrap(),
        );
        (store, dir)
    }

    #[test]
    fn connection_identity_snapshot_detects_address_port_proxy_and_jump_chain_drift() {
        let (store, dir) = make_store();
        let jump = store
            .save_host(&HostInput {
                label: "bastion-01".into(),
                address: "10.0.0.1".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();
        let chain = store
            .save_host_chain(None, "prod-chain", &[jump.id.clone()])
            .unwrap();
        let target_host = store
            .save_host(&HostInput {
                label: "prod-api-01".into(),
                address: "10.0.1.10".into(),
                port: 22,
                environment: Some(HostEnvironment::Prod),
                protection_mode: Some(HostProtectionMode::Guarded),
                ssh_config: SshConfigData {
                    username: Some("ops".into()),
                    host_chain_id: Some(chain.id.clone()),
                    proxy: Some(ProxyConfig {
                        proxy_type: ProxyType::Socks5,
                        host: "127.0.0.1".into(),
                        port: 1080,
                        username: None,
                    }),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();

        let frozen = FrozenTargetSet::from_hosts(&store, &[target_host.clone()]).unwrap();
        let sessions = SessionManager::new();
        assert!(verify_frozen_target_unchanged(&store, &sessions, &frozen.targets[0]).is_ok());

        // 1. Mutate jump-host address -> drift MUST be caught even though target host row didn't change!
        store
            .save_host(&HostInput {
                id: Some(jump.id.clone()),
                label: "bastion-01".into(),
                address: "10.0.0.99".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();
        assert!(verify_frozen_target_unchanged(&store, &sessions, &frozen.targets[0]).is_err());

        // Restore jump host -> passes again
        store
            .save_host(&HostInput {
                id: Some(jump.id.clone()),
                label: "bastion-01".into(),
                address: "10.0.0.1".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();
        assert!(verify_frozen_target_unchanged(&store, &sessions, &frozen.targets[0]).is_ok());

        // 2. Mutate target host address while keeping same host_id -> MUST be blocked by policy!
        store
            .save_host(&HostInput {
                id: Some(target_host.id.clone()),
                label: "prod-api-01".into(),
                address: "10.0.1.99".into(),
                port: 22,
                environment: Some(HostEnvironment::Prod),
                protection_mode: Some(HostProtectionMode::Guarded),
                ssh_config: target_host.ssh_config.clone(),
                ..Default::default()
            })
            .unwrap();
        let dec = evaluate_target_execution_policy(
            &store,
            &sessions,
            &frozen,
            &frozen.targets[0],
            ClusterOperationKind::CommandExec,
            &ClusterActor::HumanGui {
                owner_window: "main".into(),
            },
            ClusterExecMode::Auto,
            None,
            &sha256_hex_str("uptime"),
        );
        assert!(matches!(
            dec,
            TargetPolicyDecision::Deny {
                code: "CONNECTION_IDENTITY_DRIFT",
                ..
            }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn protected_unlock_scoping_never_crosses_sessions_hosts_or_mcp_and_allows_strict_health_probe()
    {
        let (store, dir) = make_store();
        let sessions = SessionManager::new();
        sessions.configure_shell_integration(Arc::clone(&store), &dir).unwrap();

        let host_strict = store
            .save_host(&HostInput {
                label: "prod-db-01".into(),
                address: "10.0.2.10".into(),
                port: 22,
                environment: Some(HostEnvironment::Prod),
                protection_mode: Some(HostProtectionMode::StrictReadonly),
                ..Default::default()
            })
            .unwrap();

        let frozen_host = FrozenTargetSet::from_hosts(&store, &[host_strict.clone()]).unwrap();
        let cmd_hash = sha256_hex_str("df -Pk");

        // 1. StrictReadonly allows BuiltinHealthProbe strictly under ExecOnly
        assert_eq!(
            evaluate_target_execution_policy(
                &store,
                &sessions,
                &frozen_host,
                &frozen_host.targets[0],
                ClusterOperationKind::BuiltinHealthProbe,
                &ClusterActor::HumanGui {
                    owner_window: "main".into()
                },
                ClusterExecMode::ExecOnly,
                None,
                "",
            ),
            TargetPolicyDecision::Allow
        );
        // Rejects health probe under Auto/PTY fallback
        assert!(matches!(
            evaluate_target_execution_policy(
                &store,
                &sessions,
                &frozen_host,
                &frozen_host.targets[0],
                ClusterOperationKind::BuiltinHealthProbe,
                &ClusterActor::HumanGui {
                    owner_window: "main".into()
                },
                ClusterExecMode::Auto,
                None,
                "",
            ),
            TargetPolicyDecision::Deny {
                code: "HEALTH_PROBE_EXEC_ONLY",
                ..
            }
        ));

        // 2. Host-targeted GUI command without task auth is denied
        assert!(matches!(
            evaluate_target_execution_policy(
                &store,
                &sessions,
                &frozen_host,
                &frozen_host.targets[0],
                ClusterOperationKind::CommandExec,
                &ClusterActor::HumanGui {
                    owner_window: "main".into()
                },
                ClusterExecMode::ExecOnly,
                None,
                &cmd_hash,
            ),
            TargetPolicyDecision::Deny {
                code: "HOST_STRICT_READONLY_DENIED",
                ..
            }
        ));

        // 3. Valid scoped GUI task auth allows ONLY matching window/command/mode/host
        let auth = ClusterTaskAuthorization::new(
            "task-1".into(),
            "main".into(),
            frozen_host.target_set_hash.clone(),
            cmd_hash.clone(),
            ClusterExecMode::ExecOnly,
            HashSet::from([host_strict.id.clone()]),
            Duration::from_secs(60),
        );
        assert_eq!(
            evaluate_target_execution_policy(
                &store,
                &sessions,
                &frozen_host,
                &frozen_host.targets[0],
                ClusterOperationKind::CommandExec,
                &ClusterActor::HumanGui {
                    owner_window: "main".into()
                },
                ClusterExecMode::ExecOnly,
                Some(&auth),
                &cmd_hash,
            ),
            TargetPolicyDecision::Allow
        );
        // Wrong window or different command hash MUST be denied
        assert!(matches!(
            evaluate_target_execution_policy(
                &store,
                &sessions,
                &frozen_host,
                &frozen_host.targets[0],
                ClusterOperationKind::CommandExec,
                &ClusterActor::HumanGui {
                    owner_window: "window-2".into()
                },
                ClusterExecMode::ExecOnly,
                Some(&auth),
                &cmd_hash,
            ),
            TargetPolicyDecision::Deny {
                code: "HOST_STRICT_READONLY_DENIED",
                ..
            }
        ));
        // MCP client NEVER inherits human task auth!
        let mcp_client = store
            .upsert_mcp_client("codex", "fp-unit-codex", &["sessions:exec".into()])
            .unwrap();
        assert!(matches!(
            evaluate_target_execution_policy(
                &store,
                &sessions,
                &frozen_host,
                &frozen_host.targets[0],
                ClusterOperationKind::CommandExec,
                &ClusterActor::McpClient {
                    client_id: mcp_client.id.clone(),
                    client_name: "codex".into()
                },
                ClusterExecMode::ExecOnly,
                Some(&auth),
                &cmd_hash,
            ),
            TargetPolicyDecision::Deny {
                code: "HOST_STRICT_READONLY_DENIED",
                ..
            }
        ));

        // 4. Privacy mixing in session-targeted frozen sets MUST be denied
        let s_pub = sessions
            .create_local_session(LocalPtyOptions {
                shell: Some("/bin/sh".into()),
                private_mode: false,
                ..Default::default()
            })
            .unwrap();
        let s_priv = sessions
            .create_local_session(LocalPtyOptions {
                shell: Some("/bin/sh".into()),
                private_mode: true,
                ..Default::default()
            })
            .unwrap();
        let mixed = FrozenTargetSet::from_sessions(
            &store,
            &sessions,
            &[s_pub.session_id.clone(), s_priv.session_id.clone()],
        );
        assert!(matches!(
            mixed,
            Err(FlipError::PolicyDenied { ref code, .. }) if code == "MIXED_PRIVATE_BATCH_DENIED"
        ));
        let all_priv =
            FrozenTargetSet::from_sessions(&store, &sessions, &[s_priv.session_id.clone()])
                .unwrap();
        assert!(all_priv.private_task);
        sessions.close_all();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn result_completeness_history_bounds_consensus_and_csv_sanitization_work() {
        let (store, dir) = make_store();
        let h1 = store
            .save_host(&HostInput {
                label: "web-01".into(),
                address: "10.0.1.1".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();
        let h2 = store
            .save_host(&HostInput {
                label: "web-02".into(),
                address: "10.0.1.2".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();
        let frozen = FrozenTargetSet::from_hosts(&store, &[h1.clone(), h2.clone()]).unwrap();

        let mk_res = |idx: usize, key: &str, label: &str, status: ClusterHostStatus| {
            ClusterHostResult {
                index: idx,
                target_key: key.into(),
                host_id: None,
                session_id: None,
                host_label: label.into(),
                environment: HostEnvironment::Dev,
                status,
                channel_used: ClusterChannelUsed::Exec,
                exit_code: Some(0),
                exit_signal: None,
                stdout: "ok".into(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                truncated: false,
                parse_status: ClusterParseStatus::NotApplicable,
                duration_ms: 10,
                error: None,
            }
        };

        // Duplicate target_key with same len=2 MUST fail completeness check!
        let dup = vec![
            mk_res(0, &frozen.targets[0].target_key, "web-01", ClusterHostStatus::Succeeded),
            mk_res(1, &frozen.targets[0].target_key, "web-01", ClusterHostStatus::Succeeded),
        ];
        assert!(frozen.verify_result_completeness(&dup).is_err());

        // Non-terminal status MUST fail completeness check!
        let non_term = vec![
            mk_res(0, &frozen.targets[0].target_key, "web-01", ClusterHostStatus::Succeeded),
            mk_res(1, &frozen.targets[1].target_key, "web-02", ClusterHostStatus::Running),
        ];
        assert!(frozen.verify_result_completeness(&non_term).is_err());

        // Exact 1-to-1 terminal coverage succeeds
        let ok = vec![
            mk_res(0, &frozen.targets[0].target_key, "web-01", ClusterHostStatus::Succeeded),
            mk_res(1, &frozen.targets[1].target_key, "web-02", ClusterHostStatus::CancelledOutcomeUnknown),
        ];
        assert!(frozen.verify_result_completeness(&ok).is_ok());

        // Consensus: 2 vs 2 tie -> Split, 3 vs 1 -> MajorityWithOutliers, 4 -> Identical
        assert_eq!(determine_consensus(&[2, 2], true, true), ClusterConsensus::Split);
        assert_eq!(
            determine_consensus(&[3, 1], true, true),
            ClusterConsensus::MajorityWithOutliers
        );
        assert_eq!(determine_consensus(&[4], true, true), ClusterConsensus::Identical);
        assert_eq!(determine_consensus(&[4], false, true), ClusterConsensus::Incomplete);

        // History bounds & privacy exclusion
        let hist = ClusterHistoryStore::new(2, 4096, 2048);
        let mk_report = |id: &str, win: &str, priv_task: bool, payload_len: usize| {
            let mut r = mk_res(0, "host:1", "web-01", ClusterHostStatus::Succeeded);
            r.stdout = "a".repeat(payload_len);
            ClusterTaskReport {
                task_id: id.into(),
                owner_window: win.into(),
                created_at: "2026-12-20T00:00:00Z".into(),
                command: "uptime".into(),
                exec_mode: ClusterExecMode::ExecOnly,
                private_task: priv_task,
                summary: ClusterTaskSummary {
                    target_total: 1,
                    succeeded: 1,
                    failed: 0,
                    timed_out: 0,
                    truncated: 0,
                    unknown_outcome: 0,
                    missing_exit: 0,
                    cancelled: 0,
                    skipped: 0,
                    blocked_by_policy: 0,
                    connect_failed: 0,
                    all_complete: true,
                    all_identical: true,
                    consensus: ClusterConsensus::Single,
                    parse_status: ClusterParseStatus::FallbackRaw,
                    strategy: ClusterStrategy::Parallel,
                    aborted_by_fail_fast: false,
                },
                results: vec![r],
                output_groups: vec![],
                structured: None,
                outliers: vec![],
                truncated_hosts: vec![],
                unknown_outcome_hosts: vec![],
            }
        };
        assert!(!hist.push(mk_report("t-priv", "main", true, 10)));
        assert!(hist.push(mk_report("t1", "main", false, 500)));
        assert!(hist.push(mk_report("t2", "secondary", false, 500)));
        assert_eq!(hist.len(), 2);
        assert_eq!(hist.list_for_window("main").len(), 1);
        assert_eq!(hist.list_for_window("secondary").len(), 1);
        // Pushing 3rd evicts oldest (t1)
        assert!(hist.push(mk_report("t3", "main", false, 500)));
        assert_eq!(hist.len(), 2);
        assert!(hist.get_for_window("main", "t1").is_none());
        assert!(hist.get_for_window("main", "t3").is_some());

        // CSV formula-injection sanitization
        assert_eq!(sanitize_csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
        assert_eq!(sanitize_csv_cell("+SUM(A1:A2)"), "'+SUM(A1:A2)");
        assert_eq!(sanitize_csv_cell(" -1+1"), "' -1+1");
        assert_eq!(sanitize_csv_cell("@malicious"), "'@malicious");
        assert_eq!(sanitize_csv_cell("a,b\"c"), "\"a,b\"\"c\"");
        assert_eq!(sanitize_csv_cell("normal-host-01"), "normal-host-01");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
