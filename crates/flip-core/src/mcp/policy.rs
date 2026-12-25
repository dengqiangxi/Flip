use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::cluster::ConnectionIdentitySnapshot;
use crate::mcp::control::cluster::{
    build_group_path_map, dedup_non_empty_strings, resolve_host_for_mcp_filtered,
    select_cluster_hosts_from_args_full,
};
use crate::mcp::store::{McpClientRecord, McpTargetScopeMode, ProdAccessPolicy};
use crate::recording::{SessionLogRecord, list_session_logs};
use crate::session::{SessionInfo, SessionKind, SessionManager};
use crate::sftp::{SftpManager, SftpSessionInfo};
use crate::store::Store;
use crate::store::entities::{
    GroupRecord, HostEnvironment, HostProtectionMode, HostRecord, PortForwardRuleRecord,
    ResolvedHostGovernance, suggest_environment_from_text,
};
use crate::store::history::CommandHistoryRecord;

/// Effective risk environment for MCP policy evaluation (`Local < Dev < Staging < Unknown < Prod`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetRiskEnv {
    Local,
    Dev,
    Staging,
    Unknown,
    Prod,
}

impl TargetRiskEnv {
    pub fn from_host_env(env: HostEnvironment) -> Self {
        match env {
            HostEnvironment::Dev => Self::Dev,
            HostEnvironment::Staging => Self::Staging,
            HostEnvironment::Unknown => Self::Unknown,
            HostEnvironment::Prod => Self::Prod,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Dev => "dev",
            Self::Staging => "staging",
            Self::Unknown => "unknown",
            Self::Prod => "prod",
        }
    }

    pub fn is_prod(self) -> bool {
        self == Self::Prod
    }
}

/// Operation category governing how `ProdAccessPolicy` and `HostProtectionMode` apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpToolAccessClass {
    /// Collection/list/search tools filtered under `prod_access = Deny`.
    ListFiltered,
    /// Targeted explicit read-only tools (`get_host`, `get_host_stats`, `sftp_list`, etc.).
    ExplicitReadonly,
    /// Transport/session lifecycle tools (`connect_host`, `open_group_split`, `open_sftp`, `resize_session`).
    TransportOpenOrResize,
    /// Destructive session/channel teardown (`close_session`, `close_sftp`).
    TransportClose,
    /// Host command execution, raw input, SFTP file writes/patches, and port forwards.
    HostWriteOrExec,
    /// Config bundle export / import.
    ConfigBundle,
    /// Purely local tools with no remote host target (`list_snippets`, `open_local_terminal`).
    LocalOnly,
}

pub fn classify_mcp_tool_with_args(tool: &str, args: &serde_json::Value) -> McpToolAccessClass {
    if tool == "get_group_stats"
        && args
            .get("sessionIds")
            .and_then(|v| v.as_array())
            .is_none_or(|a| a.is_empty())
        && args
            .get("onDemandConnect")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        return McpToolAccessClass::TransportOpenOrResize;
    }
    classify_mcp_tool(tool)
}

pub fn classify_mcp_tool(tool: &str) -> McpToolAccessClass {
    match tool {
        "list_groups"
        | "list_hosts"
        | "list_port_forwards"
        | "list_sessions"
        | "list_sftp_sessions"
        | "list_session_logs"
        | "search_command_history" => McpToolAccessClass::ListFiltered,
        "get_host"
        | "get_host_knowledge"
        | "read_terminal_output"
        | "wait_for_session"
        | "get_host_stats"
        | "get_group_stats"
        | "focus_session"
        | "read_session_log"
        | "sftp_list"
        | "sftp_read_file"
        | "tmux_list_sessions"
        | "tmux_capture_pane" => McpToolAccessClass::ExplicitReadonly,
        "connect_host" | "open_group_split" | "open_sftp" | "resize_session" => {
            McpToolAccessClass::TransportOpenOrResize
        }
        "close_session" | "close_sftp" => McpToolAccessClass::TransportClose,
        "run_command"
        | "broadcast_command"
        | "send_input"
        | "send_and_expect"
        | "tmux_send_keys"
        | "sftp_write_file"
        | "sftp_patch_file"
        | "broadcast_sftp_patch"
        | "start_port_forward"
        | "stop_port_forward" => McpToolAccessClass::HostWriteOrExec,
        "export_config" | "import_config" => McpToolAccessClass::ConfigBundle,
        _ => McpToolAccessClass::LocalOnly,
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedMcpTarget {
    pub host_id: Option<String>,
    pub session_id: Option<String>,
    pub sftp_id: Option<String>,
    pub rule_id: Option<String>,
    pub log_id: Option<String>,
    pub display_label: String,
    pub env: TargetRiskEnv,
    pub protection: HostProtectionMode,
    pub is_local: bool,
    pub forced_policy: Option<ProdAccessPolicy>,
    pub connection_identity_hash: Option<String>,
}

/// Single authoritative resolution output shared across policy evaluation, approval display,
/// post-approval re-check, and tool execution (eliminates second-pass target drift).
#[derive(Debug, Clone, Default)]
pub struct ResolvedMcpTargets {
    pub targets: Vec<ResolvedMcpTarget>,
    pub host_records: Vec<HostRecord>,
    pub group_path_map: HashMap<String, (String, String)>,
    pub group_arg: Option<String>,
    pub total_matched: usize,
    pub explicit_session_ids: Vec<String>,
    pub resolved_pf_rule: Option<PortForwardRuleRecord>,
}

impl ResolvedMcpTargets {
    pub fn has_prod(&self) -> bool {
        self.targets.iter().any(|t| t.env.is_prod())
    }

    pub fn has_unknown(&self) -> bool {
        self.targets.iter().any(|t| t.env == TargetRiskEnv::Unknown)
    }

    pub fn has_forced_approve(&self) -> bool {
        self.targets
            .iter()
            .any(|t| t.forced_policy == Some(ProdAccessPolicy::Approve))
    }

    pub fn max_env(&self) -> Option<TargetRiskEnv> {
        self.targets.iter().map(|t| t.env).max()
    }

    pub fn max_protection(&self) -> HostProtectionMode {
        self.targets
            .iter()
            .map(|t| t.protection)
            .max()
            .unwrap_or(HostProtectionMode::Standard)
    }

    pub fn affected_host_labels(&self) -> Vec<String> {
        self.targets
            .iter()
            .map(|t| {
                let env_tag = t.env.as_str().to_ascii_uppercase();
                if t.protection.is_protected() {
                    format!(
                        "{} [{env_tag} · {}]",
                        t.display_label,
                        t.protection.as_str()
                    )
                } else {
                    format!("{} [{env_tag}]", t.display_label)
                }
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpPolicyDecision {
    Allow,
    RequireApproval {
        has_prod: bool,
        has_unknown: bool,
        forced_approval: bool,
        affected_hosts: Vec<String>,
    },
    Deny {
        code: &'static str,
        message: String,
    },
}

/// Cycle-safe map `group_id -> [group_id, parent_id, grandparent_id, ...]`.
pub fn build_group_ancestor_map(groups: &[GroupRecord]) -> HashMap<String, Vec<String>> {
    let by_id: HashMap<&str, &GroupRecord> = groups.iter().map(|g| (g.id.as_str(), g)).collect();
    let mut out = HashMap::with_capacity(groups.len());
    for g in groups {
        let mut chain = vec![g.id.clone()];
        let mut seen = HashSet::new();
        seen.insert(g.id.as_str());
        let mut cur = g.parent_group_id.as_deref();
        while let Some(pid) = cur {
            if !seen.insert(pid) {
                break;
            }
            chain.push(pid.to_string());
            cur = by_id.get(pid).and_then(|p| p.parent_group_id.as_deref());
        }
        out.insert(g.id.clone(), chain);
    }
    out
}

/// Precomputed host + group topology snapshot for consistent fine-grained MCP visibility and
/// authorization evaluation across all tools and resources (v0.5 M1).
#[derive(Debug, Clone)]
pub struct McpVisibilityContext {
    pub hosts_by_id: HashMap<String, HostRecord>,
    pub host_gov: HashMap<String, ResolvedHostGovernance>,
    pub groups: Vec<GroupRecord>,
    pub group_ancestors: HashMap<String, Vec<String>>,
    pub group_path_map: HashMap<String, (String, String)>,
}

impl McpVisibilityContext {
    pub fn build(store: &Store) -> Self {
        let hosts = store.list_hosts().unwrap_or_default();
        let groups = store.list_groups().unwrap_or_default();
        let group_ancestors = build_group_ancestor_map(&groups);
        let group_path_map = build_group_path_map(&groups);
        let mut hosts_by_id = HashMap::with_capacity(hosts.len());
        let mut host_gov = HashMap::with_capacity(hosts.len());
        for h in hosts {
            host_gov.insert(
                h.id.clone(),
                ResolvedHostGovernance {
                    environment: h.effective_environment,
                    protection_mode: h.effective_protection_mode,
                    environment_source: if h.environment.is_some() {
                        "host".into()
                    } else {
                        "inherited".into()
                    },
                    protection_source: if h.protection_mode.is_some() {
                        "host".into()
                    } else {
                        "inherited".into()
                    },
                    is_unclassified: h.environment.is_none()
                        && h.effective_environment == HostEnvironment::Unknown,
                },
            );
            hosts_by_id.insert(h.id.clone(), h);
        }
        Self {
            hosts_by_id,
            host_gov,
            groups,
            group_ancestors,
            group_path_map,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostTargetAccess {
    Allowed {
        /// Strictest effective policy rule (`Readonly` or `Approve`) forced on this target, if any.
        forced_rule: Option<ProdAccessPolicy>,
        /// True when `forced_rule == Some(Readonly)` originates from global `prod_access=readonly`.
        readonly_from_prod: bool,
    },
    Denied {
        code: &'static str,
        reason: String,
    },
}

/// Evaluate fine-grained host/group access for a single saved host under Deny-Wins & Narrowing-Only
/// precedence (Rev.2 P1-1 / P1-2):
/// 1. Corrupted `policy_json` -> `MCP_POLICY_CORRUPTED` (fail-closed)
/// 2. Explicit `denied_host_ids` or ancestor `denied_group_ids` -> `MCP_TARGET_DENIED`
/// 3. `target_scope_mode == Allowlist` -> must match `allowed_host_ids` or ancestor `allowed_group_ids`
/// 4. Strictest of `(global prod_access if host is PROD, ancestor group_overrides, host_override)`
///    where `Deny > Readonly > Approve` (overrides NEVER relax global PROD restrictions).
pub fn evaluate_host_target_access(
    client: &McpClientRecord,
    host: &HostRecord,
    ctx: &McpVisibilityContext,
) -> HostTargetAccess {
    if client.policy_corrupted {
        return HostTargetAccess::Denied {
            code: "MCP_POLICY_CORRUPTED",
            reason: format!(
                "MCP client '{}' has corrupted policy JSON; all access denied until repaired in Settings",
                client.client_name
            ),
        };
    }

    let ancestors: &[String] = host
        .group_id
        .as_deref()
        .and_then(|gid| ctx.group_ancestors.get(gid))
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    // 1. Explicit denylist always wins over allowlist
    if client
        .policy
        .denied_host_ids
        .iter()
        .any(|id| id == &host.id)
        || ancestors
            .iter()
            .any(|gid| client.policy.denied_group_ids.iter().any(|d| d == gid))
    {
        return HostTargetAccess::Denied {
            code: "MCP_TARGET_DENIED",
            reason: format!(
                "MCP client '{}' is explicitly denied access to target host by host/group policy",
                client.client_name
            ),
        };
    }

    // 2. Allowlist mode requires explicit host or ancestor group membership
    if client.policy.target_scope_mode == McpTargetScopeMode::Allowlist {
        let allowed = client
            .policy
            .allowed_host_ids
            .iter()
            .any(|id| id == &host.id)
            || ancestors
                .iter()
                .any(|gid| client.policy.allowed_group_ids.iter().any(|a| a == gid));
        if !allowed {
            return HostTargetAccess::Denied {
                code: "MCP_TARGET_DENIED",
                reason: format!(
                    "MCP client '{}' is restricted to an allowlist that does not include this target",
                    client.client_name
                ),
            };
        }
    }

    // 3. Narrowing-only combination of global PROD policy + ancestor group overrides + host override
    let mut strictest: Option<ProdAccessPolicy> = None;
    let mut prod_caused_deny = false;
    let mut prod_caused_readonly = false;

    if host.effective_environment.is_prod() {
        strictest = Some(client.policy.prod_access);
        if client.policy.prod_access == ProdAccessPolicy::Deny {
            prod_caused_deny = true;
        } else if client.policy.prod_access == ProdAccessPolicy::Readonly {
            prod_caused_readonly = true;
        }
    }

    for gid in ancestors {
        if let Some(&rule) = client.policy.group_overrides.get(gid) {
            strictest = Some(strictest.map_or(rule, |s| s.strictest(rule)));
        }
    }
    if let Some(&rule) = client.policy.host_overrides.get(&host.id) {
        strictest = Some(strictest.map_or(rule, |s| s.strictest(rule)));
    }

    if strictest == Some(ProdAccessPolicy::Deny) {
        if prod_caused_deny {
            return HostTargetAccess::Denied {
                code: "PROD_ACCESS_DENIED",
                reason: format!(
                    "MCP client '{}' has prodAccess=deny and cannot access PROD host '{}'",
                    client.client_name, host.label
                ),
            };
        }
        return HostTargetAccess::Denied {
            code: "MCP_TARGET_DENIED",
            reason: format!(
                "MCP client '{}' is denied access to target host by host/group override",
                client.client_name
            ),
        };
    }

    HostTargetAccess::Allowed {
        forced_rule: strictest,
        readonly_from_prod: prod_caused_readonly && strictest == Some(ProdAccessPolicy::Readonly),
    }
}

pub fn is_host_visible_to_client(
    client: &McpClientRecord,
    host: &HostRecord,
    ctx: &McpVisibilityContext,
) -> bool {
    matches!(
        evaluate_host_target_access(client, host, ctx),
        HostTargetAccess::Allowed { .. }
    )
}

pub fn is_group_visible_to_client(
    client: &McpClientRecord,
    group: &GroupRecord,
    ctx: &McpVisibilityContext,
) -> bool {
    if client.policy_corrupted {
        return false;
    }
    if client.policy.prod_access == ProdAccessPolicy::Deny && !is_group_visible_to_deny(group) {
        return false;
    }
    let ancestors: &[String] = ctx
        .group_ancestors
        .get(&group.id)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if ancestors.iter().any(|gid| {
        client.policy.denied_group_ids.iter().any(|d| d == gid)
            || client.policy.group_overrides.get(gid) == Some(&ProdAccessPolicy::Deny)
    }) {
        return false;
    }
    if client.policy.target_scope_mode == McpTargetScopeMode::Allowlist {
        // Group is visible if itself/an ancestor is explicitly allowed, OR if it is an ancestor
        // of an allowed group or an allowed visible host (keeps parent path coherent without leaking siblings).
        if ancestors
            .iter()
            .any(|gid| client.policy.allowed_group_ids.iter().any(|a| a == gid))
        {
            return true;
        }
        let is_ancestor_of_allowed_group = client.policy.allowed_group_ids.iter().any(|agid| {
            ctx.group_ancestors
                .get(agid)
                .is_some_and(|chain| chain.iter().any(|x| x == &group.id))
        });
        if is_ancestor_of_allowed_group {
            return true;
        }
        let has_visible_descendant_host = ctx.hosts_by_id.values().any(|h| {
            h.group_id.as_deref().is_some_and(|hgid| {
                ctx.group_ancestors
                    .get(hgid)
                    .is_some_and(|chain| chain.iter().any(|x| x == &group.id))
            }) && is_host_visible_to_client(client, h, ctx)
        });
        return has_visible_descendant_host;
    }
    true
}

pub fn is_session_visible_to_client(
    client: &McpClientRecord,
    info: &SessionInfo,
    ctx: &McpVisibilityContext,
) -> bool {
    if client.policy_corrupted || info.private_mode {
        return false;
    }
    if info.kind == SessionKind::Local && info.host_id.is_none() {
        return client.policy.allow_local_sessions;
    }
    if let Some(hid) = info.host_id.as_deref() {
        if let Some(host) = ctx.hosts_by_id.get(hid) {
            return is_host_visible_to_client(client, host, ctx);
        }
        // Deleted host: fail-closed when client has target restrictions or prod_access=deny
        if client.policy.has_target_restrictions() {
            return false;
        }
        return client.policy.prod_access != ProdAccessPolicy::Deny
            || is_session_visible_to_deny(info, &ctx.host_gov);
    }
    // Ad-hoc unmanaged remote session (no host_id): fail-closed under Allowlist
    if client.policy.target_scope_mode == McpTargetScopeMode::Allowlist {
        return false;
    }
    client.policy.prod_access != ProdAccessPolicy::Deny
        || is_session_visible_to_deny(info, &ctx.host_gov)
}

pub fn is_sftp_visible_to_client(
    client: &McpClientRecord,
    info: &SftpSessionInfo,
    ctx: &McpVisibilityContext,
) -> bool {
    if client.policy_corrupted {
        return false;
    }
    if let Some(hid) = info.host_id.as_deref() {
        if let Some(host) = ctx.hosts_by_id.get(hid) {
            return is_host_visible_to_client(client, host, ctx);
        }
        if client.policy.has_target_restrictions() {
            return false;
        }
        return client.policy.prod_access != ProdAccessPolicy::Deny
            || is_sftp_visible_to_deny(info, &ctx.host_gov);
    }
    if client.policy.target_scope_mode == McpTargetScopeMode::Allowlist {
        return false;
    }
    client.policy.prod_access != ProdAccessPolicy::Deny
        || is_sftp_visible_to_deny(info, &ctx.host_gov)
}

pub fn is_pf_rule_visible_to_client(
    client: &McpClientRecord,
    rule: &PortForwardRuleRecord,
    ctx: &McpVisibilityContext,
) -> bool {
    if client.policy_corrupted {
        return false;
    }
    if let Some(host) = ctx.hosts_by_id.get(&rule.host_id) {
        return is_host_visible_to_client(client, host, ctx);
    }
    if client.policy.has_target_restrictions() {
        return false;
    }
    client.policy.prod_access != ProdAccessPolicy::Deny
        || is_pf_rule_visible_to_deny(rule, &ctx.host_gov)
}

/// Dual historical-snapshot + current fine-grained visibility predicate for `command_history` rows.
pub fn is_history_record_visible_to_client(
    client: &McpClientRecord,
    entry: &CommandHistoryRecord,
    ctx: &McpVisibilityContext,
) -> bool {
    if client.policy_corrupted {
        return false;
    }
    if client.policy.prod_access == ProdAccessPolicy::Deny
        && !is_history_record_visible_to_deny(entry, &ctx.host_gov)
    {
        return false;
    }
    if let Some(hid) = entry.host_id.as_deref() {
        if let Some(host) = ctx.hosts_by_id.get(hid) {
            return is_host_visible_to_client(client, host, ctx);
        }
        // Deleted host: fail-closed whenever fine-grained restrictions are active
        return !client.policy.has_target_restrictions();
    }
    let snap = parse_env_snapshot(entry.environment.as_deref());
    if snap == Some(TargetRiskEnv::Local) {
        return client.policy.allow_local_sessions;
    }
    // Unattributed row (no host_id, not local): fail-closed under Allowlist
    client.policy.target_scope_mode != McpTargetScopeMode::Allowlist
}

/// Dual historical-snapshot + current fine-grained visibility predicate for `session_logs` rows.
pub fn is_session_log_visible_to_client(
    client: &McpClientRecord,
    log: &SessionLogRecord,
    ctx: &McpVisibilityContext,
) -> bool {
    if client.policy_corrupted {
        return false;
    }
    if client.policy.prod_access == ProdAccessPolicy::Deny
        && !is_session_log_visible_to_deny(log, &ctx.host_gov)
    {
        return false;
    }
    if let Some(hid) = log.host_id.as_deref() {
        if let Some(host) = ctx.hosts_by_id.get(hid) {
            return is_host_visible_to_client(client, host, ctx);
        }
        return !client.policy.has_target_restrictions();
    }
    let snap = parse_env_snapshot(log.environment.as_deref());
    if snap == Some(TargetRiskEnv::Local) || log.session_kind == "local" {
        return client.policy.allow_local_sessions;
    }
    client.policy.target_scope_mode != McpTargetScopeMode::Allowlist
}

/// Build `host_id -> ResolvedHostGovernance` in one pass from SQLite.
pub fn build_host_governance_map(store: &Store) -> HashMap<String, ResolvedHostGovernance> {
    let hosts = store.list_hosts().unwrap_or_default();
    let mut map = HashMap::with_capacity(hosts.len());
    for h in hosts {
        map.insert(
            h.id.clone(),
            ResolvedHostGovernance {
                environment: h.effective_environment,
                protection_mode: h.effective_protection_mode,
                environment_source: if h.environment.is_some() {
                    "host".into()
                } else {
                    "inherited".into()
                },
                protection_source: if h.protection_mode.is_some() {
                    "host".into()
                } else {
                    "inherited".into()
                },
                is_unclassified: h.environment.is_none()
                    && h.effective_environment == HostEnvironment::Unknown,
            },
        );
    }
    map
}

pub fn parse_env_snapshot(raw: Option<&str>) -> Option<TargetRiskEnv> {
    match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("local") => Some(TargetRiskEnv::Local),
        Some("dev") => Some(TargetRiskEnv::Dev),
        Some("staging") => Some(TargetRiskEnv::Staging),
        Some("unknown") => Some(TargetRiskEnv::Unknown),
        Some("prod") => Some(TargetRiskEnv::Prod),
        _ => None,
    }
}

/// Fail-closed visibility predicate for `command_history` rows when `prod_access == Deny`.
/// Enforces `max(historical_snapshot, current_host_env)`:
/// - Any row snapshotted as `"prod"` is hidden even if the host was later changed to `dev` or deleted.
/// - Any row whose current host is `Prod` is hidden even if snapshotted earlier as `dev`.
/// - Legacy rows with `environment IS NULL` are hidden unless their `host_id` still exists and is
///   explicitly classified as non-`Prod` and non-`Unknown` (`Dev` or `Staging`).
pub fn is_history_record_visible_to_deny(
    entry: &CommandHistoryRecord,
    host_gov: &HashMap<String, ResolvedHostGovernance>,
) -> bool {
    let snap = parse_env_snapshot(entry.environment.as_deref());
    if snap == Some(TargetRiskEnv::Prod) {
        return false;
    }
    if let Some(hid) = entry.host_id.as_deref() {
        match host_gov.get(hid) {
            Some(gov) => {
                if gov.environment.is_prod() {
                    return false;
                }
                if snap.is_none() && gov.environment == HostEnvironment::Unknown {
                    return false;
                }
                true
            }
            None => {
                // Host deleted: only visible if historical snapshot proves non-PROD.
                snap.is_some()
            }
        }
    } else {
        // No host_id: fail-closed unless historical snapshot explicitly proves non-PROD (e.g. "local", "dev", "staging", "unknown").
        snap.is_some()
    }
}

/// Fail-closed visibility predicate for `session_logs` rows when `prod_access == Deny`.
pub fn is_session_log_visible_to_deny(
    log: &SessionLogRecord,
    host_gov: &HashMap<String, ResolvedHostGovernance>,
) -> bool {
    let snap = parse_env_snapshot(log.environment.as_deref());
    if snap == Some(TargetRiskEnv::Prod) {
        return false;
    }
    if let Some(hid) = log.host_id.as_deref() {
        match host_gov.get(hid) {
            Some(gov) => {
                if gov.environment.is_prod() {
                    return false;
                }
                if snap.is_none() && gov.environment == HostEnvironment::Unknown {
                    return false;
                }
                true
            }
            None => snap.is_some(),
        }
    } else if snap.is_none() {
        // Legacy v0.1 log without host_id and without env snapshot: only local terminal logs are verifiably non-PROD.
        log.session_kind == "local"
    } else {
        true
    }
}

pub fn resolve_session_risk(
    info: &SessionInfo,
    host_gov: &HashMap<String, ResolvedHostGovernance>,
) -> (TargetRiskEnv, HostProtectionMode) {
    if let Some(hid) = info.host_id.as_deref()
        && let Some(gov) = host_gov.get(hid)
    {
        return (
            TargetRiskEnv::from_host_env(gov.environment),
            gov.protection_mode,
        );
    }
    if info.kind == SessionKind::Local && info.host_id.is_none() {
        return (TargetRiskEnv::Local, HostProtectionMode::Standard);
    }
    let env = suggest_environment_from_text(&info.title)
        .map(TargetRiskEnv::from_host_env)
        .unwrap_or(TargetRiskEnv::Unknown);
    (env, HostProtectionMode::Standard)
}

pub fn resolve_sftp_risk(
    info: &SftpSessionInfo,
    host_gov: &HashMap<String, ResolvedHostGovernance>,
) -> (TargetRiskEnv, HostProtectionMode) {
    if let Some(hid) = info.host_id.as_deref()
        && let Some(gov) = host_gov.get(hid)
    {
        return (
            TargetRiskEnv::from_host_env(gov.environment),
            gov.protection_mode,
        );
    }
    let env = suggest_environment_from_text(&info.label)
        .map(TargetRiskEnv::from_host_env)
        .unwrap_or(TargetRiskEnv::Unknown);
    (env, HostProtectionMode::Standard)
}

pub fn is_session_visible_to_deny(
    info: &SessionInfo,
    host_gov: &HashMap<String, ResolvedHostGovernance>,
) -> bool {
    !resolve_session_risk(info, host_gov).0.is_prod()
}

pub fn is_sftp_visible_to_deny(
    info: &SftpSessionInfo,
    host_gov: &HashMap<String, ResolvedHostGovernance>,
) -> bool {
    !resolve_sftp_risk(info, host_gov).0.is_prod()
}

pub fn is_pf_rule_visible_to_deny(
    rule: &PortForwardRuleRecord,
    host_gov: &HashMap<String, ResolvedHostGovernance>,
) -> bool {
    host_gov
        .get(&rule.host_id)
        .is_none_or(|g| !g.environment.is_prod())
}

pub fn is_group_visible_to_deny(g: &GroupRecord) -> bool {
    !g.effective_environment.is_prod()
}

pub fn db_contains_prod_inventory(store: &Store) -> bool {
    let has_prod_host = store
        .list_hosts()
        .map(|hosts| hosts.iter().any(|h| h.effective_environment.is_prod()))
        .unwrap_or(false);
    if has_prod_host {
        return true;
    }
    store
        .list_groups()
        .map(|groups| groups.iter().any(|g| g.effective_environment.is_prod()))
        .unwrap_or(false)
}

fn target_from_host(
    store: &Store,
    client: &McpClientRecord,
    h: &HostRecord,
    ctx: &McpVisibilityContext,
) -> ResolvedMcpTarget {
    let disp = h
        .group_id
        .as_deref()
        .and_then(|gid| ctx.group_path_map.get(gid))
        .map(|(_, p)| format!("{p}/{}", h.label))
        .unwrap_or_else(|| h.label.clone());
    let forced_policy = match evaluate_host_target_access(client, h, ctx) {
        HostTargetAccess::Allowed { forced_rule, .. } => forced_rule,
        HostTargetAccess::Denied { .. } => Some(ProdAccessPolicy::Deny),
    };
    let connection_identity_hash = ConnectionIdentitySnapshot::for_host(store, &h.id)
        .ok()
        .map(|s| s.identity_hash);
    ResolvedMcpTarget {
        host_id: Some(h.id.clone()),
        session_id: None,
        sftp_id: None,
        rule_id: None,
        log_id: None,
        display_label: disp,
        env: TargetRiskEnv::from_host_env(h.effective_environment),
        protection: h.effective_protection_mode,
        is_local: false,
        forced_policy,
        connection_identity_hash,
    }
}

fn forced_policy_for_host_id(
    client: &McpClientRecord,
    host_id: Option<&str>,
    ctx: &McpVisibilityContext,
) -> Option<ProdAccessPolicy> {
    let hid = host_id?;
    let host = ctx.hosts_by_id.get(hid)?;
    match evaluate_host_target_access(client, host, ctx) {
        HostTargetAccess::Allowed { forced_rule, .. } => forced_rule,
        HostTargetAccess::Denied { .. } => Some(ProdAccessPolicy::Deny),
    }
}

/// Unified single-pass target resolver for ALL MCP tools (including explicit `sessionIds`,
/// `hostId`/`label`+`group`, cluster filters, `sftpId`, `ruleId`, `logId`, local sessions, and config bundles).
pub fn resolve_mcp_targets(
    store: &Store,
    sessions: &SessionManager,
    sftp: &SftpManager,
    client: &McpClientRecord,
    tool: &str,
    args: &serde_json::Value,
) -> Result<ResolvedMcpTargets, (&'static str, String)> {
    let ctx = McpVisibilityContext::build(store);
    let host_gov = &ctx.host_gov;
    let mut out = ResolvedMcpTargets::default();

    match tool {
        "open_local_terminal" => {
            out.targets.push(ResolvedMcpTarget {
                host_id: None,
                session_id: None,
                sftp_id: None,
                rule_id: None,
                log_id: None,
                display_label: "local-terminal".into(),
                env: TargetRiskEnv::Local,
                protection: HostProtectionMode::Standard,
                is_local: true,
                forced_policy: None,
                connection_identity_hash: None,
            });
            out.total_matched = 1;
        }
        "get_host" | "get_host_knowledge" | "connect_host" => {
            let host_id = args.get("hostId").and_then(|v| v.as_str());
            let label = args.get("label").and_then(|v| v.as_str());
            let group = args.get("group").and_then(|v| v.as_str());
            let vis = |h: &HostRecord| is_host_visible_to_client(client, h, &ctx);
            let h = resolve_host_for_mcp_filtered(
                store,
                host_id,
                label,
                group,
                &ctx.group_path_map,
                Some(&vis),
            )?;
            out.targets.push(target_from_host(store, client, &h, &ctx));
            out.host_records.push(h);
            out.group_path_map = ctx.group_path_map;
            out.total_matched = 1;
        }
        "open_sftp" | "tmux_list_sessions" | "tmux_capture_pane" | "tmux_send_keys" => {
            let host_id_arg = args.get("hostId").and_then(|v| v.as_str());
            let label_arg = args.get("label").and_then(|v| v.as_str());
            let group_arg = args.get("group").and_then(|v| v.as_str());
            let reuse_sid_arg = args
                .get("reuseSessionId")
                .or_else(|| args.get("sessionId"))
                .and_then(|v| v.as_str());
            if let Some(rsid) = reuse_sid_arg
                && let Ok(s) = sessions.get_session(rsid)
                && s.private_mode
            {
                return Err(("NOT_FOUND", format!("session '{rsid}' not found")));
            }
            let inferred_host_id: Option<String> = if host_id_arg.is_none()
                && label_arg.is_none()
                && let Some(rsid) = reuse_sid_arg
            {
                sessions.get_session(rsid).ok().and_then(|s| s.host_id)
            } else {
                None
            };
            let vis = |h: &HostRecord| is_host_visible_to_client(client, h, &ctx);
            let h = resolve_host_for_mcp_filtered(
                store,
                host_id_arg.or(inferred_host_id.as_deref()),
                label_arg,
                group_arg,
                &ctx.group_path_map,
                Some(&vis),
            )?;
            out.targets.push(target_from_host(store, client, &h, &ctx));
            out.host_records.push(h);
            out.group_path_map = ctx.group_path_map;
            out.total_matched = 1;
        }
        "read_terminal_output"
        | "wait_for_session"
        | "get_host_stats"
        | "focus_session"
        | "close_session"
        | "resize_session"
        | "send_input"
        | "send_and_expect"
        | "run_command" => {
            let Some(sid) = args
                .get("sessionId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(("INVALID_ARGUMENT", "missing sessionId".into()));
            };
            if let Ok(info) = sessions.get_session(sid) {
                // v0.6.0 CR P1-04: Private sessions are completely invisible to MCP even when the
                // client already knew the sessionId before privacy mode was enabled.
                if info.private_mode {
                    return Err(("NOT_FOUND", format!("session '{sid}' not found")));
                }
                let (env, prot) = resolve_session_risk(&info, host_gov);
                let is_local = info.kind == SessionKind::Local && info.host_id.is_none();
                let forced_policy =
                    forced_policy_for_host_id(client, info.host_id.as_deref(), &ctx);
                let connection_identity_hash = info
                    .host_id
                    .as_deref()
                    .and_then(|hid| ConnectionIdentitySnapshot::for_host(store, hid).ok())
                    .map(|s| s.identity_hash);
                out.targets.push(ResolvedMcpTarget {
                    host_id: info.host_id.clone(),
                    session_id: Some(info.session_id.clone()),
                    sftp_id: None,
                    rule_id: None,
                    log_id: None,
                    display_label: info.title.clone(),
                    env,
                    protection: prot,
                    is_local,
                    forced_policy,
                    connection_identity_hash,
                });
                out.explicit_session_ids.push(sid.to_string());
                out.total_matched = 1;
            }
        }
        "get_group_stats" | "broadcast_command" => {
            let explicit_sids = dedup_non_empty_strings(args.get("sessionIds"));
            if !explicit_sids.is_empty() {
                out.explicit_session_ids = explicit_sids.clone();
                out.total_matched = explicit_sids.len();
                for sid in explicit_sids {
                    if let Ok(info) = sessions.get_session(&sid) {
                        if info.private_mode {
                            return Err(("NOT_FOUND", format!("session '{sid}' not found")));
                        }
                        let (env, prot) = resolve_session_risk(&info, host_gov);
                        let is_local = info.kind == SessionKind::Local && info.host_id.is_none();
                        let forced_policy =
                            forced_policy_for_host_id(client, info.host_id.as_deref(), &ctx);
                        let connection_identity_hash = info
                            .host_id
                            .as_deref()
                            .and_then(|hid| ConnectionIdentitySnapshot::for_host(store, hid).ok())
                            .map(|s| s.identity_hash);
                        out.targets.push(ResolvedMcpTarget {
                            host_id: info.host_id.clone(),
                            session_id: Some(info.session_id.clone()),
                            sftp_id: None,
                            rule_id: None,
                            log_id: None,
                            display_label: info.title.clone(),
                            env,
                            protection: prot,
                            is_local,
                            forced_policy,
                            connection_identity_hash,
                        });
                    }
                }
            } else {
                let (selected, all_matched, total_matched, gmap, group_arg) =
                    select_cluster_hosts_from_args_full(store, args, 12)?;
                // Evaluate EVERY matched host (before maxHosts pagination) so unauthorized targets
                // cannot slip past truncation.
                for h in &all_matched {
                    out.targets.push(target_from_host(store, client, h, &ctx));
                }
                out.host_records = selected;
                out.group_path_map = gmap;
                out.group_arg = group_arg;
                out.total_matched = total_matched;
            }
        }
        "open_group_split" | "broadcast_sftp_patch" => {
            let default_max = if tool == "open_group_split" { 6 } else { 12 };
            let (selected, all_matched, total_matched, gmap, group_arg) =
                select_cluster_hosts_from_args_full(store, args, default_max)?;
            for h in &all_matched {
                out.targets.push(target_from_host(store, client, h, &ctx));
            }
            out.host_records = selected;
            out.group_path_map = gmap;
            out.group_arg = group_arg;
            out.total_matched = total_matched;
        }
        "close_sftp" | "sftp_list" | "sftp_read_file" | "sftp_write_file" | "sftp_patch_file" => {
            let Some(sftp_id) = args
                .get("sftpId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(("INVALID_ARGUMENT", "missing sftpId".into()));
            };
            if let Some(info) = sftp
                .list_sessions()
                .into_iter()
                .find(|s| s.sftp_id == sftp_id)
            {
                let (env, prot) = resolve_sftp_risk(&info, host_gov);
                let forced_policy =
                    forced_policy_for_host_id(client, info.host_id.as_deref(), &ctx);
                let connection_identity_hash = info
                    .host_id
                    .as_deref()
                    .and_then(|hid| ConnectionIdentitySnapshot::for_host(store, hid).ok())
                    .map(|s| s.identity_hash);
                out.targets.push(ResolvedMcpTarget {
                    host_id: info.host_id.clone(),
                    session_id: None,
                    sftp_id: Some(info.sftp_id.clone()),
                    rule_id: None,
                    log_id: None,
                    display_label: info.label.clone(),
                    env,
                    protection: prot,
                    is_local: false,
                    forced_policy,
                    connection_identity_hash,
                });
                out.total_matched = 1;
            }
        }
        "start_port_forward" | "stop_port_forward" => {
            let Some(rule_id) = args
                .get("ruleId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(("INVALID_ARGUMENT", "missing ruleId".into()));
            };
            let rule = store
                .list_port_forward_rules()
                .map_err(|e| ("STORAGE_ERROR", e.to_string()))?
                .into_iter()
                .find(|r| r.id == rule_id);
            if let Some(r) = rule {
                let (env, prot) = host_gov
                    .get(&r.host_id)
                    .map(|g| {
                        (
                            TargetRiskEnv::from_host_env(g.environment),
                            g.protection_mode,
                        )
                    })
                    .unwrap_or((TargetRiskEnv::Unknown, HostProtectionMode::Standard));
                let host_lbl = store
                    .get_host(&r.host_id)
                    .map(|h| h.label)
                    .unwrap_or_else(|_| r.host_id.clone());
                let forced_policy = forced_policy_for_host_id(client, Some(&r.host_id), &ctx);
                let connection_identity_hash =
                    ConnectionIdentitySnapshot::for_host(store, &r.host_id)
                        .ok()
                        .map(|s| s.identity_hash);
                out.targets.push(ResolvedMcpTarget {
                    host_id: Some(r.host_id.clone()),
                    session_id: None,
                    sftp_id: None,
                    rule_id: Some(r.id.clone()),
                    log_id: None,
                    display_label: format!("{host_lbl} ({}:{})", r.bind_address, r.local_port),
                    env,
                    protection: prot,
                    is_local: false,
                    forced_policy,
                    connection_identity_hash,
                });
                out.resolved_pf_rule = Some(r);
                out.total_matched = 1;
            }
        }
        "read_session_log" => {
            let Some(log_id) = args
                .get("logId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(("INVALID_ARGUMENT", "missing logId".into()));
            };
            if let Ok(logs) = list_session_logs(store)
                && let Some(meta) = logs.into_iter().find(|l| l.id == log_id)
            {
                let is_local = meta.host_id.is_none()
                    && (parse_env_snapshot(meta.environment.as_deref())
                        == Some(TargetRiskEnv::Local)
                        || meta.session_kind == "local");
                let env = if !is_session_log_visible_to_deny(&meta, host_gov) {
                    TargetRiskEnv::Prod
                } else if is_local {
                    TargetRiskEnv::Local
                } else {
                    parse_env_snapshot(meta.environment.as_deref()).unwrap_or(TargetRiskEnv::Dev)
                };
                let forced_policy =
                    forced_policy_for_host_id(client, meta.host_id.as_deref(), &ctx);
                out.targets.push(ResolvedMcpTarget {
                    host_id: meta.host_id.clone(),
                    session_id: None,
                    sftp_id: None,
                    rule_id: None,
                    log_id: Some(meta.id),
                    display_label: meta.host_label,
                    env,
                    protection: HostProtectionMode::Standard,
                    is_local,
                    forced_policy,
                    connection_identity_hash: None,
                });
                out.total_matched = 1;
            }
        }
        "search_command_history" => {
            if let Some(hid) = args
                .get("hostId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let env = match host_gov.get(hid) {
                    Some(g) => TargetRiskEnv::from_host_env(g.environment),
                    None => {
                        let has_restricted = store
                            .search_command_history(None, Some(hid), 50)
                            .map(|rows| {
                                rows.iter()
                                    .any(|r| !is_history_record_visible_to_deny(r, host_gov))
                            })
                            .unwrap_or(true);
                        if has_restricted {
                            TargetRiskEnv::Prod
                        } else {
                            TargetRiskEnv::Unknown
                        }
                    }
                };
                let forced_policy = forced_policy_for_host_id(client, Some(hid), &ctx);
                out.targets.push(ResolvedMcpTarget {
                    host_id: Some(hid.to_string()),
                    session_id: None,
                    sftp_id: None,
                    rule_id: None,
                    log_id: None,
                    display_label: format!("history:{hid}"),
                    env,
                    protection: HostProtectionMode::Standard,
                    is_local: false,
                    forced_policy,
                    connection_identity_hash: None,
                });
                out.total_matched = 1;
            }
        }
        "export_config" => {
            if db_contains_prod_inventory(store) {
                out.targets.push(ResolvedMcpTarget {
                    host_id: None,
                    session_id: None,
                    sftp_id: None,
                    rule_id: None,
                    log_id: None,
                    display_label: "config_bundle (contains PROD hosts)".into(),
                    env: TargetRiskEnv::Prod,
                    protection: HostProtectionMode::Standard,
                    is_local: false,
                    forced_policy: None,
                    connection_identity_hash: None,
                });
                out.total_matched = 1;
            }
        }
        "import_config" => {
            let bundle_has_prod = args
                .get("bundlePath")
                .and_then(|v| v.as_str())
                .map(Path::new)
                .map(|p| crate::bundle::bundle_contains_prod_inventory(p, None).unwrap_or(true))
                .unwrap_or(false);
            if db_contains_prod_inventory(store) || bundle_has_prod {
                out.targets.push(ResolvedMcpTarget {
                    host_id: None,
                    session_id: None,
                    sftp_id: None,
                    rule_id: None,
                    log_id: None,
                    display_label: "config_bundle (PROD inventory present)".into(),
                    env: TargetRiskEnv::Prod,
                    protection: HostProtectionMode::Standard,
                    is_local: false,
                    forced_policy: None,
                    connection_identity_hash: None,
                });
                out.total_matched = 1;
            }
        }
        _ => {}
    }

    Ok(out)
}

/// Evaluate unified MCP policy (`policy_corrupted` × fine-grained host/group rules ×
/// `ProdAccessPolicy` × `HostProtectionMode` × `McpToolAccessClass`) against a resolved target set.
pub fn evaluate_mcp_policy(
    store: &Store,
    client: &McpClientRecord,
    tool: &str,
    args: &serde_json::Value,
    resolved: &ResolvedMcpTargets,
) -> McpPolicyDecision {
    // 0. Corrupted persisted policy JSON ALWAYS fails closed!
    if client.policy_corrupted {
        return McpPolicyDecision::Deny {
            code: "MCP_POLICY_CORRUPTED",
            message: format!(
                "MCP client '{}' has corrupted policy JSON; repair policy in Settings -> MCP before executing '{}'",
                client.client_name, tool
            ),
        };
    }

    let class = classify_mcp_tool_with_args(tool, args);
    let mutating = matches!(
        class,
        McpToolAccessClass::HostWriteOrExec
            | McpToolAccessClass::TransportOpenOrResize
            | McpToolAccessClass::TransportClose
            | McpToolAccessClass::ConfigBundle
    );

    // 1. Restricted clients cannot use full config bundle export/import (prevents inventory exfil)
    if class == McpToolAccessClass::ConfigBundle && client.policy.has_target_restrictions() {
        return McpPolicyDecision::Deny {
            code: "MCP_RESTRICTED_CLIENT_BUNDLE_DENIED",
            message: format!(
                "MCP client '{}' has host/group target restrictions and cannot invoke full-bundle '{}'",
                client.client_name, tool
            ),
        };
    }

    // 2. Per-target fine-grained host/group & local-session authorization (Deny-Wins & Narrowing-Only)
    let ctx = McpVisibilityContext::build(store);
    let mut any_forced_approve = false;
    let mut denied_non_prod_count = 0usize;
    let mut denied_prod_labels: Vec<String> = Vec::new();
    let mut readonly_blocked_non_prod: Vec<String> = Vec::new();
    let mut readonly_blocked_prod: Vec<String> = Vec::new();

    for t in &resolved.targets {
        if t.is_local || t.env == TargetRiskEnv::Local {
            if !client.policy.allow_local_sessions {
                return McpPolicyDecision::Deny {
                    code: "MCP_TARGET_DENIED",
                    message: format!(
                        "MCP client '{}' is not permitted to access local terminal sessions",
                        client.client_name
                    ),
                };
            }
            continue;
        }

        if let Some(ref hid) = t.host_id {
            match ctx.hosts_by_id.get(hid) {
                Some(host) => match evaluate_host_target_access(client, host, &ctx) {
                    HostTargetAccess::Denied { code, .. } => {
                        if code == "PROD_ACCESS_DENIED" {
                            denied_prod_labels.push(t.display_label.clone());
                        } else {
                            denied_non_prod_count += 1;
                        }
                    }
                    HostTargetAccess::Allowed {
                        forced_rule,
                        readonly_from_prod,
                    } => match forced_rule {
                        Some(ProdAccessPolicy::Readonly) => {
                            let blocked_readonly = match class {
                                McpToolAccessClass::ListFiltered
                                | McpToolAccessClass::ExplicitReadonly
                                | McpToolAccessClass::LocalOnly => false,
                                McpToolAccessClass::ConfigBundle if tool == "export_config" => {
                                    false
                                }
                                _ => true,
                            };
                            if blocked_readonly {
                                if readonly_from_prod {
                                    readonly_blocked_prod.push(t.display_label.clone());
                                } else {
                                    readonly_blocked_non_prod.push(t.display_label.clone());
                                }
                            }
                        }
                        Some(ProdAccessPolicy::Approve) => {
                            any_forced_approve = true;
                        }
                        Some(ProdAccessPolicy::Deny) => {
                            denied_non_prod_count += 1;
                        }
                        None => {}
                    },
                },
                None => {
                    // Deleted host: fail-closed when client has target restrictions
                    if client.policy.has_target_restrictions() {
                        denied_non_prod_count += 1;
                    }
                }
            }
        } else if (t.session_id.is_some() || t.sftp_id.is_some() || t.log_id.is_some())
            && client.policy.target_scope_mode == McpTargetScopeMode::Allowlist
        {
            // Unmanaged ad-hoc remote session / unattributed log cannot prove allowlist membership
            denied_non_prod_count += 1;
        }
    }

    if denied_non_prod_count > 0 {
        return McpPolicyDecision::Deny {
            code: "MCP_TARGET_DENIED",
            message: format!(
                "MCP client '{}' denied: {} target(s) are outside this client's authorized host/group policy",
                client.client_name, denied_non_prod_count
            ),
        };
    }
    if !denied_prod_labels.is_empty() {
        return McpPolicyDecision::Deny {
            code: "PROD_ACCESS_DENIED",
            message: format!(
                "MCP client '{}' has prodAccess=deny and cannot access PROD target(s): {}",
                client.client_name,
                denied_prod_labels.join(", ")
            ),
        };
    }
    if !readonly_blocked_prod.is_empty() {
        return McpPolicyDecision::Deny {
            code: "PROD_ACCESS_DENIED",
            message: format!(
                "MCP client '{}' has prodAccess=readonly and cannot invoke '{}' on PROD target(s): {}",
                client.client_name,
                tool,
                readonly_blocked_prod.join(", ")
            ),
        };
    }
    if !readonly_blocked_non_prod.is_empty() {
        return McpPolicyDecision::Deny {
            code: "MCP_TARGET_READONLY_DENIED",
            message: format!(
                "MCP client '{}' has readonly override and cannot invoke '{}' on target(s): {}",
                client.client_name,
                tool,
                readonly_blocked_non_prod.join(", ")
            ),
        };
    }

    let has_prod = resolved.has_prod();
    let has_unknown = resolved.has_unknown();
    let max_prot = resolved.max_protection();

    // 3. Global client PROD access policy checks (covers config bundles, deleted PROD logs/history,
    //    and ad-hoc PROD sessions without a saved host record).
    match client.policy.prod_access {
        ProdAccessPolicy::Deny => {
            if has_prod {
                return McpPolicyDecision::Deny {
                    code: "PROD_ACCESS_DENIED",
                    message: format!(
                        "MCP client '{}' has prodAccess=deny and cannot access PROD target(s): {}",
                        client.client_name,
                        resolved.affected_host_labels().join(", ")
                    ),
                };
            }
        }
        ProdAccessPolicy::Readonly => {
            if has_prod {
                match class {
                    McpToolAccessClass::ListFiltered | McpToolAccessClass::ExplicitReadonly => {}
                    McpToolAccessClass::ConfigBundle if tool == "export_config" => {}
                    McpToolAccessClass::TransportOpenOrResize
                    | McpToolAccessClass::TransportClose
                    | McpToolAccessClass::HostWriteOrExec
                    | McpToolAccessClass::ConfigBundle => {
                        return McpPolicyDecision::Deny {
                            code: "PROD_ACCESS_DENIED",
                            message: format!(
                                "MCP client '{}' has prodAccess=readonly and cannot invoke '{}' on PROD target(s): {}",
                                client.client_name,
                                tool,
                                resolved.affected_host_labels().join(", ")
                            ),
                        };
                    }
                    McpToolAccessClass::LocalOnly => {}
                }
            }
        }
        ProdAccessPolicy::Approve => {}
    }

    // 4. Host dual-tier protection mode enforcement (NEVER bypassed by `is_safe_readonly_command`,
    //    `approval_policy=auto`, `trusted_clients`, or human GUI temporary unlocks!)
    if max_prot.is_protected() {
        let prot_code = if max_prot == HostProtectionMode::StrictReadonly {
            "HOST_STRICT_READONLY_DENIED"
        } else {
            "HOST_PROTECTED_DENIED"
        };
        let blocked_by_protection = match class {
            McpToolAccessClass::HostWriteOrExec | McpToolAccessClass::TransportClose => true,
            McpToolAccessClass::TransportOpenOrResize => {
                tool == "open_group_split"
                    && args
                        .get("enableBroadcast")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
            }
            McpToolAccessClass::ListFiltered
            | McpToolAccessClass::ExplicitReadonly
            | McpToolAccessClass::ConfigBundle
            | McpToolAccessClass::LocalOnly => false,
        };
        if blocked_by_protection {
            return McpPolicyDecision::Deny {
                code: prot_code,
                message: format!(
                    "Tool '{}' is blocked because target host(s) are in '{}' protection mode: {}",
                    tool,
                    max_prot.as_str(),
                    resolved.affected_host_labels().join(", ")
                ),
            };
        }
    }

    // 5. Determine whether interactive approval is required by governance or target override policy
    let forced_approval = any_forced_approve || resolved.has_forced_approve();
    if mutating && (has_prod || has_unknown || forced_approval) {
        return McpPolicyDecision::RequireApproval {
            has_prod,
            has_unknown,
            forced_approval,
            affected_hosts: resolved.affected_host_labels(),
        };
    }

    McpPolicyDecision::Allow
}

/// Re-verify client authorization, scopes, fine-grained policy, and per-target risk/protection/
/// connection-identity snapshots AFTER interactive UI approval completes (Rev.2 P1-3).
pub fn recheck_policy_after_approval(
    store: &Store,
    sessions: &SessionManager,
    sftp: &SftpManager,
    client_id: &str,
    required_scopes: &[&str],
    tool: &str,
    args: &serde_json::Value,
    original_targets: &ResolvedMcpTargets,
) -> Result<(), (&'static str, String)> {
    let fresh_client = store
        .get_mcp_client_by_id(client_id)
        .map_err(|e| ("STORAGE_ERROR", e.to_string()))?
        .ok_or((
            "POLICY_CHANGED_DURING_APPROVAL",
            "MCP client authorization no longer exists".into(),
        ))?;

    if fresh_client.revoked_at.is_some() {
        return Err((
            "POLICY_CHANGED_DURING_APPROVAL",
            format!(
                "MCP client '{}' was revoked while waiting for approval",
                fresh_client.client_name
            ),
        ));
    }

    if fresh_client.policy_corrupted {
        return Err((
            "POLICY_CHANGED_DURING_APPROVAL",
            format!(
                "MCP client '{}' policy JSON is corrupted",
                fresh_client.client_name
            ),
        ));
    }

    for sc in required_scopes {
        if !fresh_client.scopes.iter().any(|s| s == sc) {
            return Err((
                "POLICY_CHANGED_DURING_APPROVAL",
                format!(
                    "MCP client '{}' lost required scope '{sc}' while waiting for approval",
                    fresh_client.client_name
                ),
            ));
        }
    }

    // Re-evaluate EVERY individual approved target against fresh DB governance & connection identity
    let fresh_ctx = McpVisibilityContext::build(store);
    let fresh_gov = &fresh_ctx.host_gov;
    let mut fresh_targets = ResolvedMcpTargets {
        group_arg: original_targets.group_arg.clone(),
        total_matched: original_targets.total_matched,
        ..Default::default()
    };

    for orig in &original_targets.targets {
        let mut updated = orig.clone();
        if let Some(ref sid) = orig.session_id {
            if let Ok(info) = sessions.get_session(sid) {
                if info.host_id != orig.host_id {
                    return Err((
                        "POLICY_CHANGED_DURING_APPROVAL",
                        format!("Session '{sid}' changed host binding during approval"),
                    ));
                }
                let (env, prot) = resolve_session_risk(&info, fresh_gov);
                updated.env = env;
                updated.protection = prot;
            }
        } else if let Some(ref sftp_id) = orig.sftp_id {
            if let Some(info) = sftp
                .list_sessions()
                .into_iter()
                .find(|s| &s.sftp_id == sftp_id)
            {
                if info.host_id != orig.host_id {
                    return Err((
                        "POLICY_CHANGED_DURING_APPROVAL",
                        format!("SFTP session '{sftp_id}' changed host binding during approval"),
                    ));
                }
                let (env, prot) = resolve_sftp_risk(&info, fresh_gov);
                updated.env = env;
                updated.protection = prot;
            }
        } else if let Some(ref hid) = orig.host_id {
            match fresh_gov.get(hid) {
                Some(g) => {
                    updated.env = TargetRiskEnv::from_host_env(g.environment);
                    updated.protection = g.protection_mode;
                }
                None => {
                    return Err((
                        "POLICY_CHANGED_DURING_APPROVAL",
                        format!("Target host '{hid}' was deleted during approval"),
                    ));
                }
            }
        }

        // Per-target risk escalation check (catches DEV -> PROD escalation even inside a mixed
        // PROD+DEV batch where batch-level `was_prod` was already true!).
        if updated.env > orig.env {
            return Err((
                "POLICY_CHANGED_DURING_APPROVAL",
                format!(
                    "Target '{}' escalated from {} to {} during approval; re-approval required",
                    updated.display_label,
                    orig.env.as_str().to_ascii_uppercase(),
                    updated.env.as_str().to_ascii_uppercase(),
                ),
            ));
        }

        // Per-target protection tightening check
        if updated.protection > orig.protection {
            return Err((
                "POLICY_CHANGED_DURING_APPROVAL",
                format!(
                    "Target '{}' protection tightened from {} to {} during approval",
                    updated.display_label,
                    orig.protection.as_str(),
                    updated.protection.as_str(),
                ),
            ));
        }

        // Per-target connection identity drift check (address/port/proxy/jump chain edited)
        if let (Some(hid), Some(orig_hash)) = (
            orig.host_id.as_deref(),
            orig.connection_identity_hash.as_deref(),
        ) {
            let fresh_hash = ConnectionIdentitySnapshot::for_host(store, hid)
                .map_err(|_| {
                    (
                        "POLICY_CHANGED_DURING_APPROVAL",
                        format!("Target host '{hid}' could not be resolved after approval"),
                    )
                })?
                .identity_hash;
            if fresh_hash != orig_hash {
                return Err((
                    "POLICY_CHANGED_DURING_APPROVAL",
                    format!(
                        "Target '{}' connection configuration changed during approval; re-approval required",
                        updated.display_label
                    ),
                ));
            }
            updated.connection_identity_hash = Some(fresh_hash);
        }

        updated.forced_policy =
            forced_policy_for_host_id(&fresh_client, updated.host_id.as_deref(), &fresh_ctx);
        fresh_targets.targets.push(updated);
    }

    // Re-evaluate full policy with fresh client policy + fresh per-target states
    if let McpPolicyDecision::Deny { message, .. } =
        evaluate_mcp_policy(store, &fresh_client, tool, args, &fresh_targets)
    {
        return Err((
            "POLICY_CHANGED_DURING_APPROVAL",
            format!("Policy tightened during approval: {message}"),
        ));
    }

    Ok(())
}

/// Returns `true` ONLY when:
/// - `client.policy_corrupted` is false,
/// - `client` has at least one entry in `auto_approve_host_ids` or `auto_approve_group_ids`,
/// - `resolved.targets` is non-empty, AND
/// - EVERY target is a non-local saved host explicitly matched by `auto_approve_host_ids` or
///   an ancestor group in `auto_approve_group_ids` (and not explicitly denied).
///
/// When this returns `true`, `confirm_write_op` skips ALL command approval prompts for this
/// client (including PROD, UNKNOWN, dangerous, and catastrophic commands). Explicit `Deny`/
/// `Readonly` policies and host protection modes remain enforced by `evaluate_mcp_policy`.
pub fn targets_all_auto_approved(
    store: &Store,
    client: &McpClientRecord,
    resolved: &ResolvedMcpTargets,
) -> bool {
    if client.policy_corrupted || client.revoked_at.is_some() {
        return false;
    }
    if client.policy.auto_approve_host_ids.is_empty()
        && client.policy.auto_approve_group_ids.is_empty()
    {
        return false;
    }
    if resolved.targets.is_empty() {
        return false;
    }

    let ctx = McpVisibilityContext::build(store);
    for t in &resolved.targets {
        if t.is_local {
            return false;
        }
        let Some(hid) = t.host_id.as_deref() else {
            return false;
        };
        let group_id_owned = resolved
            .host_records
            .iter()
            .find(|h| h.id == hid)
            .and_then(|h| h.group_id.clone())
            .or_else(|| store.get_host(hid).ok().and_then(|h| h.group_id));
        let ancestors: &[String] = group_id_owned
            .as_deref()
            .and_then(|gid| ctx.group_ancestors.get(gid))
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let explicitly_denied = client.policy.denied_host_ids.iter().any(|id| id == hid)
            || ancestors
                .iter()
                .any(|gid| client.policy.denied_group_ids.iter().any(|d| d == gid));
        if explicitly_denied {
            return false;
        }

        let matched = client
            .policy
            .auto_approve_host_ids
            .iter()
            .any(|id| id == hid)
            || ancestors.iter().any(|gid| {
                client
                    .policy
                    .auto_approve_group_ids
                    .iter()
                    .any(|ag| ag == gid)
            });
        if !matched {
            return false;
        }
    }

    true
}
