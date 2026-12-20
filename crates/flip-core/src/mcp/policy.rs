use std::collections::HashMap;
use std::path::Path;

use crate::mcp::control::cluster::{
    build_group_path_map, dedup_non_empty_strings, resolve_host_for_mcp,
    select_cluster_hosts_from_args,
};
use crate::mcp::store::{McpClientRecord, ProdAccessPolicy};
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

pub fn classify_mcp_tool_with_args(
    tool: &str,
    args: &serde_json::Value,
) -> McpToolAccessClass {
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
        | "read_terminal_output"
        | "get_host_stats"
        | "get_group_stats"
        | "focus_session"
        | "read_session_log"
        | "sftp_list"
        | "sftp_read_file" => McpToolAccessClass::ExplicitReadonly,
        "connect_host" | "open_group_split" | "open_sftp" | "resize_session" => {
            McpToolAccessClass::TransportOpenOrResize
        }
        "close_session" | "close_sftp" => McpToolAccessClass::TransportClose,
        "run_command"
        | "broadcast_command"
        | "send_input"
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
                    format!("{} [{env_tag} · {}]", t.display_label, t.protection.as_str())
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
        affected_hosts: Vec<String>,
    },
    Deny {
        code: &'static str,
        message: String,
    },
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
    h: &HostRecord,
    gmap: &HashMap<String, (String, String)>,
) -> ResolvedMcpTarget {
    let disp = h
        .group_id
        .as_deref()
        .and_then(|gid| gmap.get(gid))
        .map(|(_, p)| format!("{p}/{}", h.label))
        .unwrap_or_else(|| h.label.clone());
    ResolvedMcpTarget {
        host_id: Some(h.id.clone()),
        session_id: None,
        sftp_id: None,
        rule_id: None,
        log_id: None,
        display_label: disp,
        env: TargetRiskEnv::from_host_env(h.effective_environment),
        protection: h.effective_protection_mode,
    }
}

/// Unified single-pass target resolver for ALL 33 MCP tools (including explicit `sessionIds`,
/// `hostId`/`label`+`group`, cluster filters, `sftpId`, `ruleId`, `logId`, and config bundles).
pub fn resolve_mcp_targets(
    store: &Store,
    sessions: &SessionManager,
    sftp: &SftpManager,
    tool: &str,
    args: &serde_json::Value,
) -> Result<ResolvedMcpTargets, (&'static str, String)> {
    let host_gov = build_host_governance_map(store);
    let mut out = ResolvedMcpTargets::default();

    match tool {
        "get_host" | "connect_host" => {
            let host_id = args.get("hostId").and_then(|v| v.as_str());
            let label = args.get("label").and_then(|v| v.as_str());
            let group = args.get("group").and_then(|v| v.as_str());
            let groups = store.list_groups().unwrap_or_default();
            let gmap = build_group_path_map(&groups);
            let h = resolve_host_for_mcp(store, host_id, label, group, &gmap)?;
            out.targets.push(target_from_host(&h, &gmap));
            out.host_records.push(h);
            out.group_path_map = gmap;
            out.total_matched = 1;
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
                sessions.get_session(rsid).ok().and_then(|s| s.host_id)
            } else {
                None
            };
            let groups = store.list_groups().unwrap_or_default();
            let gmap = build_group_path_map(&groups);
            let h = resolve_host_for_mcp(
                store,
                host_id_arg.or(inferred_host_id.as_deref()),
                label_arg,
                group_arg,
                &gmap,
            )?;
            out.targets.push(target_from_host(&h, &gmap));
            out.host_records.push(h);
            out.group_path_map = gmap;
            out.total_matched = 1;
        }
        "read_terminal_output"
        | "get_host_stats"
        | "focus_session"
        | "close_session"
        | "resize_session"
        | "send_input"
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
                let (env, prot) = resolve_session_risk(&info, &host_gov);
                out.targets.push(ResolvedMcpTarget {
                    host_id: info.host_id.clone(),
                    session_id: Some(info.session_id.clone()),
                    sftp_id: None,
                    rule_id: None,
                    log_id: None,
                    display_label: info.title.clone(),
                    env,
                    protection: prot,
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
                        let (env, prot) = resolve_session_risk(&info, &host_gov);
                        out.targets.push(ResolvedMcpTarget {
                            host_id: info.host_id.clone(),
                            session_id: Some(info.session_id.clone()),
                            sftp_id: None,
                            rule_id: None,
                            log_id: None,
                            display_label: info.title.clone(),
                            env,
                            protection: prot,
                        });
                    }
                }
            } else {
                let (selected, total_matched, gmap, group_arg) =
                    select_cluster_hosts_from_args(store, args, 12)?;
                for h in &selected {
                    out.targets.push(target_from_host(h, &gmap));
                }
                out.host_records = selected;
                out.group_path_map = gmap;
                out.group_arg = group_arg;
                out.total_matched = total_matched;
            }
        }
        "open_group_split" | "broadcast_sftp_patch" => {
            let default_max = if tool == "open_group_split" { 6 } else { 12 };
            let (selected, total_matched, gmap, group_arg) =
                select_cluster_hosts_from_args(store, args, default_max)?;
            for h in &selected {
                out.targets.push(target_from_host(h, &gmap));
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
                let (env, prot) = resolve_sftp_risk(&info, &host_gov);
                out.targets.push(ResolvedMcpTarget {
                    host_id: info.host_id.clone(),
                    session_id: None,
                    sftp_id: Some(info.sftp_id.clone()),
                    rule_id: None,
                    log_id: None,
                    display_label: info.label.clone(),
                    env,
                    protection: prot,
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
                    .map(|g| (TargetRiskEnv::from_host_env(g.environment), g.protection_mode))
                    .unwrap_or((TargetRiskEnv::Unknown, HostProtectionMode::Standard));
                let host_lbl = store
                    .get_host(&r.host_id)
                    .map(|h| h.label)
                    .unwrap_or_else(|_| r.host_id.clone());
                out.targets.push(ResolvedMcpTarget {
                    host_id: Some(r.host_id.clone()),
                    session_id: None,
                    sftp_id: None,
                    rule_id: Some(r.id.clone()),
                    log_id: None,
                    display_label: format!("{host_lbl} ({}:{})", r.bind_address, r.local_port),
                    env,
                    protection: prot,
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
                let env = if !is_session_log_visible_to_deny(&meta, &host_gov) {
                    TargetRiskEnv::Prod
                } else {
                    parse_env_snapshot(meta.environment.as_deref()).unwrap_or(TargetRiskEnv::Dev)
                };
                out.targets.push(ResolvedMcpTarget {
                    host_id: meta.host_id.clone(),
                    session_id: None,
                    sftp_id: None,
                    rule_id: None,
                    log_id: Some(meta.id),
                    display_label: meta.host_label,
                    env,
                    protection: HostProtectionMode::Standard,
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
                        // Deleted host: fail-closed as Prod for Deny clients if any history row is PROD or NULL.
                        let has_restricted = store
                            .search_command_history(None, Some(hid), 50)
                            .map(|rows| {
                                rows.iter()
                                    .any(|r| !is_history_record_visible_to_deny(r, &host_gov))
                            })
                            .unwrap_or(true);
                        if has_restricted {
                            TargetRiskEnv::Prod
                        } else {
                            TargetRiskEnv::Unknown
                        }
                    }
                };
                out.targets.push(ResolvedMcpTarget {
                    host_id: Some(hid.to_string()),
                    session_id: None,
                    sftp_id: None,
                    rule_id: None,
                    log_id: None,
                    display_label: format!("history:{hid}"),
                    env,
                    protection: HostProtectionMode::Standard,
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
                });
                out.total_matched = 1;
            }
        }
        "import_config" => {
            let bundle_has_prod = args
                .get("bundlePath")
                .and_then(|v| v.as_str())
                .map(Path::new)
                .map(|p| {
                    // Fail-closed: if the bundle cannot be inspected (e.g. encrypted or unreadable),
                    // conservatively treat it as potentially containing PROD inventory.
                    crate::bundle::bundle_contains_prod_inventory(p, None).unwrap_or(true)
                })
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
                });
                out.total_matched = 1;
            }
        }
        _ => {}
    }

    Ok(out)
}

/// Evaluate unified MCP policy (`ProdAccessPolicy` × `HostProtectionMode` × `McpToolAccessClass`)
/// against a resolved target set.
pub fn evaluate_mcp_policy(
    client: &McpClientRecord,
    tool: &str,
    args: &serde_json::Value,
    resolved: &ResolvedMcpTargets,
) -> McpPolicyDecision {
    let class = classify_mcp_tool_with_args(tool, args);
    let has_prod = resolved.has_prod();
    let has_unknown = resolved.has_unknown();
    let max_prot = resolved.max_protection();

    // 1. Client PROD access policy checks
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

    // 2. Host dual-tier protection mode enforcement (NEVER bypassed by `is_safe_readonly_command`,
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

    // 3. Determine whether interactive approval is required by governance policy
    let mutating = matches!(
        class,
        McpToolAccessClass::HostWriteOrExec
            | McpToolAccessClass::TransportOpenOrResize
            | McpToolAccessClass::TransportClose
            | McpToolAccessClass::ConfigBundle
    );
    if mutating && (has_prod || has_unknown) {
        return McpPolicyDecision::RequireApproval {
            has_prod,
            has_unknown,
            affected_hosts: resolved.affected_host_labels(),
        };
    }

    McpPolicyDecision::Allow
}

/// Re-verify client authorization, scopes, policy, and exact target environments/protection modes
/// AFTER interactive UI approval completes (prevents TOCTOU drift while the approval modal was open).
pub fn recheck_policy_after_approval(
    store: &Store,
    sessions: &SessionManager,
    sftp: &SftpManager,
    client_id: &str,
    required_scopes: &[&str],
    tool: &str,
    args: &serde_json::Value,
    original_targets: &ResolvedMcpTargets,
    was_prod: bool,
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

    // Re-evaluate the EXACT approved target identities against fresh DB governance
    let fresh_gov = build_host_governance_map(store);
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
                let (env, prot) = resolve_session_risk(&info, &fresh_gov);
                updated.env = env;
                updated.protection = prot;
            }
        } else if let Some(ref sftp_id) = orig.sftp_id {
            if let Some(info) = sftp
                .list_sessions()
                .into_iter()
                .find(|s| &s.sftp_id == sftp_id)
            {
                let (env, prot) = resolve_sftp_risk(&info, &fresh_gov);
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
        fresh_targets.targets.push(updated);
    }

    // Check if any non-PROD target escalated into PROD while user was viewing a non-PROD approval card
    if !was_prod && fresh_targets.has_prod() {
        return Err((
            "POLICY_CHANGED_DURING_APPROVAL",
            format!(
                "Target moved into PROD environment during approval ({}); re-approval with PROD warning required",
                fresh_targets.affected_host_labels().join(", ")
            ),
        ));
    }

    // Re-evaluate full policy with fresh client policy + fresh target governance
    if let McpPolicyDecision::Deny { message, .. } =
        evaluate_mcp_policy(&fresh_client, tool, args, &fresh_targets)
    {
        return Err((
            "POLICY_CHANGED_DURING_APPROVAL",
            format!("Policy tightened during approval: {message}"),
        ));
    }

    Ok(())
}
