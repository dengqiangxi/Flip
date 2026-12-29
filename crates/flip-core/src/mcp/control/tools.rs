use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::bundle::{ExportOptions, ImportStrategy, export_bundle, import_bundle};
use crate::cluster::health::{
    ClusterHealthRequest, ClusterHealthStatus, HealthThresholds, collect_cluster_health,
};
use crate::cluster::patch::{
    ClusterPatchSpec, ExecutePreparedPatchRequest, PrepareClusterPatchRequest,
};
use crate::cluster::runner::{ClusterRunRequest, DEFAULT_CLUSTER_CONCURRENCY};
use crate::cluster::{
    ClusterActor, ClusterCallSource, ClusterConsensus, ClusterExecMode, ClusterHostStatus,
    ClusterOperationKind, ClusterStrategy, ConnectionIdentitySnapshot, FrozenTargetSet,
    verify_host_connection_identity_unchanged,
};
use crate::mcp::policy::{
    McpVisibilityContext, ResolvedMcpTargets, is_group_visible_to_client,
    is_history_record_visible_to_client, is_host_visible_to_client, is_pf_rule_visible_to_client,
    is_session_log_visible_to_client, is_session_visible_to_client, is_sftp_visible_to_client,
};
use crate::mcp::runtime_diff::PendingRuntimeDiff;
use crate::mcp::store::{McpAuditChangeStats, McpClientRecord};
use crate::mcp::{
    TextPatchHunk, apply_text_patches, build_compact_diff_preview, count_unified_diff_lines,
    is_safe_readonly_command, is_sensitive_sftp_path, strip_ansi_and_osc,
};
use crate::pty::LocalPtyOptions;
use crate::recording::{list_session_logs, read_session_log_events};
use crate::redact::{redact_text, truncate_preserving_redaction};
use crate::session::{
    SessionInputActor, SessionState, WaitForSessionCondition, WaitForSessionOptions,
};
use crate::sftp::{
    MAX_SAFE_INTEGRITY_BYTES, SftpConflictPolicy, SftpSafeWriteOptions, SftpWriteCaller,
};
use crate::ssh::types::SshConnectRequest;
use crate::store::new_uuid_v7;

use super::cluster::{
    host_matches_group, run_command_in_session_arc, sanitize_host_for_mcp,
    summarize_groups_for_mcp, summarize_pf_rules_for_mcp,
};
use super::{
    McpControlRpcResponse, McpFocusSessionEvent, McpRuntime, McpSessionOpenedEvent, ToolCallContext,
};

impl McpRuntime {
    // Waiting on a busy session's write lock can span a reconnect. Never
    // submit input approved for the previous transport to the replacement.
    fn check_input_target(
        &self,
        sid: &str,
        info: &crate::session::SessionInfo,
    ) -> Result<(), McpControlRpcResponse> {
        if self.sessions.is_session_private(sid) {
            return Err(McpControlRpcResponse::err(
                "NOT_FOUND",
                format!("session '{sid}' not found"),
            ));
        }
        if info.kind == crate::session::SessionKind::Ssh
            && self.sessions.get_ssh_conn_epoch(sid) != Some(info.ssh_conn_epoch)
        {
            return Err(McpControlRpcResponse::err(
                "POLICY_CHANGED_DURING_APPROVAL",
                "SSH connection changed before input",
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_authorized_tool(
        self: &Arc<Self>,
        client: &McpClientRecord,
        required_scopes: &[&str],
        tool: &str,
        args: &serde_json::Value,
        resolved: &ResolvedMcpTargets,
        settings: &crate::store::settings::McpSettings,
        call_ctx: &mut ToolCallContext,
    ) -> McpControlRpcResponse {
        let rpc_deadline = call_ctx.rpc_deadline;
        match self.acquire_exec_permit(rpc_deadline).await {
            Ok(permit) => call_ctx.exec_permit = Some(permit),
            Err((code, msg)) => return McpControlRpcResponse::err(code, msg),
        }
        let client_id = client.id.as_str();
        let client_name = client.client_name.as_str();
        match tool {
            "list_groups" => {
                let ctx = McpVisibilityContext::build(&self.store);
                let hosts: Vec<_> = self
                    .store
                    .list_hosts()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|h| is_host_visible_to_client(client, h, &ctx))
                    .collect();
                match self.store.list_groups() {
                    Ok(groups) => {
                        let visible_groups: Vec<_> = groups
                            .into_iter()
                            .filter(|g| is_group_visible_to_client(client, g, &ctx))
                            .collect();
                        let out = summarize_groups_for_mcp(&visible_groups, &hosts);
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
                let ctx = McpVisibilityContext::build(&self.store);
                let gmap = &ctx.group_path_map;
                match self.store.list_hosts() {
                    Ok(hosts) => {
                        let out: Vec<serde_json::Value> = hosts
                            .into_iter()
                            .filter(|h| {
                                if !is_host_visible_to_client(client, h, &ctx) {
                                    return false;
                                }
                                if let Some(gf) = group_filter
                                    && !host_matches_group(h, gf, gmap)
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
                                        || h.tags
                                            .iter()
                                            .any(|t| t.to_ascii_lowercase().contains(q));
                                    if !hit {
                                        return false;
                                    }
                                }
                                true
                            })
                            .map(|h| sanitize_host_for_mcp(h, gmap))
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
                if let Some(h) = resolved.host_records.first().cloned() {
                    McpControlRpcResponse::success(sanitize_host_for_mcp(
                        h,
                        &resolved.group_path_map,
                    ))
                } else {
                    McpControlRpcResponse::err("NOT_FOUND", "saved host not found")
                }
            }
            "get_host_knowledge" => {
                if let Some(h) = resolved.host_records.first() {
                    match self.store.resolve_host_ops_knowledge(&h.id) {
                        Ok(mut k) => {
                            crate::store::knowledge::redact_resolved_host_knowledge(&mut k);
                            McpControlRpcResponse::success(
                                serde_json::to_value(k).unwrap_or_default(),
                            )
                        }
                        Err(e) => McpControlRpcResponse::err("STORAGE_ERROR", e.to_string()),
                    }
                } else {
                    McpControlRpcResponse::err("NOT_FOUND", "saved host not found")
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
                                        || s.tags
                                            .iter()
                                            .any(|x| x.to_ascii_lowercase().contains(q));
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
                let ctx = McpVisibilityContext::build(&self.store);
                match self.store.list_port_forward_rules() {
                    Ok(rules) => {
                        let visible: Vec<_> = rules
                            .into_iter()
                            .filter(|r| is_pf_rule_visible_to_client(client, r, &ctx))
                            .collect();
                        let out = summarize_pf_rules_for_mcp(visible, &states);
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
                let ctx = McpVisibilityContext::build(&self.store);
                let sessions: Vec<_> = self
                    .sessions
                    .list_sessions()
                    .into_iter()
                    .filter(|s| is_session_visible_to_client(client, s, &ctx))
                    .collect();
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
                if self.sessions.is_session_private(sid) {
                    return McpControlRpcResponse::err(
                        "NOT_FOUND",
                        format!("session '{sid}' not found"),
                    );
                }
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
                let since_offset = match args.get("sinceOffset") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(v) => match v.as_u64() {
                        Some(off) => Some(off),
                        None => {
                            return McpControlRpcResponse::err(
                                "INVALID_ARGUMENT",
                                "sinceOffset must be a non-negative integer",
                            );
                        }
                    },
                };
                let read_res = match since_offset {
                    Some(off) => self
                        .sessions
                        .read_terminal_since(sid, off, max_lines, max_bytes)
                        .map(|(raw, next_off, gap, sz)| (raw, next_off, gap || sz, gap)),
                    None => self
                        .sessions
                        .read_terminal_tail_with_offset(sid, max_lines, max_bytes)
                        .map(|(raw, next_off, trunc)| (raw, next_off, trunc, false)),
                };
                match read_res {
                    Ok((raw_output, next_offset, truncated, gap_truncated)) => {
                        if self.sessions.is_session_private(sid) {
                            return McpControlRpcResponse::err(
                                "NOT_FOUND",
                                format!("session '{sid}' not found"),
                            );
                        }
                        let output = if strip_ansi {
                            strip_ansi_and_osc(&raw_output)
                        } else {
                            raw_output
                        };
                        let red = redact_text(&output, &[]);
                        McpControlRpcResponse::success(serde_json::json!({
                            "sessionId": sid,
                            "output": red.redacted_text,
                            "bytes": red.redacted_text.len(),
                            "redacted": red.had_secrets,
                            "nextOffset": next_offset,
                            "truncated": truncated,
                            "gapTruncated": gap_truncated,
                            "ansiStripped": strip_ansi
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("SESSION_ERROR", e.to_string()),
                }
            }
            "wait_for_session" => {
                let Some(sid) = args.get("sessionId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sessionId");
                };
                if self.sessions.is_session_private(sid) {
                    return McpControlRpcResponse::err(
                        "NOT_FOUND",
                        format!("session '{sid}' not found"),
                    );
                }
                let pattern = args
                    .get("pattern")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .filter(|s| !s.trim().is_empty());
                let since_offset = match args.get("sinceOffset") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(v) => match v.as_u64() {
                        Some(off) => Some(off),
                        None => {
                            return McpControlRpcResponse::err(
                                "INVALID_ARGUMENT",
                                "sinceOffset must be a non-negative integer",
                            );
                        }
                    },
                };
                let strip_ansi = args
                    .get("stripAnsi")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let default_until = if pattern.is_some() { "pattern" } else { "idle" };
                let condition = match args
                    .get("until")
                    .and_then(|v| v.as_str())
                    .unwrap_or(default_until)
                {
                    "pattern" => WaitForSessionCondition::Pattern,
                    "prompt" => WaitForSessionCondition::Prompt,
                    "idle" => WaitForSessionCondition::Idle,
                    "exit" => WaitForSessionCondition::Exit,
                    "status_change" => WaitForSessionCondition::StatusChange,
                    other => {
                        return McpControlRpcResponse::err(
                            "INVALID_ARGUMENT",
                            format!(
                                "invalid wait_for_session 'until' value '{other}'; expected pattern|prompt|idle|exit|status_change"
                            ),
                        );
                    }
                };
                let idle_ms = args
                    .get("idleMs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(2000)
                    .clamp(500, 60_000);
                let timeout_secs = args
                    .get("timeoutSecs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(30)
                    .clamp(1, 300);
                let max_tail_bytes = args
                    .get("maxTailBytes")
                    .and_then(|v| v.as_u64())
                    .map(|v| (v as usize).min(settings.max_output_bytes))
                    .unwrap_or(8192)
                    .clamp(256, 65_536);

                // Release global exec concurrency permit while waiting so long read-only waits
                // never starve other MCP calls.
                drop(call_ctx.exec_permit.take());

                let req_deadline = Instant::now() + Duration::from_secs(timeout_secs);
                let effective_deadline = req_deadline.min(rpc_deadline);

                match self
                    .sessions
                    .wait_for_session_with_options(
                        sid,
                        condition,
                        idle_ms,
                        effective_deadline,
                        max_tail_bytes,
                        WaitForSessionOptions {
                            since_offset,
                            pattern,
                            strip_ansi,
                        },
                    )
                    .await
                {
                    Ok(outcome) => {
                        if self.sessions.is_session_private(sid) {
                            return McpControlRpcResponse::err(
                                "NOT_FOUND",
                                format!("session '{sid}' not found"),
                            );
                        }
                        McpControlRpcResponse::success(
                            serde_json::to_value(outcome).unwrap_or_default(),
                        )
                    }
                    Err(crate::error::FlipError::SessionNotFound(msg)) => {
                        McpControlRpcResponse::err("NOT_FOUND", msg)
                    }
                    Err(crate::error::FlipError::InvalidArgument(msg)) => {
                        McpControlRpcResponse::err("INVALID_ARGUMENT", msg)
                    }
                    Err(e) => McpControlRpcResponse::err("SESSION_ERROR", e.to_string()),
                }
            }
            "get_host_stats" => {
                let Some(sid) = args.get("sessionId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sessionId");
                };
                if self.sessions.is_session_private(sid) {
                    return McpControlRpcResponse::err(
                        "NOT_FOUND",
                        format!("session '{sid}' not found"),
                    );
                }
                match self.sessions.collect_session_host_stats(sid).await {
                    Ok(stats) => McpControlRpcResponse::success(
                        serde_json::to_value(stats).unwrap_or_default(),
                    ),
                    Err(e) => McpControlRpcResponse::err("SESSION_ERROR", e.to_string()),
                }
            }
            "get_group_stats" => {
                let explicit_sids = &resolved.explicit_session_ids;
                let on_demand_connect = explicit_sids.is_empty()
                    && args
                        .get("onDemandConnect")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                let sample_true_cpu = args
                    .get("sampleTrueCpu")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                let mut pre_unconnected: Vec<serde_json::Value> = Vec::new();
                let mut pre_anomalies: Vec<String> = Vec::new();
                let mut host_group_paths: HashMap<String, Option<String>> = HashMap::new();
                let matched_hosts_count: usize;

                let frozen_set = if !explicit_sids.is_empty() {
                    matched_hosts_count = explicit_sids.len();
                    let mut running_sids = Vec::new();
                    for sid in explicit_sids {
                        match self.sessions.get_session(sid) {
                            Ok(info) if matches!(info.state, SessionState::Running) => {
                                running_sids.push(info.session_id);
                            }
                            Ok(info) => {
                                pre_anomalies.push(info.title.clone());
                                pre_unconnected.push(serde_json::json!({
                                    "sessionId": sid,
                                    "hostLabel": info.title,
                                    "healthStatus": "unconnected",
                                    "reason": format!("session state is {:?}", info.state),
                                }));
                            }
                            Err(_) => {
                                pre_anomalies.push(sid.clone());
                                pre_unconnected.push(serde_json::json!({
                                    "sessionId": sid,
                                    "healthStatus": "unconnected",
                                    "reason": "session not found",
                                }));
                            }
                        }
                    }
                    match FrozenTargetSet::from_sessions(&self.store, &self.sessions, &running_sids)
                    {
                        Ok(set) => set,
                        Err(crate::error::FlipError::PolicyDenied { code, message, .. }) => {
                            return McpControlRpcResponse::err(code, message);
                        }
                        Err(e) => {
                            return McpControlRpcResponse::err("SESSION_ERROR", e.to_string());
                        }
                    }
                } else {
                    let selected = &resolved.host_records;
                    let gmap = &resolved.group_path_map;
                    matched_hosts_count = selected.len();
                    for h in selected {
                        let gp = h
                            .group_id
                            .as_deref()
                            .and_then(|gid| gmap.get(gid))
                            .map(|(_, p)| p.clone());
                        host_group_paths.insert(h.id.clone(), gp);
                    }
                    match FrozenTargetSet::from_hosts(&self.store, selected) {
                        Ok(set) => set,
                        Err(crate::error::FlipError::PolicyDenied { code, message, .. }) => {
                            return McpControlRpcResponse::err(code, message);
                        }
                        Err(e) => return McpControlRpcResponse::err("HOST_ERROR", e.to_string()),
                    }
                };

                // Control Point 4 (v0.4.0 Rev.2.1 P1-1): explicitly enforce approval + post-approval
                // TOCTOU re-check + frozen connection identity check BEFORE dialing ANY new SSH host!
                if on_demand_connect {
                    let to_dial_targets: Vec<_> = frozen_set
                        .targets
                        .iter()
                        .filter(|t| {
                            t.host_id.as_deref().is_some_and(|hid| {
                                self.sessions
                                    .get_non_private_ssh_handle_for_host(hid)
                                    .is_none()
                            })
                        })
                        .collect();
                    if !to_dial_targets.is_empty() {
                        let dial_lines: Vec<String> = to_dial_targets
                            .iter()
                            .map(|t| {
                                format!(
                                    "  - {} ({}:{}) [{}]",
                                    t.host_label,
                                    t.connection_identity.address.as_deref().unwrap_or("?"),
                                    t.connection_identity.port.unwrap_or(22),
                                    t.environment.as_str().to_ascii_uppercase()
                                )
                            })
                            .collect();
                        let target_title = resolved
                            .group_arg
                            .clone()
                            .unwrap_or_else(|| format!("{} host(s)", to_dial_targets.len()));
                        let summary = format!(
                            "On-demand read-only cluster health probe (no terminal tabs opened):\n{}",
                            dial_lines.join("\n")
                        );
                        if let Err((code, msg)) = self
                            .confirm_write_op(
                                client_id,
                                client_name,
                                required_scopes,
                                "get_group_stats",
                                args,
                                resolved,
                                target_title,
                                None,
                                summary,
                                None,
                                call_ctx,
                            )
                            .await
                        {
                            return McpControlRpcResponse::err(code, msg);
                        }

                        // Verify none of the approved hosts changed connection identity while waiting
                        for t in &to_dial_targets {
                            if let Err(drift_msg) = verify_host_connection_identity_unchanged(
                                &self.store,
                                &t.connection_identity,
                            ) {
                                return McpControlRpcResponse::err(
                                    "POLICY_CHANGED_DURING_APPROVAL",
                                    format!(
                                        "Host '{}' connection identity changed during approval: {drift_msg}",
                                        t.host_label
                                    ),
                                );
                            }
                        }
                    }
                }

                let report = collect_cluster_health(
                    Arc::clone(&self.store),
                    Arc::clone(&self.sessions),
                    Arc::new(frozen_set),
                    ClusterHealthRequest {
                        actor: ClusterActor::McpClient {
                            client_id: client_id.to_string(),
                            client_name: client_name.to_string(),
                        },
                        on_demand_connect,
                        accept_new_host_keys: false,
                        sample_true_cpu,
                        max_concurrency: DEFAULT_CLUSTER_CONCURRENCY,
                        per_host_timeout: Duration::from_secs(8),
                        total_deadline: Some(rpc_deadline),
                        thresholds: HealthThresholds::default(),
                    },
                )
                .await;

                let mut hosts_json = Vec::new();
                let mut errors = Vec::new();
                let mut unconnected = pre_unconnected;
                let mut anomaly_hosts = pre_anomalies;

                for row in report.rows {
                    if row.status.is_anomaly() {
                        anomaly_hosts.push(row.host_label.clone());
                    }
                    match row.status {
                        ClusterHealthStatus::Healthy
                        | ClusterHealthStatus::Warn
                        | ClusterHealthStatus::Danger => {
                            if let Some(st) = row.stats {
                                hosts_json.push(serde_json::json!({
                                    "sessionId": row.session_id,
                                    "hostId": row.host_id,
                                    "hostLabel": row.host_label,
                                    "address": row.address,
                                    "environment": row.environment,
                                    "onDemandConnected": row.on_demand_connected,
                                    "healthStatus": row.status,
                                    "osName": st.os_name,
                                    "hostname": st.hostname,
                                    "uptimeSecs": st.uptime_secs,
                                    "loadAvg1m": st.load_avg_1m,
                                    "loadAvg5m": st.load_avg_5m,
                                    "loadAvg15m": st.load_avg_15m,
                                    "cpuCores": st.cpu_cores,
                                    "loadRatioPct": st.load_ratio_pct,
                                    "cpuSamplePct": st.cpu_sample_pct,
                                    "cpuUsagePct": st.cpu_usage_pct,
                                    "memUsedMib": st.mem_used_mib,
                                    "memTotalMib": st.mem_total_mib,
                                    "memUsagePct": row.mem_usage_pct,
                                    "diskRootPct": st.disk_root_pct,
                                    "disks": st.disks,
                                    "maxDiskPct": row.max_disk_pct,
                                    "maxDiskMount": row.max_disk_mount,
                                    "alerts": row.alerts,
                                    "durationMs": row.duration_ms,
                                    "sampledAt": st.sampled_at,
                                }));
                            }
                        }
                        ClusterHealthStatus::Unconnected => {
                            if let Some(ref hid) = row.host_id {
                                let gp = host_group_paths.get(hid).cloned().flatten();
                                unconnected.push(serde_json::json!({
                                    "hostId": hid,
                                    "hostLabel": row.host_label,
                                    "groupPath": gp,
                                    "address": row.address,
                                    "healthStatus": row.status,
                                    "hint": "Call open_group_split or connect_host first (or pass onDemandConnect=true with sessions:write) to probe this host",
                                }));
                            } else {
                                unconnected.push(serde_json::json!({
                                    "sessionId": row.session_id,
                                    "hostLabel": row.host_label,
                                    "healthStatus": row.status,
                                    "reason": row.error.unwrap_or_else(|| "session has no active SSH connection".into()),
                                }));
                            }
                        }
                        ClusterHealthStatus::ExecRestricted
                        | ClusterHealthStatus::NeedsManualAuth
                        | ClusterHealthStatus::BlockedByPolicy
                        | ClusterHealthStatus::Failed => {
                            errors.push(serde_json::json!({
                                "sessionId": row.session_id,
                                "hostId": row.host_id,
                                "hostLabel": row.host_label,
                                "address": row.address,
                                "onDemandConnected": row.on_demand_connected,
                                "healthStatus": row.status,
                                "needsManualAuth": row.status == ClusterHealthStatus::NeedsManualAuth,
                                "execRestricted": row.status == ClusterHealthStatus::ExecRestricted,
                                "error": row.error.unwrap_or_else(|| "health probe failed".into()),
                            }));
                        }
                    }
                }
                call_ctx.audit.failed_host_count = errors.len();
                if !errors.is_empty() {
                    call_ctx.audit.execution_outcome_override = Some(
                        if hosts_json.is_empty() {
                            "failed"
                        } else {
                            "partial_failure"
                        }
                        .into(),
                    );
                }

                McpControlRpcResponse::success(serde_json::json!({
                    "sampledAt": report.sampled_at,
                    "sampleTrueCpu": report.sample_true_cpu,
                    "summary": {
                        "matchedHosts": matched_hosts_count,
                        "collectedCount": hosts_json.len(),
                        "healthyCount": report.summary.healthy_count,
                        "warnCount": report.summary.warn_count,
                        "dangerCount": report.summary.danger_count,
                        "errorCount": errors.len(),
                        "unconnectedCount": unconnected.len(),
                        "execRestrictedCount": report.summary.exec_restricted_count,
                        "needsManualAuthCount": report.summary.needs_manual_auth_count,
                        "blockedByPolicyCount": report.summary.blocked_by_policy_count,
                        "avgLoadRatioPct": report.summary.avg_load_ratio_pct,
                        "maxLoadRatioPct": report.summary.max_load_ratio_pct,
                        "maxLoadRatioHost": report.summary.max_load_ratio_host,
                        "avgCpuUsagePct": report.summary.avg_cpu_usage_pct,
                        "maxCpuUsagePct": report.summary.max_cpu_usage_pct,
                        "maxCpuHost": report.summary.max_cpu_host,
                        "maxMemUsagePct": report.summary.max_mem_usage_pct,
                        "maxMemHost": report.summary.max_mem_host,
                        "maxDiskRootPct": report.summary.max_disk_root_pct,
                        "maxDiskHost": report.summary.max_disk_host,
                        "maxMountDiskPct": report.summary.max_mount_disk_pct,
                        "maxMountDiskTarget": report.summary.max_mount_disk_target,
                    },
                    "hosts": hosts_json,
                    "errors": errors,
                    "unconnectedHosts": unconnected,
                    "anomalyHosts": anomaly_hosts,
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
                let ctx = McpVisibilityContext::build(&self.store);
                // Fetch bounded headroom so filtering hidden hosts does not artificially starve results
                let fetch_limit = (limit.saturating_mul(3)).min(500);
                match self
                    .store
                    .search_command_history(query, host_id, fetch_limit)
                {
                    Ok(entries) => {
                        let mut visible: Vec<_> = entries
                            .into_iter()
                            .filter(|e| is_history_record_visible_to_client(client, e, &ctx))
                            .collect();
                        let truncated = visible.len() > limit;
                        visible.truncate(limit);
                        McpControlRpcResponse::success(serde_json::json!({
                            "entries": visible,
                            "count": visible.len(),
                            "truncated": truncated
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("STORAGE_ERROR", e.to_string()),
                }
            }
            "list_session_logs" => {
                let ctx = McpVisibilityContext::build(&self.store);
                match list_session_logs(&self.store) {
                    Ok(logs) => {
                        let visible: Vec<_> = logs
                            .into_iter()
                            .filter(|l| is_session_log_visible_to_client(client, l, &ctx))
                            .collect();
                        McpControlRpcResponse::success(serde_json::json!({
                            "logs": visible,
                            "count": visible.len(),
                            "truncated": false
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("STORAGE_ERROR", e.to_string()),
                }
            }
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
                match read_session_log_events(
                    &self.store,
                    &self.data_dir,
                    log_id,
                    None,
                    None,
                    Some(64),
                ) {
                    Ok(slice) => {
                        let slack_cap = max_bytes.saturating_add(4 * 1024);
                        let mut text = String::new();
                        let mut truncated = slice.next_frame_seq.is_some();
                        for ev in slice.events {
                            if ev.kind == "o" {
                                if text.len() + ev.data.len() > slack_cap {
                                    let remain = slack_cap.saturating_sub(text.len());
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
                        let stripped = if strip_ansi {
                            strip_ansi_and_osc(&text)
                        } else {
                            text
                        };
                        let red = redact_text(&stripped, &[]);
                        let (final_text, was_trunc) =
                            truncate_preserving_redaction(&red.redacted_text, max_bytes);
                        McpControlRpcResponse::success(serde_json::json!({
                            "logId": log_id,
                            "incomplete": slice.incomplete,
                            "output": final_text,
                            "bytes": final_text.len(),
                            "redacted": red.had_secrets,
                            "truncated": truncated || was_trunc,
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

                let Some(target) = resolved.host_records.first().cloned() else {
                    return McpControlRpcResponse::err("NOT_FOUND", "saved host not found");
                };
                let gmap = &resolved.group_path_map;
                let group_path = target
                    .group_id
                    .as_deref()
                    .and_then(|gid| gmap.get(gid))
                    .map(|(_, p)| p.clone());

                if reuse_existing
                    && let Some(existing) = self.sessions.list_sessions().into_iter().find(|s| {
                        s.host_id.as_deref() == Some(target.id.as_str())
                            && matches!(s.state, SessionState::Running)
                            && !s.private_mode
                            && s.tmux_binding.is_none()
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
                        required_scopes,
                        "connect_host",
                        args,
                        resolved,
                        format!("{display_name} ({}:{})", target.address, target.port),
                        None,
                        format!(
                            "Open SSH connection to saved host '{display_name}' ({}:{})",
                            target.address, target.port
                        ),
                        None,
                        call_ctx,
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
                match self
                    .sessions
                    .create_ssh_session(Arc::clone(&self.store), req)
                {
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
                                                tokio::time::sleep(Duration::from_millis(250))
                                                    .await;
                                                break;
                                            }
                                            let first = *reached_running_at
                                                .get_or_insert_with(Instant::now);
                                            if first.elapsed() >= Duration::from_millis(1200) {
                                                break;
                                            }
                                        }
                                        SessionState::Failed
                                        | SessionState::Closed
                                        | SessionState::Exited => {
                                            let err_msg = info.error.clone().unwrap_or_else(|| {
                                                "SSH connection failed or closed".into()
                                            });
                                            return McpControlRpcResponse::err(
                                                "SSH_CONNECT_FAILED",
                                                err_msg,
                                            );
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
                let targets = resolved.host_records.clone();
                let total_matched = resolved.total_matched;
                let gmap = &resolved.group_path_map;
                let group_arg = resolved.group_arg.clone();
                let panes_per_tab = args
                    .get("panesPerTab")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(6)
                    .clamp(1, 6) as usize;
                let direction = match args
                    .get("direction")
                    .and_then(|v| v.as_str())
                    .unwrap_or("grid")
                {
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
                        required_scopes,
                        "open_group_split",
                        args,
                        resolved,
                        tab_title.clone(),
                        None,
                        confirm_summary,
                        None,
                        call_ctx,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }

                let outcome = self
                    .open_cluster_sessions_and_split(
                        targets,
                        gmap,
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
                        required_scopes,
                        "close_session",
                        args,
                        resolved,
                        label,
                        Some(sid.to_string()),
                        format!("Close terminal session {sid}"),
                        None,
                        call_ctx,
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
                if resolved.has_prod() || resolved.has_unknown() || resolved.has_forced_approve() {
                    let label = self
                        .sessions
                        .get_session(sid)
                        .map(|s| s.title)
                        .unwrap_or_else(|_| sid.to_string());
                    if let Err((code, msg)) = self
                        .confirm_write_op(
                            client_id,
                            client_name,
                            required_scopes,
                            "resize_session",
                            args,
                            resolved,
                            label,
                            Some(sid.to_string()),
                            format!("Resize terminal session {sid} to {cols}x{rows}"),
                            None,
                            call_ctx,
                        )
                        .await
                    {
                        return McpControlRpcResponse::err(code, msg);
                    }
                }
                match self
                    .sessions
                    .resize_session(sid, cols.clamp(2, 1000), rows.clamp(1, 500))
                {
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
                    Err(_) => {
                        return McpControlRpcResponse::err("SESSION_CLOSED", "session not found");
                    }
                };
                if info.state == SessionState::Closed || info.state == SessionState::Exited {
                    return McpControlRpcResponse::err(
                        "SESSION_CLOSED",
                        "session is no longer active",
                    );
                }
                // `send_input` never uses prefix allowlist; supports explicit timed single-session interactive lease.
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        required_scopes,
                        "send_input",
                        args,
                        resolved,
                        info.title.clone(),
                        Some(sid.to_string()),
                        format!(
                            "Send raw input ({} bytes): {:?}",
                            data.len(),
                            data.chars().take(120).collect::<String>()
                        ),
                        Some(data),
                        call_ctx,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }
                let lock = self.session_write_lock(sid);
                let _guard = lock.lock().await;
                if let Err(err) = self.check_input_target(sid, &info) {
                    return err;
                }
                let before_offset = self.sessions.session_output_offset(sid).unwrap_or(0);
                match self.sessions.send_input_with_actor(
                    sid,
                    data.as_bytes().to_vec(),
                    SessionInputActor::McpClient,
                ) {
                    Ok(()) => McpControlRpcResponse::success(serde_json::json!({
                        "sessionId": sid,
                        "bytesSent": data.len(),
                        "nextOffset": before_offset
                    })),
                    Err(e) => McpControlRpcResponse::err("SESSION_ERROR", e.to_string()),
                }
            }
            "send_and_expect" => {
                let Some(sid) = args.get("sessionId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sessionId");
                };
                let Some(data) = args.get("data").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing data");
                };
                let pattern = args
                    .get("pattern")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .filter(|s| !s.trim().is_empty());
                let strip_ansi = args
                    .get("stripAnsi")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let default_until = if pattern.is_some() { "pattern" } else { "idle" };
                let condition = match args
                    .get("until")
                    .and_then(|v| v.as_str())
                    .unwrap_or(default_until)
                {
                    "pattern" => WaitForSessionCondition::Pattern,
                    "prompt" => WaitForSessionCondition::Prompt,
                    "idle" => WaitForSessionCondition::Idle,
                    "exit" => WaitForSessionCondition::Exit,
                    "status_change" => WaitForSessionCondition::StatusChange,
                    other => {
                        return McpControlRpcResponse::err(
                            "INVALID_ARGUMENT",
                            format!(
                                "invalid send_and_expect 'until' value '{other}'; expected pattern|prompt|idle|exit|status_change"
                            ),
                        );
                    }
                };
                // Validate regex BEFORE requesting approval or injecting any input into the PTY!
                if let Some(ref pat) = pattern {
                    if let Err(e) = regex::RegexBuilder::new(pat)
                        .size_limit(128 * 1024)
                        .dfa_size_limit(256 * 1024)
                        .build()
                    {
                        return McpControlRpcResponse::err(
                            "INVALID_ARGUMENT",
                            format!("invalid expect regex pattern: {e}"),
                        );
                    }
                } else if condition == WaitForSessionCondition::Pattern {
                    return McpControlRpcResponse::err(
                        "INVALID_ARGUMENT",
                        "pattern is required when until='pattern'",
                    );
                }
                let idle_ms = args
                    .get("idleMs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1500)
                    .clamp(500, 60_000);
                let timeout_secs = args
                    .get("timeoutSecs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(30)
                    .clamp(1, 300);
                let max_tail_bytes = args
                    .get("maxTailBytes")
                    .and_then(|v| v.as_u64())
                    .map(|v| (v as usize).min(settings.max_output_bytes))
                    .unwrap_or(8192)
                    .clamp(256, 65_536);

                let info = match self.sessions.get_session(sid) {
                    Ok(i) => i,
                    Err(_) => {
                        return McpControlRpcResponse::err("SESSION_CLOSED", "session not found");
                    }
                };
                if info.state == SessionState::Closed || info.state == SessionState::Exited {
                    return McpControlRpcResponse::err(
                        "SESSION_CLOSED",
                        "session is no longer active",
                    );
                }
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        required_scopes,
                        "send_and_expect",
                        args,
                        resolved,
                        info.title.clone(),
                        Some(sid.to_string()),
                        format!(
                            "Send interactive input ({} bytes): {:?}{}",
                            data.len(),
                            data.chars().take(120).collect::<String>(),
                            pattern
                                .as_deref()
                                .map(|p| format!("\nExpect pattern: {p}"))
                                .unwrap_or_default()
                        ),
                        Some(data),
                        call_ctx,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }

                let before_offset = {
                    let lock = self.session_write_lock(sid);
                    let _guard = lock.lock().await;
                    if let Err(err) = self.check_input_target(sid, &info) {
                        return err;
                    }
                    let off = self.sessions.session_output_offset(sid).unwrap_or(0);
                    if let Err(e) = self.sessions.send_input_with_actor(
                        sid,
                        data.as_bytes().to_vec(),
                        SessionInputActor::McpClient,
                    ) {
                        return McpControlRpcResponse::err("SESSION_ERROR", e.to_string());
                    }
                    off
                };

                // Release execution slot while waiting on interactive output.
                drop(call_ctx.exec_permit.take());

                let effective_deadline =
                    (Instant::now() + Duration::from_secs(timeout_secs)).min(rpc_deadline);
                match self
                    .sessions
                    .wait_for_session_with_options(
                        sid,
                        condition,
                        idle_ms,
                        effective_deadline,
                        max_tail_bytes,
                        WaitForSessionOptions {
                            since_offset: Some(before_offset),
                            pattern,
                            strip_ansi,
                        },
                    )
                    .await
                {
                    Ok(outcome) => {
                        if self.sessions.is_session_private(sid) {
                            return McpControlRpcResponse::err(
                                "NOT_FOUND",
                                format!("session '{sid}' not found"),
                            );
                        }
                        McpControlRpcResponse::success(serde_json::json!({
                            "sessionId": outcome.session_id,
                            "bytesSent": data.len(),
                            "satisfied": outcome.satisfied,
                            "timedOut": outcome.timed_out,
                            "reason": outcome.reason,
                            "matchedPattern": outcome.matched_pattern,
                            "matchedLine": outcome.matched_line,
                            "output": outcome.tail_output,
                            "tailTruncated": outcome.tail_truncated,
                            "deltaTruncated": outcome.delta_truncated,
                            "nextOffset": outcome.next_offset,
                            "needsHumanInput": outcome.needs_human_input,
                            "sessionState": outcome.session_state,
                            "atIdlePrompt": outcome.at_idle_prompt,
                            "shellIntegrationActive": outcome.shell_integration_active,
                            "programStatus": outcome.program_status,
                            "programStatusMessage": outcome.program_status_message,
                            "elapsedMs": outcome.elapsed_ms,
                        }))
                    }
                    Err(crate::error::FlipError::SessionNotFound(msg)) => {
                        McpControlRpcResponse::err("NOT_FOUND", msg)
                    }
                    Err(crate::error::FlipError::InvalidArgument(msg)) => {
                        McpControlRpcResponse::err("INVALID_ARGUMENT", msg)
                    }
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
                    return McpControlRpcResponse::err(
                        "INVALID_ARGUMENT",
                        "command cannot be empty",
                    );
                }
                let info = match self.sessions.get_session(sid) {
                    Ok(i) => i,
                    Err(_) => {
                        return McpControlRpcResponse::err("SESSION_CLOSED", "session not found");
                    }
                };
                if info.state == SessionState::Closed || info.state == SessionState::Exited {
                    return McpControlRpcResponse::err(
                        "SESSION_CLOSED",
                        "session is no longer active",
                    );
                }

                let exec_mode = args
                    .get("execMode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("pty");
                if !matches!(exec_mode, "pty" | "exec_only") {
                    return McpControlRpcResponse::err(
                        "INVALID_ARGUMENT",
                        format!("invalid execMode '{exec_mode}'; expected 'pty' or 'exec_only'"),
                    );
                }
                if exec_mode == "exec_only" && info.kind != crate::session::SessionKind::Ssh {
                    return McpControlRpcResponse::err(
                        "INVALID_ARGUMENT",
                        "execMode='exec_only' is only supported on active SSH sessions",
                    );
                }

                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        required_scopes,
                        "run_command",
                        args,
                        resolved,
                        info.title.clone(),
                        Some(sid.to_string()),
                        cmd_trim.to_string(),
                        Some(cmd_trim),
                        call_ctx,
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

                if exec_mode == "exec_only" {
                    let Some(ssh_handle) = self.sessions.get_ssh_handle(sid) else {
                        return McpControlRpcResponse::err(
                            "SESSION_CLOSED",
                            "SSH transport handle is unavailable for exec_only mode",
                        );
                    };
                    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
                    let submitted = std::sync::atomic::AtomicBool::new(false);
                    let out = crate::cluster::exec::run_ssh_exec_command(
                        &ssh_handle,
                        cmd_trim,
                        Duration::from_secs(timeout_secs),
                        max_bytes,
                        strip_ansi,
                        cancel_rx,
                        &submitted,
                    )
                    .await;
                    if out.status == crate::cluster::ClusterHostStatus::ExecRejectedBeforeSend {
                        return McpControlRpcResponse::err(
                            "EXEC_REJECTED",
                            out.error.unwrap_or_else(|| {
                                "Remote SSH server rejected the exec channel".into()
                            }),
                        );
                    }
                    let combined = if out.stderr.is_empty() {
                        out.stdout.clone()
                    } else if out.stdout.is_empty() {
                        out.stderr.clone()
                    } else {
                        format!("{}\n{}", out.stdout, out.stderr)
                    };
                    let red = redact_text(&combined, &[]);
                    let red_stdout = redact_text(&out.stdout, &[]);
                    let red_stderr = redact_text(&out.stderr, &[]);
                    return McpControlRpcResponse::success(serde_json::json!({
                        "sessionId": sid,
                        "command": cmd_trim,
                        "execMode": "exec_only",
                        "exitCode": out.exit_code,
                        "output": red.redacted_text,
                        "stdout": red_stdout.redacted_text,
                        "stderr": red_stderr.redacted_text,
                        "bytes": red.redacted_text.len(),
                        "redacted": red.had_secrets || red_stdout.had_secrets || red_stderr.had_secrets,
                        "truncated": out.truncated,
                        "timedOut": out.status == crate::cluster::ClusterHostStatus::TimedOut,
                        "ansiStripped": strip_ansi
                    }));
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
                    } else if err_msg.contains("session")
                        && (err_msg.contains("closed")
                            || err_msg.contains("ended")
                            || err_msg.contains("not active"))
                    {
                        "SESSION_CLOSED"
                    } else {
                        "SESSION_ERROR"
                    };
                    return McpControlRpcResponse::err(err_code, err_msg);
                }

                let red = redact_text(&res.output, &[]);
                McpControlRpcResponse::success(serde_json::json!({
                    "sessionId": res.session_id,
                    "command": cmd_trim,
                    "execMode": "pty",
                    "exitCode": res.exit_code,
                    "output": red.redacted_text,
                    "bytes": red.redacted_text.len(),
                    "redacted": red.had_secrets,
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
                    return McpControlRpcResponse::err(
                        "INVALID_ARGUMENT",
                        "command cannot be empty",
                    );
                }

                let readonly_cmd = is_safe_readonly_command(cmd_trim);
                let exec_mode = match args.get("execMode").and_then(|v| v.as_str()) {
                    Some("exec_only") => ClusterExecMode::ExecOnly,
                    Some("auto") => ClusterExecMode::Auto,
                    Some("interactive_pty") | None => {
                        ClusterExecMode::default_for_source(ClusterCallSource::McpBroadcastDefault)
                    }
                    Some(other) => {
                        return McpControlRpcResponse::err(
                            "INVALID_ARGUMENT",
                            format!(
                                "invalid execMode '{other}': expected interactive_pty, exec_only, or auto"
                            ),
                        );
                    }
                };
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
                let cluster_strategy = match strategy {
                    "serial" => ClusterStrategy::Serial,
                    "canary" => ClusterStrategy::Canary,
                    _ => ClusterStrategy::Parallel,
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
                    .map(|v| {
                        (v as usize)
                            .min(settings.max_output_bytes)
                            .clamp(1, 262_144)
                    })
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
                let direction = match args
                    .get("direction")
                    .and_then(|v| v.as_str())
                    .unwrap_or("grid")
                {
                    "horizontal" => "horizontal",
                    "vertical" => "vertical",
                    _ => "grid",
                };
                let wait_ready_secs = args
                    .get("waitReadySecs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(15)
                    .min(60);

                let explicit_sids = resolved.explicit_session_ids.clone();

                // Reuse the exact single-pass resolved target set (no second-pass target drift)
                let mut target_preview_lines: Vec<String> = Vec::new();
                let target_title: String;
                let selected_group_hosts: Option<(
                    Vec<crate::store::entities::HostRecord>,
                    std::collections::HashMap<String, (String, String)>,
                    Option<String>,
                )>;

                if !explicit_sids.is_empty() {
                    let mut valid_count = 0usize;
                    for sid in &explicit_sids {
                        if let Ok(info) = self.sessions.get_session(sid)
                            && matches!(info.state, SessionState::Running)
                        {
                            valid_count += 1;
                            target_preview_lines.push(format!(
                                "  - {} (session {})",
                                info.title,
                                &sid[..sid.floor_char_boundary(8)]
                            ));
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
                    let hosts = resolved.host_records.clone();
                    let gmap = resolved.group_path_map.clone();
                    let group_arg = resolved.group_arg.clone();
                    for h in &hosts {
                        let gp = h
                            .group_id
                            .as_deref()
                            .and_then(|gid| gmap.get(gid))
                            .map(|(_, p)| format!("{p}/"))
                            .unwrap_or_default();
                        target_preview_lines
                            .push(format!("  - {gp}{} ({}:{})", h.label, h.address, h.port));
                    }
                    let base = group_arg.as_deref().unwrap_or("Cluster");
                    target_title = format!("{base} ({} host(s))", hosts.len());
                    selected_group_hosts = Some((hosts, gmap, group_arg));
                }

                // Freeze host connection identities BEFORE approval so address/port/proxy/chain
                // edits while approval is open are blocked (v0.4.0 Rev.2.1 P1-3).
                let frozen_host_identities: Vec<(String, ConnectionIdentitySnapshot)> =
                    if let Some((ref hosts, _, _)) = selected_group_hosts {
                        hosts
                            .iter()
                            .filter_map(|h| {
                                ConnectionIdentitySnapshot::for_host(&self.store, &h.id)
                                    .ok()
                                    .map(|snap| (h.label.clone(), snap))
                            })
                            .collect()
                    } else {
                        Vec::new()
                    };

                let confirm_summary = format!(
                    "Cluster Broadcast [{strategy}{}, mode={:?}]\nCommand:\n  {cmd_trim}\n\nTargets ({}):\n{}",
                    if fail_fast { ", failFast" } else { "" },
                    exec_mode,
                    target_preview_lines.len(),
                    target_preview_lines.join("\n")
                );

                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        required_scopes,
                        "broadcast_command",
                        args,
                        resolved,
                        target_title.clone(),
                        None,
                        confirm_summary,
                        Some(cmd_trim),
                        call_ctx,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }

                for (hlabel, snap) in &frozen_host_identities {
                    if let Err(drift_msg) =
                        verify_host_connection_identity_unchanged(&self.store, snap)
                    {
                        return McpControlRpcResponse::err(
                            "POLICY_CHANGED_DURING_APPROVAL",
                            format!(
                                "Host '{hlabel}' connection identity changed during approval: {drift_msg}"
                            ),
                        );
                    }
                }

                // Resolve execution targets & build FrozenTargetSet
                let mut failed_hosts: Vec<serde_json::Value> = Vec::new();
                let mut tabs_opened = 0usize;

                let headless_exec = explicit_sids.is_empty()
                    && matches!(exec_mode, ClusterExecMode::ExecOnly | ClusterExecMode::Auto)
                    && !auto_split;

                let frozen_set = if headless_exec {
                    let Some((hosts, _, _)) = selected_group_hosts else {
                        return McpControlRpcResponse::err(
                            "INVALID_ARGUMENT",
                            "no target hosts selected for broadcast",
                        );
                    };
                    match FrozenTargetSet::from_hosts(&self.store, &hosts) {
                        Ok(set) if !set.targets.is_empty() => set,
                        Ok(_) => {
                            return McpControlRpcResponse::err(
                                "SESSION_ERROR",
                                "no target hosts available for broadcast",
                            );
                        }
                        Err(e) => {
                            return McpControlRpcResponse::err("SESSION_ERROR", e.to_string());
                        }
                    }
                } else {
                    let mut ready_sids: Vec<String> = Vec::new();
                    if !explicit_sids.is_empty() {
                        for sid in explicit_sids {
                            match self.sessions.get_session(&sid) {
                                Ok(info) if matches!(info.state, SessionState::Running) => {
                                    ready_sids.push(info.session_id);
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
                        if bring_to_front && let Some(first_sid) = ready_sids.first() {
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
                                    ready_sids.push(info.session_id);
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
                                // Never implicitly reuse private-mode or tmux-attached sessions (v0.4.0 P1-3 / v0.6.0 P1-2)
                                if let Some(sess) = active.iter().find(|s| {
                                    s.host_id.as_deref() == Some(h.id.as_str())
                                        && matches!(s.state, SessionState::Running)
                                        && !s.private_mode
                                        && s.tmux_binding.is_none()
                                }) {
                                    ready_sids.push(sess.session_id.clone());
                                } else {
                                    failed_hosts.push(serde_json::json!({
                                        "hostId": h.id,
                                        "hostLabel": h.label,
                                        "error": "host has no running non-private SSH session (set autoConnect=true or call open_group_split first)",
                                    }));
                                }
                            }
                            if bring_to_front && let Some(first_sid) = ready_sids.first() {
                                let _ = self.mcp_focus_tx.send(McpFocusSessionEvent {
                                    session_id: first_sid.clone(),
                                    bring_to_front: true,
                                    client_name: client_name.to_string(),
                                });
                            }
                        }
                    }

                    if ready_sids.is_empty() {
                        return McpControlRpcResponse::err(
                            "SESSION_ERROR",
                            format!(
                                "no ready sessions available for broadcast: {:?}",
                                failed_hosts
                            ),
                        );
                    }

                    match FrozenTargetSet::from_sessions(&self.store, &self.sessions, &ready_sids) {
                        Ok(set) => set,
                        Err(e) => {
                            let payload = e.to_payload();
                            return McpControlRpcResponse::err(
                                if payload.code == "MIXED_PRIVATE_BATCH_DENIED" {
                                    "MIXED_PRIVATE_BATCH_DENIED"
                                } else {
                                    "SESSION_ERROR"
                                },
                                payload.detail,
                            );
                        }
                    }
                };

                let run_outcome = self
                    .cluster
                    .run_task(
                        Arc::clone(&self.store),
                        Arc::clone(&self.sessions),
                        Arc::new(frozen_set),
                        ClusterRunRequest {
                            task_id: None,
                            owner_window: format!("mcp:{client_id}"),
                            actor: ClusterActor::McpClient {
                                client_id: client_id.to_string(),
                                client_name: client_name.to_string(),
                            },
                            op_kind: ClusterOperationKind::CommandExec,
                            command: cmd_trim.to_string(),
                            exec_mode,
                            allow_pty_fallback: exec_mode == ClusterExecMode::Auto,
                            on_demand_connect: auto_connect,
                            accept_new_host_keys: false,
                            strategy: cluster_strategy,
                            fail_fast,
                            max_concurrency: DEFAULT_CLUSTER_CONCURRENCY,
                            per_host_timeout: Duration::from_secs(timeout_secs),
                            total_deadline: Some(rpc_deadline),
                            max_bytes_per_host,
                            strip_ansi,
                            task_auth: None,
                        },
                        Some(self.session_write_lock_map()),
                    )
                    .await;

                let mut results_json: Vec<serde_json::Value> = Vec::new();
                let mut skipped_json: Vec<serde_json::Value> = Vec::new();
                for r in &run_outcome.report.results {
                    if r.status == ClusterHostStatus::SkippedByFailFast {
                        skipped_json.push(serde_json::json!({
                            "sessionId": r.session_id,
                            "hostId": r.host_id,
                            "hostLabel": r.host_label,
                            "reason": r.error.clone().unwrap_or_else(|| "aborted by failFast".into()),
                        }));
                    } else {
                        results_json.push(serde_json::json!({
                            "sessionId": r.session_id.clone().unwrap_or_default(),
                            "hostId": r.host_id,
                            "hostLabel": r.host_label,
                            "status": r.status,
                            "channelUsed": r.channel_used,
                            "exitCode": r.exit_code,
                            "exitSignal": r.exit_signal,
                            "output": r.stdout,
                            "stderr": r.stderr,
                            "bytes": r.stdout.len(),
                            "stdoutTruncated": r.stdout_truncated,
                            "stderrTruncated": r.stderr_truncated,
                            "truncated": r.truncated,
                            "timedOut": r.status == ClusterHostStatus::TimedOut,
                            "durationMs": r.duration_ms,
                            "error": r.error,
                        }));
                    }
                }

                let mut outliers = run_outcome.report.outliers.clone();
                let mut outlier_set: std::collections::BTreeSet<String> =
                    outliers.drain(..).collect();
                for v in &failed_hosts {
                    if let Some(lbl) = v
                        .get("hostLabel")
                        .and_then(|s| s.as_str())
                        .or_else(|| v.get("sessionId").and_then(|s| s.as_str()))
                        .or_else(|| v.get("hostId").and_then(|s| s.as_str()))
                    {
                        outlier_set.insert(lbl.to_string());
                    }
                }
                let final_outliers: Vec<String> = outlier_set.into_iter().collect();

                let pre_exec_failed = failed_hosts.len();
                let rs = &run_outcome.report.summary;
                let total_executed = results_json.len();
                let target_total = rs.target_total + pre_exec_failed;
                let total_failed_hosts = rs.connect_failed + pre_exec_failed;
                let all_complete = rs.all_complete && pre_exec_failed == 0;
                let all_identical = rs.all_identical && pre_exec_failed == 0;
                let consensus = if pre_exec_failed > 0 {
                    ClusterConsensus::Incomplete
                } else {
                    rs.consensus
                };
                call_ctx.audit.failed_host_count = rs.failed + total_failed_hosts;
                call_ctx.audit.unknown_host_count = rs.unknown_outcome + rs.missing_exit;
                call_ctx.audit.execution_outcome_override = Some(
                    if rs.unknown_outcome > 0 || rs.missing_exit > 0 {
                        "outcome_unknown"
                    } else if rs.failed + total_failed_hosts + rs.timed_out > 0 {
                        if rs.succeeded > 0 {
                            "partial_failure"
                        } else if rs.timed_out > 0 && rs.failed + total_failed_hosts == 0 {
                            "timed_out"
                        } else {
                            "failed"
                        }
                    } else {
                        "succeeded"
                    }
                    .into(),
                );

                McpControlRpcResponse::success(serde_json::json!({
                    "command": cmd_trim,
                    "target": target_title,
                    "execMode": exec_mode,
                    "tabsOpened": tabs_opened,
                    "ansiStripped": strip_ansi,
                    "summary": {
                        "total": total_executed,
                        "targetTotal": target_total,
                        "succeeded": rs.succeeded,
                        "failed": rs.failed,
                        "failedHosts": total_failed_hosts,
                        "timedOut": rs.timed_out,
                        "truncated": rs.truncated,
                        "unknownOutcome": rs.unknown_outcome,
                        "missingExit": rs.missing_exit,
                        "cancelled": rs.cancelled,
                        "blockedByPolicy": rs.blocked_by_policy,
                        "skipped": skipped_json.len(),
                        "allComplete": all_complete,
                        "allIdentical": all_identical,
                        "consensus": consensus,
                        "parseStatus": rs.parse_status,
                        "uniqueOutputGroups": run_outcome.output_groups.len(),
                        "strategy": strategy,
                        "abortedByFailFast": rs.aborted_by_fail_fast,
                    },
                    "outputGroups": run_outcome.output_groups,
                    "structured": run_outcome.report.structured,
                    "outliers": final_outliers,
                    "truncatedHosts": run_outcome.report.truncated_hosts,
                    "unknownOutcomeHosts": run_outcome.report.unknown_outcome_hosts,
                    "results": results_json,
                    "skipped": skipped_json,
                    "failedHosts": failed_hosts,
                }))
            }
            "list_sftp_sessions" => {
                let ctx = McpVisibilityContext::build(&self.store);
                let sessions: Vec<_> = self
                    .sftp
                    .list_sessions()
                    .into_iter()
                    .filter(|s| is_sftp_visible_to_client(client, s, &ctx))
                    .collect();
                McpControlRpcResponse::success(serde_json::json!({
                    "sessions": sessions,
                    "count": sessions.len(),
                    "truncated": false
                }))
            }
            "open_sftp" => {
                let reuse_sid_arg = args.get("reuseSessionId").and_then(|v| v.as_str());
                let Some(target) = resolved.host_records.first().cloned() else {
                    return McpControlRpcResponse::err("NOT_FOUND", "saved host not found");
                };
                let gmap = &resolved.group_path_map;

                // Validate explicit `reuseSessionId` belongs to the SAME authorized non-private host
                if let Some(rsid) = reuse_sid_arg {
                    match self.sessions.get_session(rsid) {
                        Ok(sinfo) => {
                            if sinfo.private_mode {
                                return McpControlRpcResponse::err(
                                    "PRIVATE_SESSION_REUSE_DENIED",
                                    "cannot reuse a private terminal SSH session for MCP SFTP",
                                );
                            }
                            if sinfo.host_id.as_deref() != Some(target.id.as_str()) {
                                return McpControlRpcResponse::err(
                                    "MCP_TARGET_DENIED",
                                    "reuseSessionId does not belong to the authorized target host",
                                );
                            }
                        }
                        Err(_) => {
                            return McpControlRpcResponse::err(
                                "NOT_FOUND",
                                format!("reuseSessionId '{rsid}' not found"),
                            );
                        }
                    }
                }

                // Reuse already-open non-private SFTP session ONLY if bound to the exact target host
                if let Some(existing_id) =
                    self.sftp.find_non_private_sftp_session_for_host(&target.id)
                    && let Some(existing) = self
                        .sftp
                        .list_sessions()
                        .into_iter()
                        .find(|s| s.sftp_id == existing_id)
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
                        required_scopes,
                        "open_sftp",
                        args,
                        resolved,
                        format!("{display_name} ({}:{})", target.address, target.port),
                        None,
                        format!(
                            "Open SFTP session to saved host '{display_name}' ({}:{})",
                            target.address, target.port
                        ),
                        None,
                        call_ctx,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }

                let reuse_handle = reuse_sid_arg
                    .and_then(|sid| {
                        let sinfo = self.sessions.get_session(sid).ok()?;
                        if sinfo.private_mode
                            || sinfo.host_id.as_deref() != Some(target.id.as_str())
                        {
                            return None;
                        }
                        self.sessions.get_ssh_handle(sid)
                    })
                    .or_else(|| {
                        self.sessions
                            .list_sessions()
                            .into_iter()
                            .find(|s| {
                                !s.private_mode
                                    && s.host_id.as_deref() == Some(target.id.as_str())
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
                if resolved.has_prod() || resolved.has_unknown() || resolved.has_forced_approve() {
                    let sftp_label = self
                        .sftp
                        .list_sessions()
                        .into_iter()
                        .find(|s| s.sftp_id == sftp_id)
                        .map(|s| s.label)
                        .unwrap_or_else(|| format!("sftp:{sftp_id}"));
                    if let Err((code, msg)) = self
                        .confirm_write_op(
                            client_id,
                            client_name,
                            required_scopes,
                            "close_sftp",
                            args,
                            resolved,
                            sftp_label,
                            None,
                            format!("Close PROD SFTP session {sftp_id}"),
                            None,
                            call_ctx,
                        )
                        .await
                    {
                        return McpControlRpcResponse::err(code, msg);
                    }
                }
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
                    Ok((resolved_path, entries)) => {
                        McpControlRpcResponse::success(serde_json::json!({
                            "sftpId": sftp_id,
                            "path": resolved_path,
                            "entries": entries,
                            "count": entries.len(),
                            "truncated": false
                        }))
                    }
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
                if is_sensitive_sftp_path(remote_path) {
                    let target_label = self
                        .sftp
                        .list_sessions()
                        .into_iter()
                        .find(|s| s.sftp_id == sftp_id)
                        .map(|i| i.label)
                        .unwrap_or_else(|| sftp_id.to_string());
                    if let Err((code, msg)) = self
                        .confirm_write_op(
                            client_id,
                            client_name,
                            required_scopes,
                            "sftp_read_file",
                            args,
                            resolved,
                            target_label,
                            None,
                            format!("Read sensitive remote file: {remote_path}"),
                            None,
                            call_ctx,
                        )
                        .await
                    {
                        return McpControlRpcResponse::err(code, msg);
                    }
                }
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
                if remote_path.trim().is_empty() {
                    return McpControlRpcResponse::err(
                        "INVALID_ARGUMENT",
                        "remotePath cannot be empty",
                    );
                }
                let Some(content) = args.get("content").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing content");
                };
                if content.len() > MAX_SAFE_INTEGRITY_BYTES {
                    return McpControlRpcResponse::err(
                        "FILE_TOO_LARGE_FOR_SAFE_OVERWRITE",
                        format!(
                            "Write payload ({} bytes) exceeds safe integrity check limit ({MAX_SAFE_INTEGRITY_BYTES} bytes); refusing automated write without full post-write SHA-256 verification.",
                            content.len()
                        ),
                    );
                }
                let do_backup = args.get("backup").and_then(|v| v.as_bool()).unwrap_or(true);

                // Checkpoint 1 (Pre-check): Inspect target strictly within 4 MiB safety limit.
                // - Existing & readable <= 4 MiB -> full SHA-256 snapshot + Diff + hidden backup
                // - Explicit NotFound -> new-file mode (verified absent at Checkpoints 2 & 3)
                // - Existing & unreadable OR > 4 MiB -> HARD BLOCK (never skip diff/backup!)
                let snap = match self
                    .sftp
                    .inspect_remote_target_for_safe_write(
                        sftp_id,
                        remote_path,
                        MAX_SAFE_INTEGRITY_BYTES,
                    )
                    .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        let p = e.to_payload();
                        return McpControlRpcResponse::err(p.code, p.detail);
                    }
                };

                let sftp_label = self
                    .sftp
                    .list_sessions()
                    .into_iter()
                    .find(|s| s.sftp_id == sftp_id)
                    .map(|s| s.label)
                    .unwrap_or_else(|| format!("sftp:{sftp_id}"));

                let resolved_note = if snap.resolved_path != remote_path {
                    format!("Resolved symlink: {}\n", snap.resolved_path)
                } else {
                    String::new()
                };
                let backup_line = if do_backup && snap.existed {
                    "Backup: enabled (hidden .flip-bak.*)\n"
                } else if snap.existed {
                    "Backup: disabled\n"
                } else {
                    "Mode: create new file (must remain absent until replace)\n"
                };

                let (preview, diff_body, added_lines, removed_lines) = match &snap.bytes {
                    Some(old) => {
                        let old_str = String::from_utf8_lossy(old);
                        let diff = build_compact_diff_preview(&old_str, content, 55);
                        let (add_n, rem_n) = count_unified_diff_lines(&diff);
                        let p = format!(
                            "File: {remote_path} ({} B -> {} B)\n{resolved_note}{backup_line}\n{diff}",
                            old.len(),
                            content.len()
                        );
                        (p, diff, add_n, rem_n)
                    }
                    None => {
                        let head: String = content.lines().take(25).collect::<Vec<_>>().join("\n");
                        let add_n = content.lines().count();
                        let diff = content
                            .lines()
                            .take(120)
                            .map(|l| format!("+{l}"))
                            .collect::<Vec<_>>()
                            .join("\n");
                        let p = format!(
                            "File: {remote_path} ({} bytes, new file)\n{resolved_note}{backup_line}\n{head}",
                            content.len()
                        );
                        (p, diff, add_n, 0)
                    }
                };

                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        required_scopes,
                        "sftp_write_file",
                        args,
                        resolved,
                        format!("{sftp_label} · {remote_path}"),
                        None,
                        preview,
                        None,
                        call_ctx,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }

                // Checkpoint 2 (Post-approval): Ensure remote file did not appear or change during approval
                if let Err(e) = self
                    .sftp
                    .verify_remote_snapshot_unchanged(
                        sftp_id,
                        &snap,
                        "CONFLICT_MODIFIED_DURING_APPROVAL",
                        MAX_SAFE_INTEGRITY_BYTES,
                    )
                    .await
                {
                    let p = e.to_payload();
                    return McpControlRpcResponse::err(p.code, p.detail);
                }

                // Checkpoints 3 & 4: Safe atomic replace with hidden rotated backup & post-write SHA-256 verify
                let max_backups = self
                    .store
                    .get_settings()
                    .map(|s| s.sftp.max_remote_backups_per_file)
                    .unwrap_or(5)
                    .max(1);
                let write_opts = SftpSafeWriteOptions {
                    conflict_policy: SftpConflictPolicy::Overwrite,
                    allow_non_atomic_fallback: false,
                    allow_ownership_change: false,
                    caller: SftpWriteCaller::McpTool,
                    environment_override: None,
                    expected_orig_mtime: snap.mtime,
                    expected_orig_size: snap.existed.then_some(snap.size),
                    expected_orig_sha256: snap.sha256.clone(),
                    expect_not_exists: !snap.existed,
                    local_backup_data_dir: None,
                    create_remote_backup: do_backup && snap.existed,
                    max_remote_backups: max_backups,
                    follow_symlink_to_real_target: true,
                    verify_after_replace: true,
                };

                match self
                    .sftp
                    .safe_write_remote_bytes(
                        sftp_id,
                        &snap.resolved_path,
                        content.as_bytes(),
                        write_opts,
                    )
                    .await
                {
                    Ok(out) => {
                        call_ctx.audit.change_stats = Some(McpAuditChangeStats {
                            remote_path: Some(remote_path.to_string()),
                            files_changed: 1,
                            added_lines,
                            removed_lines,
                            replacements: 0,
                            bytes_written: out.bytes_written,
                        });
                        call_ctx.audit.runtime_diff = Some(PendingRuntimeDiff {
                            tool: "sftp_write_file".into(),
                            remote_path: remote_path.to_string(),
                            target_label: sftp_label.clone(),
                            added_lines,
                            removed_lines,
                            raw_diff: diff_body,
                            rollback_id: None,
                        });
                        McpControlRpcResponse::success(serde_json::json!({
                            "sftpId": sftp_id,
                            "remotePath": remote_path,
                            "resolvedPath": out.resolved_path,
                            "bytesWritten": out.bytes_written,
                            "newSha256": out.new_sha256,
                            "backupPath": out.remote_backup_path
                        }))
                    }
                    Err(e) => {
                        let p = e.to_payload();
                        if p.code == "SFTP_REPLACE_OUTCOME_UNKNOWN" {
                            call_ctx.audit.execution_outcome_override =
                                Some("outcome_unknown".into());
                            call_ctx.audit.unknown_host_count = 1;
                        }
                        McpControlRpcResponse::err(p.code, p.detail)
                    }
                }
            }
            "sftp_patch_file" => {
                let Some(sftp_id) = args.get("sftpId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing sftpId");
                };
                let Some(remote_path) = args.get("remotePath").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing remotePath");
                };
                if remote_path.trim().is_empty() {
                    return McpControlRpcResponse::err(
                        "INVALID_ARGUMENT",
                        "remotePath cannot be empty",
                    );
                }
                let do_backup = args.get("backup").and_then(|v| v.as_bool()).unwrap_or(true);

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

                // Checkpoint 1 (Pre-check): Inspect existing remote file strictly within 4 MiB limit
                let snap = match self
                    .sftp
                    .inspect_remote_target_for_safe_write(
                        sftp_id,
                        remote_path,
                        MAX_SAFE_INTEGRITY_BYTES,
                    )
                    .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        let p = e.to_payload();
                        return McpControlRpcResponse::err(p.code, p.detail);
                    }
                };
                let Some(old_bytes) = snap.bytes.clone() else {
                    return McpControlRpcResponse::err(
                        "NOT_FOUND",
                        format!("remote file does not exist: {remote_path}"),
                    );
                };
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
                if patched_str.len() > MAX_SAFE_INTEGRITY_BYTES {
                    return McpControlRpcResponse::err(
                        "FILE_TOO_LARGE_FOR_SAFE_OVERWRITE",
                        format!(
                            "Patched file content ({} bytes) exceeds safe integrity check limit ({MAX_SAFE_INTEGRITY_BYTES} bytes); refusing automated write without full post-write SHA-256 verification.",
                            patched_str.len()
                        ),
                    );
                }

                let sftp_label = self
                    .sftp
                    .list_sessions()
                    .into_iter()
                    .find(|s| s.sftp_id == sftp_id)
                    .map(|s| s.label)
                    .unwrap_or_else(|| format!("sftp:{sftp_id}"));

                let diff = build_compact_diff_preview(&old_str, &patched_str, 55);
                let resolved_note = if snap.resolved_path != remote_path {
                    format!("Resolved symlink: {}\n", snap.resolved_path)
                } else {
                    String::new()
                };
                let backup_line = if do_backup {
                    "Backup: enabled (hidden .flip-bak.*)\n"
                } else {
                    "Backup: disabled\n"
                };
                let preview = format!(
                    "File: {remote_path} ({} B -> {} B, {replacements} replacement(s))\n{resolved_note}{backup_line}\n{diff}",
                    old_bytes.len(),
                    patched_str.len()
                );

                let (added_lines, removed_lines) = count_unified_diff_lines(&diff);
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        required_scopes,
                        "sftp_patch_file",
                        args,
                        resolved,
                        format!("{sftp_label} · {remote_path}"),
                        None,
                        preview,
                        None,
                        call_ctx,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }

                // Checkpoint 2 (Post-approval): Re-verify target SHA-256 unchanged during approval
                if let Err(e) = self
                    .sftp
                    .verify_remote_snapshot_unchanged(
                        sftp_id,
                        &snap,
                        "CONFLICT_MODIFIED_DURING_APPROVAL",
                        MAX_SAFE_INTEGRITY_BYTES,
                    )
                    .await
                {
                    let p = e.to_payload();
                    return McpControlRpcResponse::err(p.code, p.detail);
                }

                // Checkpoints 3 & 4: Safe atomic replace with hidden rotated backup & post-write SHA-256 verify
                let max_backups = self
                    .store
                    .get_settings()
                    .map(|s| s.sftp.max_remote_backups_per_file)
                    .unwrap_or(5)
                    .max(1);
                let write_opts = SftpSafeWriteOptions {
                    conflict_policy: SftpConflictPolicy::Overwrite,
                    allow_non_atomic_fallback: false,
                    allow_ownership_change: false,
                    caller: SftpWriteCaller::McpTool,
                    environment_override: None,
                    expected_orig_mtime: snap.mtime,
                    expected_orig_size: Some(snap.size),
                    expected_orig_sha256: snap.sha256.clone(),
                    expect_not_exists: false,
                    local_backup_data_dir: None,
                    create_remote_backup: do_backup,
                    max_remote_backups: max_backups,
                    follow_symlink_to_real_target: true,
                    verify_after_replace: true,
                };

                match self
                    .sftp
                    .safe_write_remote_bytes(
                        sftp_id,
                        &snap.resolved_path,
                        patched_str.as_bytes(),
                        write_opts,
                    )
                    .await
                {
                    Ok(out) => {
                        call_ctx.audit.change_stats = Some(McpAuditChangeStats {
                            remote_path: Some(remote_path.to_string()),
                            files_changed: 1,
                            added_lines,
                            removed_lines,
                            replacements,
                            bytes_written: out.bytes_written,
                        });
                        call_ctx.audit.runtime_diff = Some(PendingRuntimeDiff {
                            tool: "sftp_patch_file".into(),
                            remote_path: remote_path.to_string(),
                            target_label: sftp_label.clone(),
                            added_lines,
                            removed_lines,
                            raw_diff: diff,
                            rollback_id: None,
                        });
                        McpControlRpcResponse::success(serde_json::json!({
                            "sftpId": sftp_id,
                            "remotePath": remote_path,
                            "resolvedPath": out.resolved_path,
                            "hunksApplied": hunks.len(),
                            "replacements": replacements,
                            "bytesWritten": out.bytes_written,
                            "newSha256": out.new_sha256,
                            "backupPath": out.remote_backup_path
                        }))
                    }
                    Err(e) => {
                        let p = e.to_payload();
                        if p.code == "SFTP_REPLACE_OUTCOME_UNKNOWN" {
                            call_ctx.audit.execution_outcome_override =
                                Some("outcome_unknown".into());
                            call_ctx.audit.unknown_host_count = 1;
                        }
                        McpControlRpcResponse::err(p.code, p.detail)
                    }
                }
            }
            "broadcast_sftp_patch" => {
                let Some(remote_path) = args.get("remotePath").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing remotePath");
                };
                if remote_path.trim().is_empty() {
                    return McpControlRpcResponse::err(
                        "INVALID_ARGUMENT",
                        "remotePath cannot be empty",
                    );
                }
                let do_backup = args.get("backup").and_then(|v| v.as_bool()).unwrap_or(true);
                let abort_on_precheck_fail = args
                    .get("abortOnPrecheckFail")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let strategy_str = match args.get("strategy").and_then(|v| v.as_str()) {
                    Some("parallel") => "parallel",
                    Some("serial") => "serial",
                    _ => "canary",
                };
                let strategy_enum = match strategy_str {
                    "parallel" => ClusterStrategy::Parallel,
                    "serial" => ClusterStrategy::Serial,
                    _ => ClusterStrategy::Canary,
                };
                let fail_fast = args
                    .get("failFast")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(strategy_str != "parallel");
                let verify_cmd: Option<String> = args
                    .get("verifyCommand")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let rollback_on_verify_fail = args
                    .get("rollbackOnVerifyFail")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let rollback_on_verify_timeout = args
                    .get("rollbackOnVerifyTimeout")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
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

                let targets = resolved.host_records.clone();
                let gmap = &resolved.group_path_map;
                let group_arg = resolved.group_arg.clone();

                let mut display_names = HashMap::with_capacity(targets.len());
                for h in &targets {
                    let gp = h
                        .group_id
                        .as_deref()
                        .and_then(|gid| gmap.get(gid))
                        .map(|(_, p)| p.clone());
                    let display_name = match &gp {
                        Some(p) => format!("{p}/{}", h.label),
                        None => h.label.clone(),
                    };
                    display_names.insert(h.id.clone(), display_name);
                }

                let frozen_set = match FrozenTargetSet::from_hosts(&self.store, &targets) {
                    Ok(set) => Arc::new(set),
                    Err(e) => return McpControlRpcResponse::err("HOST_ERROR", e.to_string()),
                };

                let actor = ClusterActor::McpClient {
                    client_id: client_id.to_string(),
                    client_name: client_name.to_string(),
                };
                let mcp_owner_window = format!("mcp:{client_id}");
                let patches = self.cluster.patches();

                // Stage 1: Unified precheck + multi-variant Diff preview + single-use PreparedPatch
                let prep = match patches
                    .prepare_cluster_patch(
                        Arc::clone(&self.store),
                        Arc::clone(&self.sessions),
                        Arc::clone(&self.sftp),
                        Arc::clone(&frozen_set),
                        PrepareClusterPatchRequest {
                            owner_window: mcp_owner_window.clone(),
                            actor: actor.clone(),
                            remote_path: remote_path.to_string(),
                            patch_spec: ClusterPatchSpec::Hunks { hunks },
                            strategy: strategy_enum,
                            fail_fast,
                            backup: do_backup,
                            abort_on_precheck_fail,
                            verify_command: verify_cmd.clone(),
                            // Preserve existing MCP PTY verifyCommand compatibility when an active
                            // non-private session exists, otherwise uses independent SSH exec.
                            verify_exec_mode: ClusterExecMode::InteractivePty,
                            verify_timeout_secs,
                            rollback_on_verify_fail,
                            rollback_on_verify_timeout,
                            display_names,
                            keep_new_sftp_open: true,
                            accept_new_host_keys: false,
                        },
                    )
                    .await
                {
                    Ok(p) => p,
                    Err(crate::error::FlipError::PolicyDenied { code, message, .. }) => {
                        return McpControlRpcResponse::err(code, message);
                    }
                    Err(e) => return McpControlRpcResponse::err("PATCH_FAILED", e.to_string()),
                };

                // RAII cleanup guard: if the MCP client disconnects / cancels mid-approval before
                // Stage 3 consumes `prep.patch_id`, immediately discard and close newly opened SFTP channels.
                struct PreparedPatchCleanupGuard<'a> {
                    patches: Arc<crate::cluster::patch::ClusterPatchManager>,
                    sftp: &'a crate::sftp::SftpManager,
                    owner_window: String,
                    patch_id: Option<String>,
                }
                impl Drop for PreparedPatchCleanupGuard<'_> {
                    fn drop(&mut self) {
                        if let Some(pid) = self.patch_id.take() {
                            self.patches.discard_prepared_patch(
                                &self.owner_window,
                                &pid,
                                self.sftp,
                            );
                        }
                    }
                }
                let mut prep_guard = PreparedPatchCleanupGuard {
                    patches: Arc::clone(&patches),
                    sftp: &self.sftp,
                    owner_window: mcp_owner_window.clone(),
                    patch_id: Some(prep.patch_id.clone()),
                };

                // Stage 2: Interactive approval with unified multi-diff card
                let base = group_arg.as_deref().unwrap_or("Cluster");
                let target_label = format!(
                    "{base} ({} host(s)) · {remote_path}",
                    prep.ready_hosts.len()
                );

                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        required_scopes,
                        "broadcast_sftp_patch",
                        args,
                        resolved,
                        target_label.clone(),
                        None,
                        prep.unified_preview_text.clone(),
                        verify_cmd.as_deref(),
                        call_ctx,
                    )
                    .await
                {
                    drop(prep_guard);
                    return McpControlRpcResponse::err(code, msg);
                }

                // Stage 3: Execute single-use PreparedPatch with rollback capacity reservation,
                // independent RollbackRecord, PendingVerifyRecord on unknown replace, and fail vs timeout split
                prep_guard.patch_id = None;
                let report = match patches
                    .execute_prepared_patch(
                        Arc::clone(&self.store),
                        Arc::clone(&self.sessions),
                        Arc::clone(&self.sftp),
                        self.session_write_lock_map(),
                        ExecutePreparedPatchRequest {
                            patch_id: prep.patch_id.clone(),
                            owner_window: mcp_owner_window,
                            actor,
                            expected_remote_path: Some(remote_path.to_string()),
                            expected_target_set_hash: Some(prep.target_set_hash.clone()),
                            allow_without_full_rollback: false,
                            task_auth: None,
                            total_deadline: Some(rpc_deadline),
                        },
                    )
                    .await
                {
                    Ok(rep) => rep,
                    Err(crate::error::FlipError::PolicyDenied { code, message, .. }) => {
                        return McpControlRpcResponse::err(code, message);
                    }
                    Err(e) => return McpControlRpcResponse::err("PATCH_FAILED", e.to_string()),
                };

                let results_json: Vec<serde_json::Value> = report
                    .results
                    .iter()
                    .map(|r| {
                        serde_json::json!({
                            "hostId": r.host_id,
                            "hostLabel": r.host_label,
                            "sftpId": r.sftp_id,
                            "resolvedPath": r.resolved_path,
                            "ok": r.ok,
                            "status": r.status.as_legacy_str(),
                            "replacements": r.replacements,
                            "bytesWritten": r.bytes_written,
                            "newSha256": r.new_sha256,
                            "backupPath": r.backup_path,
                            "verifyExitCode": r.verify_exit_code,
                            "verifyOutput": r.verify_output,
                            "rolledBack": r.rolled_back,
                            "rollbackAbortedConflict": r.rollback_aborted_conflict,
                            "pendingVerifyId": r.pending_verify_id,
                            "error": r.error,
                        })
                    })
                    .collect();
                let skipped_json: Vec<serde_json::Value> = report
                    .skipped_hosts
                    .iter()
                    .map(|s| {
                        serde_json::json!({
                            "hostId": s.host_id,
                            "hostLabel": s.host_label,
                            "status": "aborted_remaining_hosts",
                            "reason": s.error.clone().unwrap_or_default(),
                        })
                    })
                    .collect();
                let failed_hosts_json: Vec<serde_json::Value> = report
                    .failed_precheck_hosts
                    .iter()
                    .map(|f| {
                        serde_json::json!({
                            "hostId": f.host_id,
                            "hostLabel": f.host_label,
                            "displayName": f.display_name,
                            "stage": f.stage,
                            "error": f.error,
                        })
                    })
                    .collect();

                let (added_lines, removed_lines) =
                    count_unified_diff_lines(&prep.unified_preview_text);
                let total_replacements: usize = report.results.iter().map(|r| r.replacements).sum();
                let total_bytes_written: u64 = report.results.iter().map(|r| r.bytes_written).sum();
                call_ctx.audit.change_stats = Some(McpAuditChangeStats {
                    remote_path: Some(report.remote_path.clone()),
                    files_changed: report.succeeded,
                    added_lines,
                    removed_lines,
                    replacements: total_replacements,
                    bytes_written: total_bytes_written,
                });
                call_ctx.audit.rollback_id = report.rollback_id.clone();
                call_ctx.audit.pending_verify_ids = report.pending_verify_ids.clone();
                call_ctx.audit.failed_host_count = report.failed + report.precheck_failed;
                call_ctx.audit.unknown_host_count =
                    report.unknown_replace_count + report.unknown_verify_count;
                call_ctx.audit.pending_verify_count = report.pending_verify_ids.len();
                call_ctx.audit.execution_outcome_override = Some(
                    if report.rollback_failed_count > 0
                        || report.rollback_aborted_conflict_count > 0
                    {
                        "rollback_failed"
                    } else if !report.pending_verify_ids.is_empty() {
                        "pending_verify"
                    } else if report.unknown_replace_count > 0 || report.unknown_verify_count > 0 {
                        "outcome_unknown"
                    } else if report.failed > 0 || report.skipped > 0 || report.precheck_failed > 0
                    {
                        if report.succeeded > 0 {
                            "partial_failure"
                        } else {
                            "failed"
                        }
                    } else {
                        "succeeded"
                    }
                    .into(),
                );
                call_ctx.audit.runtime_diff = Some(PendingRuntimeDiff {
                    tool: "broadcast_sftp_patch".into(),
                    remote_path: report.remote_path.clone(),
                    target_label,
                    added_lines,
                    removed_lines,
                    raw_diff: prep.unified_preview_text,
                    rollback_id: report.rollback_id.clone(),
                });

                McpControlRpcResponse::success(serde_json::json!({
                    "remotePath": report.remote_path,
                    "strategy": strategy_str,
                    "rolloutStatus": report.rollout_status,
                    "rollbackId": report.rollback_id,
                    "backup": report.backup,
                    "abortOnPrecheckFail": report.abort_on_precheck_fail,
                    "distinctDiffGroups": report.distinct_diff_groups,
                    "verifyCommand": report.verify_command,
                    "rollbackOnVerifyFail": report.rollback_on_verify_fail,
                    "rollbackOnVerifyTimeout": report.rollback_on_verify_timeout,
                    "abortedByFailFast": report.aborted_by_fail_fast,
                    "pendingVerifyIds": report.pending_verify_ids,
                    "summary": {
                        "total": results_json.len(),
                        "succeeded": report.succeeded,
                        "failed": report.failed,
                        "rolledBackSingleHost": report.rolled_back_count,
                        "rolledBack": report.rolled_back_count,
                        "rollbackAbortedConflict": report.rollback_aborted_conflict_count,
                        "rollbackFailed": report.rollback_failed_count,
                        "unknownReplace": report.unknown_replace_count,
                        "unknownVerify": report.unknown_verify_count,
                        "abortedRemainingHosts": skipped_json.len(),
                        "skipped": skipped_json.len(),
                        "precheckFailed": failed_hosts_json.len(),
                    },
                    "results": results_json,
                    "skipped": skipped_json,
                    "failedHosts": failed_hosts_json,
                }))
            }
            "start_port_forward" => {
                let Some(rule_id) = args.get("ruleId").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing ruleId");
                };
                let Some(rule) = resolved.resolved_pf_rule.clone() else {
                    return McpControlRpcResponse::err("NOT_FOUND", "port forward rule not found");
                };
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        required_scopes,
                        "start_port_forward",
                        args,
                        resolved,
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
                        call_ctx,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }
                let prompt_req = self
                    .sessions
                    .make_prompt_requester(format!("mcp-pf-{rule_id}"));
                match self
                    .pf
                    .start_rule(Arc::clone(&self.store), rule, None, None, prompt_req)
                    .await
                {
                    Ok(st) => {
                        McpControlRpcResponse::success(serde_json::to_value(st).unwrap_or_default())
                    }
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
                        required_scopes,
                        "stop_port_forward",
                        args,
                        resolved,
                        rule_id.to_string(),
                        None,
                        format!("Stop port forward rule {rule_id}"),
                        None,
                        call_ctx,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }
                match self.pf.stop_rule(rule_id, None).await {
                    Ok(st) => {
                        McpControlRpcResponse::success(serde_json::to_value(st).unwrap_or_default())
                    }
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
                        required_scopes,
                        "export_config",
                        args,
                        resolved,
                        dest.to_string(),
                        None,
                        format!("Export sanitized configuration bundle (zero secrets) to '{dest}'"),
                        None,
                        call_ctx,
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
                match export_bundle(
                    &self.store,
                    &self.data_dir,
                    &PathBuf::from(dest),
                    &opts,
                    None,
                ) {
                    Ok(res) => McpControlRpcResponse::success(
                        serde_json::to_value(res).unwrap_or_default(),
                    ),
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
                        required_scopes,
                        "import_config",
                        args,
                        resolved,
                        src.to_string(),
                        None,
                        format!("Import configuration bundle (merge strategy) from '{src}'"),
                        None,
                        call_ctx,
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
                    Ok(res) => McpControlRpcResponse::success(
                        serde_json::to_value(res).unwrap_or_default(),
                    ),
                    Err(e) => McpControlRpcResponse::err("BUNDLE_ERROR", e.to_string()),
                }
            }
            "tmux_list_sessions" => {
                let Some(host) = resolved.host_records.first() else {
                    return McpControlRpcResponse::err("NOT_FOUND", "target host not found");
                };
                let req = crate::tmux::TmuxDiscoverRequest {
                    host_id: host.id.clone(),
                    socket_name: args
                        .get("socketName")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    source_session_id: args
                        .get("sessionId")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    on_demand_connect: args
                        .get("onDemandConnect")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true),
                    accept_new_host_keys: false,
                };
                match crate::tmux::discover_host_tmux(
                    Arc::clone(&self.store),
                    Arc::clone(&self.sessions),
                    req,
                )
                .await
                {
                    Ok(inv) => McpControlRpcResponse::success(
                        serde_json::to_value(inv).unwrap_or_default(),
                    ),
                    Err(e) => {
                        let p = e.to_payload();
                        McpControlRpcResponse::err(p.code, p.detail)
                    }
                }
            }
            "tmux_capture_pane" => {
                let Some(host) = resolved.host_records.first() else {
                    return McpControlRpcResponse::err("NOT_FOUND", "target host not found");
                };
                let Some(target) = args.get("target").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing target");
                };
                let req = crate::tmux::TmuxCapturePaneRequest {
                    host_id: host.id.clone(),
                    target: target.to_string(),
                    lines: args.get("lines").and_then(|v| v.as_u64()).map(|n| n as u32),
                    socket_name: args
                        .get("socketName")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    source_session_id: args
                        .get("sessionId")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    on_demand_connect: args
                        .get("onDemandConnect")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true),
                    accept_new_host_keys: false,
                };
                match crate::tmux::capture_tmux_pane(
                    Arc::clone(&self.store),
                    Arc::clone(&self.sessions),
                    req,
                )
                .await
                {
                    Ok(res) => McpControlRpcResponse::success(
                        serde_json::to_value(res).unwrap_or_default(),
                    ),
                    Err(e) => {
                        let p = e.to_payload();
                        McpControlRpcResponse::err(p.code, p.detail)
                    }
                }
            }
            "tmux_send_keys" => {
                let Some(host) = resolved.host_records.first() else {
                    return McpControlRpcResponse::err("NOT_FOUND", "target host not found");
                };
                let Some(target) = args.get("target").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing target");
                };
                let Some(keys) = args.get("keys").and_then(|v| v.as_str()) else {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "missing keys");
                };
                if let Err(e) = crate::tmux::validate_tmux_target(target) {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", e.to_string());
                }
                let enter = args.get("enter").and_then(|v| v.as_bool()).unwrap_or(true);
                let sid_opt = args
                    .get("sessionId")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        required_scopes,
                        "tmux_send_keys",
                        args,
                        resolved,
                        host.label.clone(),
                        sid_opt.clone(),
                        format!(
                            "Send {} byte(s) to tmux target '{}' on '{}' (enter={})",
                            keys.len(),
                            target,
                            host.label,
                            enter
                        ),
                        Some(keys),
                        call_ctx,
                    )
                    .await
                {
                    return McpControlRpcResponse::err(code, msg);
                }

                let req = crate::tmux::TmuxSendKeysRequest {
                    host_id: host.id.clone(),
                    target: target.to_string(),
                    keys: keys.to_string(),
                    enter,
                    socket_name: args
                        .get("socketName")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    source_session_id: sid_opt,
                    on_demand_connect: true,
                    accept_new_host_keys: false,
                };
                match crate::tmux::send_tmux_keys(
                    Arc::clone(&self.store),
                    Arc::clone(&self.sessions),
                    req,
                )
                .await
                {
                    Ok(res) => McpControlRpcResponse::success(
                        serde_json::to_value(res).unwrap_or_default(),
                    ),
                    Err(e) => {
                        let p = e.to_payload();
                        McpControlRpcResponse::err(p.code, p.detail)
                    }
                }
            }
            _ => McpControlRpcResponse::err("TOOL_NOT_FOUND", format!("unhandled tool '{tool}'")),
        }
    }
}
