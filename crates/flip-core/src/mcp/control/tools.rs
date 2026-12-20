use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::task::JoinSet;

use crate::bundle::{ExportOptions, ImportStrategy, export_bundle, import_bundle};
use crate::cluster::runner::{ClusterRunRequest, DEFAULT_CLUSTER_CONCURRENCY};
use crate::cluster::{
    ClusterActor, ClusterCallSource, ClusterConsensus, ClusterExecMode, ClusterHostStatus,
    ClusterOperationKind, ClusterStrategy, ConnectionIdentitySnapshot, FrozenTargetSet,
    verify_host_connection_identity_unchanged,
};
use crate::mcp::policy::{
    ResolvedMcpTargets, build_host_governance_map, is_group_visible_to_deny,
    is_history_record_visible_to_deny, is_pf_rule_visible_to_deny, is_session_log_visible_to_deny,
    is_session_visible_to_deny, is_sftp_visible_to_deny,
};
use crate::mcp::store::{McpClientRecord, ProdAccessPolicy};
use crate::mcp::{
    TextPatchHunk, apply_text_patches, build_compact_diff_preview, is_safe_readonly_command,
    strip_ansi_and_osc,
};
use crate::pty::LocalPtyOptions;
use crate::recording::{list_session_logs, read_session_log_events};
use crate::session::{SessionInputActor, SessionState};
use crate::sftp::{
    MAX_SAFE_INTEGRITY_BYTES, SftpConflictPolicy, SftpSafeWriteOptions, SftpWriteCaller,
};
use crate::ssh::client::{
    RECOVERY_NEEDS_MANUAL_AUTH, SshConnectContext, make_non_interactive_prompt_requester,
    open_ssh_authenticated_handle, resolve_connect_target,
};
use crate::ssh::stats::collect_ssh_host_stats;
use crate::ssh::types::SshConnectRequest;
use crate::store::new_uuid_v7;

use super::cluster::{
    HostPatchOutcome, PreparedHostPatch, apply_and_verify_single_host_patch, build_group_path_map,
    host_matches_group, open_or_reuse_host_sftp, run_command_in_session_arc, sanitize_host_for_mcp,
    summarize_groups_for_mcp, summarize_pf_rules_for_mcp,
};
use super::{McpControlRpcResponse, McpFocusSessionEvent, McpRuntime, McpSessionOpenedEvent};

impl McpRuntime {
    pub(super) async fn execute_authorized_tool(
        self: &Arc<Self>,
        client: &McpClientRecord,
        required_scopes: &[&str],
        tool: &str,
        args: &serde_json::Value,
        resolved: &ResolvedMcpTargets,
        settings: &crate::store::settings::McpSettings,
        rpc_deadline: Instant,
    ) -> McpControlRpcResponse {
        let client_id = client.id.as_str();
        let client_name = client.client_name.as_str();
        let deny_prod = client.policy.prod_access == ProdAccessPolicy::Deny;
        match tool {
            "list_groups" => {
                let hosts: Vec<_> = self
                    .store
                    .list_hosts()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|h| !deny_prod || !h.effective_environment.is_prod())
                    .collect();
                match self.store.list_groups() {
                    Ok(groups) => {
                        let visible_groups: Vec<_> = groups
                            .into_iter()
                            .filter(|g| !deny_prod || is_group_visible_to_deny(g))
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
                let groups = self.store.list_groups().unwrap_or_default();
                let gmap = build_group_path_map(&groups);
                match self.store.list_hosts() {
                    Ok(hosts) => {
                        let out: Vec<serde_json::Value> = hosts
                            .into_iter()
                            .filter(|h| {
                                if deny_prod && h.effective_environment.is_prod() {
                                    return false;
                                }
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
                if let Some(h) = resolved.host_records.first().cloned() {
                    McpControlRpcResponse::success(sanitize_host_for_mcp(h, &resolved.group_path_map))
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
                let host_gov = build_host_governance_map(&self.store);
                match self.store.list_port_forward_rules() {
                    Ok(rules) => {
                        let visible: Vec<_> = rules
                            .into_iter()
                            .filter(|r| !deny_prod || is_pf_rule_visible_to_deny(r, &host_gov))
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
                let host_gov = build_host_governance_map(&self.store);
                let sessions: Vec<_> = self
                    .sessions
                    .list_sessions()
                    .into_iter()
                    .filter(|s| !deny_prod || is_session_visible_to_deny(s, &host_gov))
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
                let explicit_sids = &resolved.explicit_session_ids;
                let on_demand_connect = explicit_sids.is_empty()
                    && args
                        .get("onDemandConnect")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);

                let mut targets: Vec<(String, Option<String>, String)> = Vec::new();
                let mut to_dial: Vec<(crate::store::entities::HostRecord, ConnectionIdentitySnapshot)> =
                    Vec::new();
                let mut unconnected: Vec<serde_json::Value> = Vec::new();
                let matched_hosts_count: usize;

                if !explicit_sids.is_empty() {
                    matched_hosts_count = explicit_sids.len();
                    for sid in explicit_sids {
                        match self.sessions.get_session(sid) {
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
                    let selected = &resolved.host_records;
                    let gmap = &resolved.group_path_map;
                    matched_hosts_count = selected.len();
                    let active_sessions = self.sessions.list_sessions();
                    for h in selected {
                        let gp = h
                            .group_id
                            .as_deref()
                            .and_then(|gid| gmap.get(gid))
                            .map(|(_, p)| p.clone());
                        // Never implicitly reuse a private-mode session's SSH transport (v0.4.0 P1-3)
                        if let Some(sess) = active_sessions.iter().find(|s| {
                            s.host_id.as_deref() == Some(h.id.as_str())
                                && matches!(s.state, SessionState::Running)
                                && !s.private_mode
                        }) {
                            targets.push((sess.session_id.clone(), Some(h.id.clone()), h.label.clone()));
                        } else if on_demand_connect {
                            match ConnectionIdentitySnapshot::for_host(&self.store, &h.id) {
                                Ok(snap) => to_dial.push((h.clone(), snap)),
                                Err(e) => {
                                    unconnected.push(serde_json::json!({
                                        "hostId": h.id,
                                        "hostLabel": h.label,
                                        "groupPath": gp,
                                        "address": h.address,
                                        "error": e.to_string(),
                                    }));
                                }
                            }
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

                // Control Point 4 (v0.4.0 Rev.2.1 P1-1): explicitly enforce approval + post-approval
                // TOCTOU re-check + frozen connection identity check BEFORE dialing ANY new SSH host!
                if on_demand_connect && !to_dial.is_empty() {
                    let dial_lines: Vec<String> = to_dial
                        .iter()
                        .map(|(h, _)| {
                            format!(
                                "  - {} ({}:{}) [{}]",
                                h.label,
                                h.address,
                                h.port,
                                h.effective_environment.as_str().to_ascii_uppercase()
                            )
                        })
                        .collect();
                    let target_title = resolved
                        .group_arg
                        .clone()
                        .unwrap_or_else(|| format!("{} host(s)", to_dial.len()));
                    let summary = format!(
                        "On-demand read-only cluster stats probe (no terminal tabs opened):\n{}",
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
                            settings.approval_timeout_secs,
                        )
                        .await
                    {
                        return McpControlRpcResponse::err(code, msg);
                    }

                    // Verify none of the approved hosts changed connection identity while waiting
                    for (h, snap) in &to_dial {
                        if let Err(drift_msg) =
                            verify_host_connection_identity_unchanged(&self.store, snap)
                        {
                            return McpControlRpcResponse::err(
                                "POLICY_CHANGED_DURING_APPROVAL",
                                format!(
                                    "Host '{}' connection identity changed during approval: {drift_msg}",
                                    h.label
                                ),
                            );
                        }
                    }
                }

                let mut join_set = JoinSet::new();
                let mut total_spawned = 0usize;
                for (sid, host_id, label) in targets {
                    let idx = total_spawned;
                    total_spawned += 1;
                    let sessions_arc = Arc::clone(&self.sessions);
                    join_set.spawn(async move {
                        let res = sessions_arc.collect_session_host_stats(&sid).await;
                        (idx, Some(sid), host_id, label, false, res)
                    });
                }

                for (h, _snap) in to_dial {
                    let idx = total_spawned;
                    total_spawned += 1;
                    let store_arc = Arc::clone(&self.store);
                    let host_id = h.id.clone();
                    let label = h.label.clone();
                    join_set.spawn(async move {
                        let probe_res = async {
                            let req = SshConnectRequest {
                                host_id: Some(host_id.clone()),
                                enable_shell_integration: false,
                                ..Default::default()
                            };
                            let target = resolve_connect_target(&store_arc, &req)?;
                            let ctx = Arc::new(SshConnectContext {
                                session_id: format!("mcp-stats-{}", new_uuid_v7()),
                                store: Arc::clone(&store_arc),
                                request_prompt: make_non_interactive_prompt_requester(),
                                emit_log: Arc::new(|_| {}),
                                emit_stage: Arc::new(|_| {}),
                                cancel: Arc::new(tokio::sync::Notify::new()),
                            });
                            let auth = open_ssh_authenticated_handle(ctx, target).await?;
                            let handle = Arc::new(auth.handle);
                            let stats_res = collect_ssh_host_stats(&handle).await;
                            let _ = tokio::time::timeout(
                                Duration::from_millis(500),
                                handle.disconnect(
                                    russh::Disconnect::ByApplication,
                                    "cluster stats probe finished",
                                    "en",
                                ),
                            )
                            .await;
                            drop(auth.chain_guard);
                            stats_res
                        }
                        .await;
                        (idx, None, Some(host_id), label, true, probe_res)
                    });
                }

                let mut collected_rows: Vec<(usize, serde_json::Value, Option<crate::ssh::stats::RemoteHostStats>, String)> =
                    Vec::new();
                let mut errors: Vec<serde_json::Value> = Vec::new();
                while let Some(joined) = join_set.join_next().await {
                    match joined {
                        Ok((idx, sid_opt, host_id, label, on_demand, res)) => match res {
                            Ok(st) => {
                                let mem_pct = match (st.mem_used_mib, st.mem_total_mib) {
                                    (Some(used), Some(total)) if total > 0 => {
                                        Some(((used as f64 / total as f64) * 1000.0).round() / 10.0)
                                    }
                                    _ => None,
                                };
                                let row = serde_json::json!({
                                    "sessionId": sid_opt,
                                    "hostId": host_id,
                                    "hostLabel": label,
                                    "onDemandConnected": on_demand,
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
                                let err_str = e.to_string();
                                let needs_manual_auth =
                                    err_str.contains(RECOVERY_NEEDS_MANUAL_AUTH);
                                errors.push(serde_json::json!({
                                    "sessionId": sid_opt,
                                    "hostId": host_id,
                                    "hostLabel": label,
                                    "onDemandConnected": on_demand,
                                    "needsManualAuth": needs_manual_auth,
                                    "error": err_str,
                                }));
                            }
                        },
                        Err(join_err) => {
                            errors.push(serde_json::json!({
                                "error": format!("stats task terminated abnormally: {join_err}"),
                            }));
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
                let host_gov = build_host_governance_map(&self.store);
                match self.store.search_command_history(query, host_id, limit) {
                    Ok(entries) => {
                        let visible: Vec<_> = if deny_prod {
                            entries
                                .into_iter()
                                .filter(|e| is_history_record_visible_to_deny(e, &host_gov))
                                .collect()
                        } else {
                            entries
                        };
                        McpControlRpcResponse::success(serde_json::json!({
                            "entries": visible,
                            "count": visible.len(),
                            "truncated": visible.len() >= limit
                        }))
                    }
                    Err(e) => McpControlRpcResponse::err("STORAGE_ERROR", e.to_string()),
                }
            }
            "list_session_logs" => {
                let host_gov = build_host_governance_map(&self.store);
                match list_session_logs(&self.store) {
                    Ok(logs) => {
                        let visible: Vec<_> = if deny_prod {
                            logs.into_iter()
                                .filter(|l| is_session_log_visible_to_deny(l, &host_gov))
                                .collect()
                        } else {
                            logs
                        };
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
                let targets = resolved.host_records.clone();
                let total_matched = resolved.total_matched;
                let gmap = &resolved.group_path_map;
                let group_arg = resolved.group_arg.clone();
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
                        required_scopes,
                        "open_group_split",
                        args,
                        resolved,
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
                if resolved.has_prod() {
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
                            format!("Resize PROD terminal session {sid} to {cols}x{rows}"),
                            None,
                            settings.approval_timeout_secs,
                        )
                        .await
                    {
                        return McpControlRpcResponse::err(code, msg);
                    }
                }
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
                        required_scopes,
                        "send_input",
                        args,
                        resolved,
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
                match self
                    .sessions
                    .send_input_with_actor(sid, data.as_bytes().to_vec(), SessionInputActor::McpClient)
                {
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
                        required_scopes,
                        "run_command",
                        args,
                        resolved,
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
                        target_preview_lines.push(format!("  - {gp}{} ({}:{})", h.label, h.address, h.port));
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
                        settings.approval_timeout_secs,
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
                        Err(e) => return McpControlRpcResponse::err("SESSION_ERROR", e.to_string()),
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
                                // Never implicitly reuse private-mode sessions (v0.4.0 P1-3)
                                if let Some(sess) = active.iter().find(|s| {
                                    s.host_id.as_deref() == Some(h.id.as_str())
                                        && matches!(s.state, SessionState::Running)
                                        && !s.private_mode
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
                            format!("no ready sessions available for broadcast: {:?}", failed_hosts),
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
                        "uniqueOutputGroups": run_outcome.output_groups.len(),
                        "strategy": strategy,
                        "abortedByFailFast": rs.aborted_by_fail_fast,
                    },
                    "outputGroups": run_outcome.output_groups,
                    "outliers": final_outliers,
                    "truncatedHosts": run_outcome.report.truncated_hosts,
                    "unknownOutcomeHosts": run_outcome.report.unknown_outcome_hosts,
                    "results": results_json,
                    "skipped": skipped_json,
                    "failedHosts": failed_hosts,
                }))
            }
            "list_sftp_sessions" => {
                let host_gov = build_host_governance_map(&self.store);
                let sessions: Vec<_> = self
                    .sftp
                    .list_sessions()
                    .into_iter()
                    .filter(|s| !deny_prod || is_sftp_visible_to_deny(s, &host_gov))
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
                if resolved.has_prod() {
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
                            settings.approval_timeout_secs,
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
                if remote_path.trim().is_empty() {
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "remotePath cannot be empty");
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
                let do_backup = args
                    .get("backup")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);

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

                let preview = match &snap.bytes {
                    Some(old) => {
                        let old_str = String::from_utf8_lossy(old);
                        let diff = build_compact_diff_preview(&old_str, content, 55);
                        format!(
                            "File: {remote_path} ({} B -> {} B)\n{resolved_note}{backup_line}\n{diff}",
                            old.len(),
                            content.len()
                        )
                    }
                    None => {
                        let head: String = content.lines().take(25).collect::<Vec<_>>().join("\n");
                        format!(
                            "File: {remote_path} ({} bytes, new file)\n{resolved_note}{backup_line}\n{head}",
                            content.len()
                        )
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
                        settings.approval_timeout_secs,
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
                    Ok(out) => McpControlRpcResponse::success(serde_json::json!({
                        "sftpId": sftp_id,
                        "remotePath": remote_path,
                        "resolvedPath": out.resolved_path,
                        "bytesWritten": out.bytes_written,
                        "newSha256": out.new_sha256,
                        "backupPath": out.remote_backup_path
                    })),
                    Err(e) => {
                        let p = e.to_payload();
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
                    return McpControlRpcResponse::err("INVALID_ARGUMENT", "remotePath cannot be empty");
                }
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
                        settings.approval_timeout_secs,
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
                    Ok(out) => McpControlRpcResponse::success(serde_json::json!({
                        "sftpId": sftp_id,
                        "remotePath": remote_path,
                        "resolvedPath": out.resolved_path,
                        "hunksApplied": hunks.len(),
                        "replacements": replacements,
                        "bytesWritten": out.bytes_written,
                        "newSha256": out.new_sha256,
                        "backupPath": out.remote_backup_path
                    })),
                    Err(e) => {
                        let p = e.to_payload();
                        McpControlRpcResponse::err(p.code, p.detail)
                    }
                }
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
                let abort_on_precheck_fail = args
                    .get("abortOnPrecheckFail")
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

                let targets = resolved.host_records.clone();
                let gmap = &resolved.group_path_map;
                let group_arg = resolved.group_arg.clone();

                // Stage 1 (Checkpoint 1): Concurrently open/reuse SFTP & capture full SHA-256 snapshot + pre-validate patch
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
                                let snap = sftp_arc
                                    .inspect_remote_target_for_safe_write(
                                        &sftp_id,
                                        &remote_path_owned,
                                        MAX_SAFE_INTEGRITY_BYTES,
                                    )
                                    .await
                                    .map_err(|e| {
                                        let p = e.to_payload();
                                        format!("[{}] {}", p.code, p.detail)
                                    })?;
                                let Some(old_bytes) = snap.bytes.clone() else {
                                    return Err(format!(
                                        "remote file does not exist: {remote_path_owned}"
                                    ));
                                };
                                let old_str = String::from_utf8(old_bytes.clone())
                                    .map_err(|_| "remote file is not valid UTF-8 text".to_string())?;
                                let (patched_str, replacements) =
                                    apply_text_patches(&old_str, &hunks_cloned)?;
                                if patched_str.len() > MAX_SAFE_INTEGRITY_BYTES {
                                    return Err(format!(
                                        "[FILE_TOO_LARGE_FOR_SAFE_OVERWRITE] Patched content ({} bytes) exceeds safe integrity check limit ({MAX_SAFE_INTEGRITY_BYTES} bytes)",
                                        patched_str.len()
                                    ));
                                }
                                let diff = build_compact_diff_preview(&old_str, &patched_str, 45);
                                Ok(PreparedHostPatch {
                                    sftp_id: sftp_id.clone(),
                                    created_new,
                                    snapshot: snap,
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

                if ready_patches.is_empty() || (abort_on_precheck_fail && !failed_hosts.is_empty()) {
                    for (_, _, prep) in &ready_patches {
                        if prep.created_new {
                            let _ = self.sftp.close_sftp_session(&prep.sftp_id);
                        }
                    }
                    let code = if ready_patches.is_empty() {
                        "PATCH_FAILED"
                    } else {
                        "PRECHECK_FAILED"
                    };
                    return McpControlRpcResponse::err(
                        code,
                        format!(
                            "cluster patch aborted at pre-check for '{remote_path}' ({} failed, {} ready; set abortOnPrecheckFail=false to continue on subset): {}",
                            failed_hosts.len(),
                            ready_patches.len(),
                            serde_json::to_string(&failed_hosts).unwrap_or_default()
                        ),
                    );
                }

                // Stage 2: Build ONE unified cluster Diff approval card grouping ALL distinct diffs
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
                let mut diff_groups: Vec<(String, Vec<String>)> = Vec::new();
                for (_, disp, p) in &ready_patches {
                    if let Some((_, members)) =
                        diff_groups.iter_mut().find(|(d, _)| d == &p.diff)
                    {
                        members.push(disp.clone());
                    } else {
                        diff_groups.push((p.diff.clone(), vec![disp.clone()]));
                    }
                }
                let mut preview = format!(
                    "File: {remote_path} ({} host(s), strategy={strategy}{})\nBackup: {}\n",
                    ready_patches.len(),
                    if fail_fast { ", failFast" } else { "" },
                    if do_backup { "enabled (hidden .flip-bak.*)" } else { "disabled" }
                );
                if let Some(ref vc) = verify_cmd {
                    preview.push_str(&format!(
                        "Verify: {vc} (rollbackOnFail={rollback_on_verify_fail})\n"
                    ));
                }
                preview.push_str(&format!("Targets:\n{}\n", host_lines.join("\n")));
                if !failed_hosts.is_empty() {
                    preview.push_str(&format!(
                        "Pre-check skipped ({} host(s) could not be read or matched; abortOnPrecheckFail=false)\n",
                        failed_hosts.len()
                    ));
                }
                if diff_groups.len() == 1 {
                    preview.push_str(&format!(
                        "\n(identical diff across all {} host(s))\n{}",
                        ready_patches.len(),
                        diff_groups[0].0
                    ));
                } else {
                    preview.push_str(&format!(
                        "\n({} distinct diff group(s) across {} host(s) — all shown below)\n",
                        diff_groups.len(),
                        ready_patches.len()
                    ));
                    for (g_idx, (diff_text, members)) in diff_groups.iter().enumerate() {
                        preview.push_str(&format!(
                            "\n=== Diff Group {}/{} ({} host(s): {}) ===\n{}\n",
                            g_idx + 1,
                            diff_groups.len(),
                            members.len(),
                            members.join(", "),
                            diff_text
                        ));
                    }
                }

                let base = group_arg.as_deref().unwrap_or("Cluster");
                let target_label = format!(
                    "{base} ({} host(s)) · {remote_path}",
                    ready_patches.len()
                );

                if let Err((code, msg)) = self
                    .confirm_write_op(
                        client_id,
                        client_name,
                        required_scopes,
                        "broadcast_sftp_patch",
                        args,
                        resolved,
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
                let max_backups = self
                    .store
                    .get_settings()
                    .map(|s| s.sftp.max_remote_backups_per_file)
                    .unwrap_or(5)
                    .max(1);
                let mut results: Vec<serde_json::Value> = Vec::new();
                let mut skipped: Vec<serde_json::Value> = Vec::new();
                let mut aborted_by_fail_fast = false;
                let mut succeeded = 0usize;
                let mut failed_apply = 0usize;
                let mut rolled_back_count = 0usize;
                let mut rollback_aborted_conflict_count = 0usize;
                let mut rollback_failed_count = 0usize;

                let record_outcome = |out: HostPatchOutcome,
                                      results: &mut Vec<serde_json::Value>,
                                      succeeded: &mut usize,
                                      failed_apply: &mut usize,
                                      rolled_back_count: &mut usize,
                                      rollback_aborted_conflict_count: &mut usize,
                                      rollback_failed_count: &mut usize|
                 -> bool {
                    if out.ok {
                        *succeeded += 1;
                    } else {
                        *failed_apply += 1;
                    }
                    if out.rolled_back {
                        *rolled_back_count += 1;
                    }
                    if out.rollback_aborted_conflict || out.status == "rollback_aborted_conflict" {
                        *rollback_aborted_conflict_count += 1;
                    }
                    if out.status == "rollback_failed" {
                        *rollback_failed_count += 1;
                    }
                    let is_ok = out.ok;
                    results.push(serde_json::to_value(out).unwrap_or_default());
                    is_ok
                };

                let created_new_ids: Vec<String> = ready_patches
                    .iter()
                    .filter(|(_, _, p)| p.created_new)
                    .map(|(_, _, p)| p.sftp_id.clone())
                    .collect();

                match strategy {
                    "serial" => {
                        for (idx, (h, _disp, prep)) in ready_patches.iter().enumerate() {
                            let out = apply_and_verify_single_host_patch(
                                Arc::clone(&self.store),
                                Arc::clone(&self.sessions),
                                Arc::clone(&self.sftp),
                                self.session_write_lock_map(),
                                h.id.clone(),
                                h.label.clone(),
                                remote_path.to_string(),
                                prep.clone(),
                                do_backup,
                                max_backups,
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
                                &mut rollback_aborted_conflict_count,
                                &mut rollback_failed_count,
                            );
                            if !ok && fail_fast && idx + 1 < ready_patches.len() {
                                aborted_by_fail_fast = true;
                                for (rem_h, _, _) in &ready_patches[idx + 1..] {
                                    skipped.push(serde_json::json!({
                                        "hostId": rem_h.id,
                                        "hostLabel": rem_h.label,
                                        "status": "aborted_remaining_hosts",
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
                            self.session_write_lock_map(),
                            first_h.id.clone(),
                            first_h.label.clone(),
                            remote_path.to_string(),
                            first_prep.clone(),
                            do_backup,
                            max_backups,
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
                            &mut rollback_aborted_conflict_count,
                            &mut rollback_failed_count,
                        );
                        if !canary_ok && fail_fast && ready_patches.len() > 1 {
                            aborted_by_fail_fast = true;
                            for (rem_h, _, _) in &ready_patches[1..] {
                                skipped.push(serde_json::json!({
                                    "hostId": rem_h.id,
                                    "hostLabel": rem_h.label,
                                    "status": "aborted_remaining_hosts",
                                    "reason": format!("aborted after canary host '{}' failed", first_h.label),
                                }));
                            }
                        } else if ready_patches.len() > 1 {
                            let mut join_set = JoinSet::new();
                            for (idx, (h, _, prep)) in ready_patches.into_iter().enumerate().skip(1) {
                                let store_arc = Arc::clone(&self.store);
                                let sessions_arc = Arc::clone(&self.sessions);
                                let sftp_arc = Arc::clone(&self.sftp);
                                let lock_fn = self.session_write_lock_map();
                                let rpath = remote_path.to_string();
                                let vcmd = verify_cmd.clone();
                                join_set.spawn(async move {
                                    let out = apply_and_verify_single_host_patch(
                                        store_arc,
                                        sessions_arc,
                                        sftp_arc,
                                        lock_fn,
                                        h.id,
                                        h.label,
                                        rpath,
                                        prep,
                                        do_backup,
                                        max_backups,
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
                                    &mut rollback_aborted_conflict_count,
                                    &mut rollback_failed_count,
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
                            let lock_fn = self.session_write_lock_map();
                            let rpath = remote_path.to_string();
                            let vcmd = verify_cmd.clone();
                            join_set.spawn(async move {
                                let out = apply_and_verify_single_host_patch(
                                    store_arc,
                                    sessions_arc,
                                    sftp_arc,
                                    lock_fn,
                                    h.id,
                                    h.label,
                                    rpath,
                                    prep,
                                    do_backup,
                                    max_backups,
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
                                &mut rollback_aborted_conflict_count,
                                &mut rollback_failed_count,
                            );
                        }
                    }
                }

                // Close any SFTP sessions we opened solely for this broadcast patch
                for sid in created_new_ids {
                    let _ = self.sftp.close_sftp_session(&sid);
                }

                let rollout_status = if failed_apply == 0 && skipped.is_empty() && failed_hosts.is_empty() {
                    "completed"
                } else if rollback_aborted_conflict_count > 0 {
                    "rollback_aborted_conflict"
                } else if rollback_failed_count > 0 {
                    "rollback_failed"
                } else if aborted_by_fail_fast && !skipped.is_empty() {
                    "aborted_remaining_hosts"
                } else if succeeded > 0 {
                    "partial_success"
                } else if rolled_back_count > 0
                    && rolled_back_count == failed_apply
                    && failed_hosts.is_empty()
                {
                    "rolled_back_single_host"
                } else {
                    "failed"
                };

                McpControlRpcResponse::success(serde_json::json!({
                    "remotePath": remote_path,
                    "strategy": strategy,
                    "rolloutStatus": rollout_status,
                    "backup": do_backup,
                    "abortOnPrecheckFail": abort_on_precheck_fail,
                    "distinctDiffGroups": diff_groups.len(),
                    "verifyCommand": verify_cmd,
                    "rollbackOnVerifyFail": rollback_on_verify_fail,
                    "abortedByFailFast": aborted_by_fail_fast,
                    "summary": {
                        "total": results.len(),
                        "succeeded": succeeded,
                        "failed": failed_apply,
                        "rolledBackSingleHost": rolled_back_count,
                        "rolledBack": rolled_back_count,
                        "rollbackAbortedConflict": rollback_aborted_conflict_count,
                        "rollbackFailed": rollback_failed_count,
                        "abortedRemainingHosts": skipped.len(),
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
                        required_scopes,
                        "stop_port_forward",
                        args,
                        resolved,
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
                        required_scopes,
                        "export_config",
                        args,
                        resolved,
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
                        required_scopes,
                        "import_config",
                        args,
                        resolved,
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
