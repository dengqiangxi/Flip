#[allow(unused_imports)]
use super::*;

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterHealthCheckCmdInput {
    pub group_id: Option<String>,
    pub host_ids: Option<Vec<String>>,
    pub session_ids: Option<Vec<String>>,
    pub include_subgroups: Option<bool>,
    pub on_demand_connect: Option<bool>,
    pub accept_new_host_keys: Option<bool>,
    pub sample_true_cpu: Option<bool>,
    pub max_concurrency: Option<usize>,
    pub per_host_timeout_secs: Option<u64>,
    pub thresholds: Option<HealthThresholds>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterRunTaskCmdInput {
    pub omit_history: Option<bool>,
    pub task_id: Option<String>,
    pub group_id: Option<String>,
    pub host_ids: Option<Vec<String>>,
    pub session_ids: Option<Vec<String>>,
    pub include_subgroups: Option<bool>,
    pub command: String,
    pub exec_mode: Option<ClusterExecMode>,
    pub allow_pty_fallback: Option<bool>,
    pub on_demand_connect: Option<bool>,
    pub accept_new_host_keys: Option<bool>,
    pub strategy: Option<ClusterStrategy>,
    pub fail_fast: Option<bool>,
    pub max_concurrency: Option<usize>,
    pub per_host_timeout_secs: Option<u64>,
    pub max_bytes_per_host: Option<usize>,
    pub strip_ansi: Option<bool>,
    /// Explicit GUI confirmation for protected (`Guarded`/`StrictReadonly`) hosts in a host-targeted
    /// run; issues a short-lived `ClusterTaskAuthorization` scoped strictly to this window, frozen
    /// target set, command hash, exec mode, and the listed host IDs.
    pub confirmed_protected_host_ids: Option<Vec<String>>,
}

fn resolve_cluster_hosts_for_gui(
    store: &Store,
    group_id: Option<&str>,
    host_ids: Option<&[String]>,
    include_subgroups: bool,
) -> FlipResult<Vec<HostRecord>> {
    let all_hosts = store.list_hosts()?;
    let mut selected: Vec<HostRecord> = if let Some(ids) = host_ids
        && !ids.is_empty()
    {
        let mut by_id: std::collections::HashMap<String, HostRecord> =
            all_hosts.into_iter().map(|h| (h.id.clone(), h)).collect();
        let mut out = Vec::with_capacity(ids.len());
        let mut seen = HashSet::new();
        for id in ids {
            if seen.insert(id.as_str())
                && let Some(h) = by_id.remove(id)
            {
                out.push(h);
            }
        }
        out
    } else if let Some(gid) = group_id
        && !gid.trim().is_empty()
    {
        let gid = gid.trim();
        let mut allowed_groups = HashSet::from([gid.to_string()]);
        if include_subgroups {
            let groups = store.list_groups()?;
            loop {
                let before = allowed_groups.len();
                for g in &groups {
                    if let Some(ref parent) = g.parent_group_id
                        && allowed_groups.contains(parent)
                    {
                        allowed_groups.insert(g.id.clone());
                    }
                }
                if allowed_groups.len() == before {
                    break;
                }
            }
        }
        all_hosts
            .into_iter()
            .filter(|h| {
                h.group_id
                    .as_deref()
                    .is_some_and(|g| allowed_groups.contains(g))
            })
            .collect()
    } else {
        all_hosts
    };

    if selected.len() > MAX_CLUSTER_BATCH_HOSTS {
        selected.truncate(MAX_CLUSTER_BATCH_HOSTS);
    }
    Ok(selected)
}

#[tauri::command]
pub fn cluster_list_presets_cmd() -> Vec<BuiltInClusterPreset> {
    builtin_cluster_presets()
}

#[tauri::command]
pub async fn cluster_health_check_cmd(
    req: ClusterHealthCheckCmdInput,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<ClusterHealthReport, FlipErrorPayload> {
    let frozen_set = if let Some(ref sids) = req.session_ids
        && !sids.is_empty()
    {
        let capped: Vec<String> = sids.iter().take(MAX_CLUSTER_BATCH_HOSTS).cloned().collect();
        FrozenTargetSet::from_sessions(&state.store, &state.sessions, &capped).map_err(map_err)?
    } else {
        let hosts = resolve_cluster_hosts_for_gui(
            &state.store,
            req.group_id.as_deref(),
            req.host_ids.as_deref(),
            req.include_subgroups.unwrap_or(true),
        )
        .map_err(map_err)?;
        if hosts.is_empty() {
            return Err(FlipError::InvalidArgument(
                "no matching target hosts for health check".into(),
            )
            .to_payload());
        }
        FrozenTargetSet::from_hosts(&state.store, &hosts).map_err(map_err)?
    };

    let health_req = ClusterHealthRequest {
        actor: ClusterActor::HumanGui {
            owner_window: window.label().to_string(),
        },
        on_demand_connect: req.on_demand_connect.unwrap_or(false),
        accept_new_host_keys: req.accept_new_host_keys.unwrap_or(false),
        sample_true_cpu: req.sample_true_cpu.unwrap_or(false),
        max_concurrency: req
            .max_concurrency
            .unwrap_or(DEFAULT_CLUSTER_CONCURRENCY)
            .clamp(1, MAX_CLUSTER_CONCURRENCY),
        per_host_timeout: std::time::Duration::from_secs(
            req.per_host_timeout_secs.unwrap_or(8).clamp(2, 60),
        ),
        total_deadline: None,
        thresholds: req.thresholds.unwrap_or_default(),
    };

    Ok(collect_cluster_health(
        Arc::clone(&state.store),
        Arc::clone(&state.sessions),
        Arc::new(frozen_set),
        health_req,
    )
    .await)
}

#[tauri::command]
pub async fn cluster_run_task_cmd(
    req: ClusterRunTaskCmdInput,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<ClusterTaskReport, FlipErrorPayload> {
    let cmd_trim = req.command.trim();
    if cmd_trim.is_empty() {
        return Err(FlipError::InvalidArgument("command must not be empty".into()).to_payload());
    }

    let explicit_sessions = req.session_ids.as_deref().filter(|s| !s.is_empty());

    let mut frozen_set = if let Some(sids) = explicit_sessions {
        let capped: Vec<String> = sids.iter().take(MAX_CLUSTER_BATCH_HOSTS).cloned().collect();
        FrozenTargetSet::from_sessions(&state.store, &state.sessions, &capped).map_err(map_err)?
    } else {
        let hosts = resolve_cluster_hosts_for_gui(
            &state.store,
            req.group_id.as_deref(),
            req.host_ids.as_deref(),
            req.include_subgroups.unwrap_or(true),
        )
        .map_err(map_err)?;
        if hosts.is_empty() {
            return Err(FlipError::InvalidArgument(
                "no matching target hosts for cluster task".into(),
            )
            .to_payload());
        }
        FrozenTargetSet::from_hosts(&state.store, &hosts).map_err(map_err)?
    };

    // Sensitive reads such as application logs must not appear in shared task history.
    frozen_set.private_task |= req.omit_history.unwrap_or(false);

    let is_builtin_preset = builtin_cluster_presets()
        .iter()
        .any(|p| p.command == cmd_trim);
    let exec_mode = req.exec_mode.unwrap_or_else(|| {
        if explicit_sessions.is_some() {
            ClusterExecMode::default_for_source(ClusterCallSource::ExplicitSessionIds)
        } else if is_builtin_preset {
            ClusterExecMode::default_for_source(ClusterCallSource::GuiBuiltinPreset)
        } else {
            ClusterExecMode::default_for_source(ClusterCallSource::GuiFreeformHostBatch)
        }
    });

    let task_id = req
        .task_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(new_uuid_v7);
    let owner_window = window.label().to_string();

    // Scoped GUI task authorization for explicitly confirmed protected host-targeted runs.
    // Explicit session targets continue to require per-session temporary unlock!
    let task_auth = if explicit_sessions.is_none()
        && let Some(ref confirmed_ids) = req.confirmed_protected_host_ids
        && !confirmed_ids.is_empty()
    {
        let allowed_set: HashSet<String> = confirmed_ids.iter().cloned().collect();
        Some(ClusterTaskAuthorization::new(
            task_id.clone(),
            owner_window.clone(),
            frozen_set.target_set_hash.clone(),
            sha256_hex_str(cmd_trim),
            exec_mode,
            allowed_set,
            std::time::Duration::from_secs(300),
        ))
    } else {
        None
    };

    let run_req = ClusterRunRequest {
        task_id: Some(task_id),
        owner_window: owner_window.clone(),
        actor: ClusterActor::HumanGui { owner_window },
        op_kind: ClusterOperationKind::CommandExec,
        command: cmd_trim.to_string(),
        exec_mode,
        allow_pty_fallback: req
            .allow_pty_fallback
            .unwrap_or(exec_mode == ClusterExecMode::Auto),
        on_demand_connect: req.on_demand_connect.unwrap_or(false),
        accept_new_host_keys: req.accept_new_host_keys.unwrap_or(false),
        strategy: req.strategy.unwrap_or(ClusterStrategy::Parallel),
        fail_fast: req.fail_fast.unwrap_or(false),
        max_concurrency: req
            .max_concurrency
            .unwrap_or(DEFAULT_CLUSTER_CONCURRENCY)
            .clamp(1, MAX_CLUSTER_CONCURRENCY),
        per_host_timeout: std::time::Duration::from_secs(
            req.per_host_timeout_secs.unwrap_or(30).clamp(2, 300),
        ),
        total_deadline: None,
        max_bytes_per_host: req
            .max_bytes_per_host
            .unwrap_or(64 * 1024)
            .clamp(1024, 256 * 1024),
        strip_ansi: req.strip_ansi.unwrap_or(true),
        task_auth,
    };

    let outcome = state
        .cluster
        .run_task(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::new(frozen_set),
            run_req,
            Some(state.mcp.session_write_locks()),
        )
        .await;

    Ok(outcome.report)
}

#[tauri::command]
pub fn cluster_cancel_task_cmd(
    task_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> bool {
    state.cluster.cancel_task(window.label(), &task_id)
}

#[tauri::command]
pub fn cluster_get_task_snapshot_cmd(
    task_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Option<ClusterTaskSnapshot> {
    state.cluster.get_task_snapshot(window.label(), &task_id)
}

#[tauri::command]
pub fn cluster_list_history_cmd(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Vec<ClusterTaskReport> {
    state.cluster.history().list_for_window(window.label())
}

#[tauri::command]
pub fn cluster_clear_history_cmd(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> usize {
    state.cluster.history().clear_for_window(window.label())
}

#[tauri::command]
pub fn cluster_export_csv_cmd(
    task_id: Option<String>,
    mode: Option<ClusterCsvExportMode>,
    report: Option<ClusterTaskReport>,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<String, FlipErrorPayload> {
    let resolved_report = if let Some(ref tid) = task_id
        && let Some(hist_rep) = state.cluster.history().get_for_window(window.label(), tid)
    {
        hist_rep
    } else if let Some(rep) = report {
        if rep.owner_window != window.label() {
            return Err(FlipError::PolicyDenied {
                code: "WINDOW_ISOLATION_DENIED".into(),
                stage: "cluster_export".into(),
                message: "Cannot export a cluster task report owned by another window.".into(),
            }
            .to_payload());
        }
        rep
    } else {
        return Err(FlipError::NotFound("cluster task report not found".into()).to_payload());
    };
    Ok(export_cluster_report_csv(
        &resolved_report,
        mode.unwrap_or(ClusterCsvExportMode::Structured),
    ))
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterPreparePatchCmdInput {
    pub group_id: Option<String>,
    pub host_ids: Option<Vec<String>>,
    pub include_subgroups: Option<bool>,
    pub remote_path: String,
    pub patch_spec: ClusterPatchSpec,
    pub strategy: Option<ClusterStrategy>,
    pub fail_fast: Option<bool>,
    pub backup: Option<bool>,
    pub abort_on_precheck_fail: Option<bool>,
    pub verify_command: Option<String>,
    pub verify_exec_mode: Option<ClusterExecMode>,
    pub verify_timeout_secs: Option<u64>,
    pub rollback_on_verify_fail: Option<bool>,
    pub rollback_on_verify_timeout: Option<bool>,
    pub accept_new_host_keys: Option<bool>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterExecutePatchCmdInput {
    pub patch_id: String,
    pub expected_remote_path: Option<String>,
    pub expected_target_set_hash: Option<String>,
    pub allow_without_full_rollback: Option<bool>,
    pub confirmed_protected_host_ids: Option<Vec<String>>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterRollbackPatchCmdInput {
    pub rollback_id: String,
    pub host_ids: Option<Vec<String>>,
    pub confirmed_protected_host_ids: Option<Vec<String>>,
}

#[tauri::command]
pub async fn cluster_prepare_patch_cmd(
    req: ClusterPreparePatchCmdInput,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<PreparedPatchPreview, FlipErrorPayload> {
    let hosts = resolve_cluster_hosts_for_gui(
        &state.store,
        req.group_id.as_deref(),
        req.host_ids.as_deref(),
        req.include_subgroups.unwrap_or(true),
    )
    .map_err(map_err)?;
    if hosts.is_empty() {
        return Err(FlipError::InvalidArgument(
            "no matching target hosts for cluster patch".into(),
        )
        .to_payload());
    }
    let frozen_set = Arc::new(FrozenTargetSet::from_hosts(&state.store, &hosts).map_err(map_err)?);
    let owner_window = window.label().to_string();
    let strategy = req.strategy.unwrap_or(ClusterStrategy::Canary);
    let fail_fast = req
        .fail_fast
        .unwrap_or(strategy != ClusterStrategy::Parallel);
    let verify_command = req
        .verify_command
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    state
        .cluster
        .patches()
        .prepare_cluster_patch(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::clone(&state.sftp),
            frozen_set,
            PrepareClusterPatchRequest {
                owner_window: owner_window.clone(),
                actor: ClusterActor::HumanGui { owner_window },
                remote_path: req.remote_path,
                patch_spec: req.patch_spec,
                strategy,
                fail_fast,
                backup: req.backup.unwrap_or(true),
                abort_on_precheck_fail: req.abort_on_precheck_fail.unwrap_or(true),
                verify_command,
                verify_exec_mode: req.verify_exec_mode.unwrap_or(ClusterExecMode::ExecOnly),
                verify_timeout_secs: req.verify_timeout_secs.unwrap_or(30).clamp(2, 300),
                rollback_on_verify_fail: req.rollback_on_verify_fail.unwrap_or(true),
                rollback_on_verify_timeout: req.rollback_on_verify_timeout.unwrap_or(false),
                display_names: std::collections::HashMap::new(),
                // Close any freshly created SFTP channels after GUI precheck so abandoned dialogs
                // never leak remote SFTP sessions; execute re-opens & re-verifies SHA-256 cleanly.
                keep_new_sftp_open: false,
                accept_new_host_keys: req.accept_new_host_keys.unwrap_or(false),
            },
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn cluster_discard_prepared_patch_cmd(
    patch_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> bool {
    state
        .cluster
        .patches()
        .discard_prepared_patch(window.label(), &patch_id, &state.sftp)
}

#[tauri::command]
pub async fn cluster_execute_patch_cmd(
    req: ClusterExecutePatchCmdInput,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<ClusterPatchExecutionReport, FlipErrorPayload> {
    let owner_window = window.label().to_string();
    let task_auth = if let (Some(confirmed_ids), Some(t_hash), Some(r_path)) = (
        req.confirmed_protected_host_ids
            .as_ref()
            .filter(|v| !v.is_empty()),
        &req.expected_target_set_hash,
        &req.expected_remote_path,
    ) {
        let allowed: HashSet<String> = confirmed_ids.iter().cloned().collect();
        Some(ClusterTaskAuthorization::new(
            req.patch_id.clone(),
            owner_window.clone(),
            t_hash.clone(),
            sha256_hex_str(r_path.trim()),
            ClusterExecMode::ExecOnly,
            allowed,
            std::time::Duration::from_secs(300),
        ))
    } else {
        None
    };

    state
        .cluster
        .patches()
        .execute_prepared_patch(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::clone(&state.sftp),
            state.mcp.session_write_locks(),
            ExecutePreparedPatchRequest {
                patch_id: req.patch_id,
                owner_window: owner_window.clone(),
                actor: ClusterActor::HumanGui { owner_window },
                expected_remote_path: req.expected_remote_path,
                expected_target_set_hash: req.expected_target_set_hash,
                allow_without_full_rollback: req.allow_without_full_rollback.unwrap_or(false),
                task_auth,
                total_deadline: None,
            },
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn cluster_rollback_patch_cmd(
    req: ClusterRollbackPatchCmdInput,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<ManualRollbackReport, FlipErrorPayload> {
    let owner_window = window.label().to_string();
    let patches = state.cluster.patches();
    let remote_path = patches
        .get_rollback_remote_path(&owner_window, &req.rollback_id)
        .ok_or_else(|| {
            FlipError::NotFound(format!("rollback record '{}' not found", req.rollback_id))
                .to_payload()
        })?;
    let task_auth = req
        .confirmed_protected_host_ids
        .as_ref()
        .filter(|v| !v.is_empty())
        .map(|ids| {
            let allowed: HashSet<String> = ids.iter().cloned().collect();
            ClusterTaskAuthorization::new(
                req.rollback_id.clone(),
                owner_window.clone(),
                req.rollback_id.clone(),
                sha256_hex_str(&format!("rollback:{}:{remote_path}", req.rollback_id)),
                ClusterExecMode::ExecOnly,
                allowed,
                std::time::Duration::from_secs(300),
            )
        });
    let host_filter: Option<HashSet<String>> = req
        .host_ids
        .filter(|v| !v.is_empty())
        .map(|v| v.into_iter().collect());

    patches
        .rollback_patch_batch(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::clone(&state.sftp),
            &req.rollback_id,
            &owner_window,
            &ClusterActor::HumanGui {
                owner_window: owner_window.clone(),
            },
            host_filter.as_ref(),
            task_auth.as_ref(),
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn cluster_persist_rollback_cmd(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
    rollback_id: String,
) -> Result<(), FlipErrorPayload> {
    state
        .cluster
        .patches()
        .persist_rollback_index(window.label(), &rollback_id)
        .map_err(map_err)
}

#[tauri::command]
pub fn cluster_list_rollbacks_cmd(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Vec<RollbackBatchSummary> {
    state
        .cluster
        .patches()
        .list_rollbacks_for_window(window.label())
}

#[tauri::command]
pub fn cluster_list_pending_verifies_cmd(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Vec<PendingVerifyRecord> {
    state
        .cluster
        .patches()
        .list_pending_verifies_for_window(window.label())
}

#[tauri::command]
pub async fn cluster_verify_unknown_patch_cmd(
    verify_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<PendingVerifyRecord, FlipErrorPayload> {
    state
        .cluster
        .patches()
        .verify_unknown_patch_target(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::clone(&state.sftp),
            &verify_id,
            window.label(),
        )
        .await
        .map_err(map_err)
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterTakeoverMcpRollbackCmdInput {
    pub rollback_id: String,
    #[serde(default)]
    pub host_ids: Option<Vec<String>>,
    #[serde(default)]
    pub confirmed_protected_host_ids: Option<Vec<String>>,
    #[serde(default)]
    pub accept_new_host_keys: Option<bool>,
}

/// GUI-only listing of active run-scoped MCP rollback batches for AI Ops Center (v0.5.0 P1-6).
#[tauri::command]
pub async fn cluster_list_remote_backups_cmd(
    host_id: String,
    remote_path: String,
    accept_new_host_keys: Option<bool>,
    state: State<'_, AppState>,
) -> Result<Vec<RemoteBackupFileInfo>, FlipErrorPayload> {
    state
        .cluster
        .patches()
        .list_remote_backups_for_host(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::clone(&state.sftp),
            &host_id,
            &remote_path,
            accept_new_host_keys.unwrap_or(false),
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn cluster_restore_remote_backup_cmd(
    req: RemoteBackupRestoreRequest,
    state: State<'_, AppState>,
) -> Result<RemoteBackupRestoreResult, FlipErrorPayload> {
    state
        .cluster
        .patches()
        .restore_remote_backup_for_host(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::clone(&state.sftp),
            req,
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn cluster_list_mcp_rollbacks_cmd(state: State<'_, AppState>) -> Vec<RollbackBatchSummary> {
    state.cluster.patches().list_mcp_rollbacks()
}

/// Explicit Human GUI Takeover Rollback of an MCP-initiated patch batch (v0.5.0 P1-6).
#[tauri::command]
pub async fn cluster_takeover_mcp_rollback_cmd(
    req: ClusterTakeoverMcpRollbackCmdInput,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<ManualRollbackReport, FlipErrorPayload> {
    let started_at = Instant::now();
    let owner_window = window.label().to_string();
    let patches = state.cluster.patches();
    let summary = patches
        .get_mcp_rollback_summary(&req.rollback_id)
        .ok_or_else(|| {
            FlipError::NotFound(format!(
                "MCP rollback record '{}' not found or expired",
                req.rollback_id
            ))
            .to_payload()
        })?;
    let task_auth = req
        .confirmed_protected_host_ids
        .as_ref()
        .filter(|v| !v.is_empty())
        .map(|ids| {
            let allowed: HashSet<String> = ids.iter().cloned().collect();
            ClusterTaskAuthorization::new(
                req.rollback_id.clone(),
                owner_window.clone(),
                req.rollback_id.clone(),
                sha256_hex_str(&format!(
                    "rollback:{}:{}",
                    req.rollback_id, summary.remote_path
                )),
                ClusterExecMode::ExecOnly,
                allowed,
                std::time::Duration::from_secs(300),
            )
        });
    let host_filter: Option<HashSet<String>> = req
        .host_ids
        .filter(|v| !v.is_empty())
        .map(|v| v.into_iter().collect());

    let report = patches
        .takeover_mcp_rollback(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::clone(&state.sftp),
            &req.rollback_id,
            &ClusterActor::HumanGui {
                owner_window: owner_window.clone(),
            },
            host_filter.as_ref(),
            task_auth.as_ref(),
            req.accept_new_host_keys.unwrap_or(false),
        )
        .await
        .map_err(map_err)?;

    let (orig_client_id, orig_client_name) = match &summary.initiated_by {
        RollbackInitiator::Mcp {
            client_id,
            client_name,
        } => (client_id.clone(), client_name.clone()),
        RollbackInitiator::HumanGui { owner_window: w } => (w.clone(), w.clone()),
    };
    let max_env = summary
        .hosts
        .iter()
        .map(|h| h.environment)
        .max()
        .map(|e| e.as_str().to_string());
    let target_hosts: Vec<String> = report
        .results
        .iter()
        .map(|r| r.host_label.clone())
        .collect();
    let failed_total = report.conflicted + report.blocked + report.failed;
    let exec_outcome = if report.conflicted > 0 || report.failed > 0 {
        "rollback_failed"
    } else if report.blocked > 0 {
        if report.succeeded > 0 {
            "partial_failure"
        } else {
            "denied"
        }
    } else {
        "succeeded"
    };
    let _ = state.store.append_rich_mcp_audit_log(McpAuditInsert {
        actor_kind: "human_takeover".into(),
        client_id: format!("mcp:{orig_client_id}"),
        client_name: Some(format!("Human Takeover ({orig_client_name})")),
        tool: "human_takeover_rollback".into(),
        params_summary: serde_json::json!({
            "rollbackId": report.rollback_id,
            "remotePath": report.remote_path,
            "originClientId": orig_client_id,
            "originClientName": orig_client_name,
            "succeeded": report.succeeded,
            "conflicted": report.conflicted,
            "blocked": report.blocked,
            "failed": report.failed,
        })
        .to_string(),
        result_status: if failed_total == 0 {
            "ok".into()
        } else {
            format!("error:{exec_outcome}")
        },
        target_hosts,
        max_env,
        approval_outcome: Some("approved".into()),
        execution_outcome: Some(exec_outcome.into()),
        failed_host_count: failed_total,
        duration_ms: Some(started_at.elapsed().as_millis() as u64),
        rollback_id: Some(report.rollback_id.clone()),
        error_code: (report.conflicted > 0).then(|| "ROLLBACK_ABORTED_CONFLICT".into()),
        ..Default::default()
    });

    Ok(report)
}

#[tauri::command]
pub fn cluster_list_mcp_pending_verifies_cmd(
    state: State<'_, AppState>,
) -> Vec<PendingVerifyRecord> {
    state.cluster.patches().list_mcp_pending_verifies()
}

#[tauri::command]
pub async fn cluster_verify_mcp_unknown_patch_cmd(
    verify_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<PendingVerifyRecord, FlipErrorPayload> {
    let owner_window = window.label().to_string();
    state
        .cluster
        .patches()
        .takeover_verify_mcp_unknown_patch(
            Arc::clone(&state.store),
            Arc::clone(&state.sessions),
            Arc::clone(&state.sftp),
            &verify_id,
            &ClusterActor::HumanGui { owner_window },
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn test_custom_lens_cmd(
    rule: flip_core::cluster::custom_lens::CustomLensRule,
    sample_command: String,
    sample_output: String,
) -> Result<flip_core::cluster::custom_lens::CustomLensTestResult, FlipErrorPayload> {
    flip_core::cluster::custom_lens::test_custom_lens_rule(&rule, &sample_command, &sample_output)
        .map_err(map_err)
}

#[tauri::command]
pub fn list_custom_lens_templates_cmd() -> Vec<flip_core::cluster::custom_lens::CustomLensTemplate>
{
    flip_core::cluster::custom_lens::builtin_custom_lens_templates()
}

// ---- v0.6.0 Remote tmux Session Management ----

fn enforce_tmux_source_session_window(
    sessions: &SessionManager,
    window: &tauri::WebviewWindow,
    source_session_id: Option<&str>,
) -> Result<(), FlipErrorPayload> {
    let Some(sid) = source_session_id else {
        return Ok(());
    };
    if let Ok(info) = sessions.get_session(sid)
        && info.private_mode
        && let Some(ref owner) = info.owner_window
        && owner != window.label()
    {
        return Err(map_err(FlipError::PolicyDenied {
            code: "CROSS_WINDOW_PRIVATE_DENIED".into(),
            stage: "tmux".into(),
            message: "Cannot reuse a private terminal session owned by another window.".into(),
        }));
    }
    Ok(())
}

#[tauri::command]
pub async fn tmux_discover_cmd(
    req: flip_core::tmux::TmuxDiscoverRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<flip_core::tmux::TmuxHostInventory, FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, req.source_session_id.as_deref())?;
    flip_core::tmux::discover_host_tmux(Arc::clone(&state.store), Arc::clone(&state.sessions), req)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn tmux_create_session_cmd(
    req: flip_core::tmux::TmuxCreateSessionRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<flip_core::tmux::TmuxOpResult, FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, req.source_session_id.as_deref())?;
    flip_core::tmux::create_tmux_session(Arc::clone(&state.store), Arc::clone(&state.sessions), req)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn tmux_rename_session_cmd(
    req: flip_core::tmux::TmuxRenameSessionRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<flip_core::tmux::TmuxOpResult, FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, req.source_session_id.as_deref())?;
    flip_core::tmux::rename_tmux_session(Arc::clone(&state.store), Arc::clone(&state.sessions), req)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn tmux_create_window_cmd(
    req: flip_core::tmux::TmuxCreateWindowRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<flip_core::tmux::TmuxOpResult, FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, req.source_session_id.as_deref())?;
    flip_core::tmux::create_tmux_window(Arc::clone(&state.store), Arc::clone(&state.sessions), req)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn tmux_detach_client_cmd(
    req: flip_core::tmux::TmuxDetachClientRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<flip_core::tmux::TmuxOpResult, FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, req.source_session_id.as_deref())?;
    flip_core::tmux::detach_tmux_client(Arc::clone(&state.store), Arc::clone(&state.sessions), req)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn tmux_kill_session_cmd(
    req: flip_core::tmux::TmuxKillSessionRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<flip_core::tmux::TmuxOpResult, FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, req.source_session_id.as_deref())?;
    flip_core::tmux::kill_tmux_session(Arc::clone(&state.store), Arc::clone(&state.sessions), req)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn tmux_detach_session_cmd(
    session_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, Some(&session_id))?;
    state
        .sessions
        .detach_tmux_session(&session_id)
        .map_err(map_err)
}

#[tauri::command]
pub fn cluster_list_baselines_cmd(
    lens_kind: Option<String>,
    state: State<'_, AppState>,
) -> Result<Vec<ClusterBaselineMeta>, FlipErrorPayload> {
    state
        .store
        .list_cluster_baselines(lens_kind.as_deref())
        .map_err(map_err)
}

#[tauri::command]
pub fn cluster_get_baseline_cmd(
    id: String,
    state: State<'_, AppState>,
) -> Result<ClusterBaselineRecord, FlipErrorPayload> {
    state.store.get_cluster_baseline(&id).map_err(map_err)
}

#[tauri::command]
pub fn cluster_save_baseline_cmd(
    input: ClusterBaselineSaveInput,
    state: State<'_, AppState>,
) -> Result<ClusterBaselineMeta, FlipErrorPayload> {
    state.store.save_cluster_baseline(&input).map_err(map_err)
}

#[tauri::command]
pub fn cluster_delete_baseline_cmd(
    id: String,
    state: State<'_, AppState>,
) -> Result<bool, FlipErrorPayload> {
    state.store.delete_cluster_baseline(&id).map_err(map_err)
}

// ---- Phase 3: Native tmux -CC Control Mode ----

#[tauri::command]
pub fn tmux_cc_list_cmd(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Vec<TmuxCcSessionState> {
    state.tmux_cc.list_for_window(window.label())
}

#[tauri::command]
pub async fn tmux_cc_attach_cmd(
    mut req: TmuxCcAttachRequest,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<TmuxCcSessionState, FlipErrorPayload> {
    enforce_tmux_source_session_window(&state.sessions, &window, req.source_session_id.as_deref())?;
    req.owner_window = Some(window.label().to_string());
    state
        .tmux_cc
        .attach(Arc::clone(&state.store), Arc::clone(&state.sessions), req)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub fn tmux_cc_new_window_cmd(
    cc_id: String,
    window_name: Option<String>,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .tmux_cc
        .check_window_access(&cc_id, window.label())
        .map_err(map_err)?;
    state
        .tmux_cc
        .new_window(&cc_id, window_name.as_deref())
        .map_err(map_err)
}

#[tauri::command]
pub fn tmux_cc_split_pane_cmd(
    cc_id: String,
    pane_id: String,
    horizontal: bool,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .tmux_cc
        .check_window_access(&cc_id, window.label())
        .map_err(map_err)?;
    state
        .tmux_cc
        .split_pane(&cc_id, &pane_id, horizontal)
        .map_err(map_err)
}

#[tauri::command]
pub fn tmux_cc_kill_pane_cmd(
    cc_id: String,
    pane_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .tmux_cc
        .check_window_access(&cc_id, window.label())
        .map_err(map_err)?;
    state.tmux_cc.kill_pane(&cc_id, &pane_id).map_err(map_err)
}

#[tauri::command]
pub fn tmux_cc_kill_window_cmd(
    cc_id: String,
    window_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .tmux_cc
        .check_window_access(&cc_id, window.label())
        .map_err(map_err)?;
    state
        .tmux_cc
        .kill_window(&cc_id, &window_id)
        .map_err(map_err)
}

#[tauri::command]
pub fn tmux_cc_rename_window_cmd(
    cc_id: String,
    window_id: String,
    new_name: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .tmux_cc
        .check_window_access(&cc_id, window.label())
        .map_err(map_err)?;
    state
        .tmux_cc
        .rename_window(&cc_id, &window_id, &new_name)
        .map_err(map_err)
}

#[tauri::command]
pub fn tmux_cc_refresh_size_cmd(
    cc_id: String,
    cols: u16,
    rows: u16,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .tmux_cc
        .check_window_access(&cc_id, window.label())
        .map_err(map_err)?;
    state
        .tmux_cc
        .refresh_size(&cc_id, cols, rows)
        .map_err(map_err)
}

#[tauri::command]
pub fn tmux_cc_detach_cmd(
    cc_id: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<bool, FlipErrorPayload> {
    state
        .tmux_cc
        .check_window_access(&cc_id, window.label())
        .map_err(map_err)?;
    Ok(state.tmux_cc.detach(&cc_id))
}
