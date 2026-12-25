//! Cluster health probing (`collect_cluster_health`, v0.4.0 M3).
//!
//! Uses Rust built-in, hardcoded, zero-write read-only POSIX probes over independent SSH `exec`
//! channels:
//! - Reuses existing NON-PRIVATE active SSH handles (`get_non_private_ssh_handle_for_host`).
//! - Supports opt-in non-interactive on-demand SSH dialing (closing temporary handles immediately
//!   after probing without creating terminal tabs).
//! - Separates lightweight 5s single-pane telemetry from multi-mount cluster health probes.
//! - Keeps `loadRatioPct` unclamped (> 100% preserved) and exposes opt-in Linux `/proc/stat`
//!   instantaneous CPU sampling (`sampleTrueCpu`).
//! - Classifies threshold alerts (`Healthy` / `Warn` / `Danger`), `Unconnected`,
//!   `NeedsManualAuth`, `ExecRestricted`, `BlockedByPolicy`, and `Failed`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, watch};
use tokio::task::{Id as TaskId, JoinSet};

use crate::cluster::exec::{DialSshError, dial_non_interactive_ssh_handle};
use crate::cluster::runner::{DEFAULT_CLUSTER_CONCURRENCY, MAX_CLUSTER_CONCURRENCY};
use crate::cluster::{
    ClusterActor, ClusterExecMode, ClusterOperationKind, FrozenClusterTarget, FrozenTargetSet,
    TargetPolicyDecision, evaluate_target_execution_policy,
};
use crate::error::FlipError;
use crate::session::SessionManager;
use crate::ssh::stats::{RemoteHostStats, collect_cluster_host_stats};
use crate::store::entities::HostEnvironment;
use crate::store::{Store, now_iso_utc};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthThresholds {
    pub disk_warn_pct: u8,
    pub disk_danger_pct: u8,
    pub mem_warn_pct: f64,
    pub mem_danger_pct: f64,
    pub load_ratio_warn_pct: f64,
    pub load_ratio_danger_pct: f64,
    pub cpu_warn_pct: f64,
    pub cpu_danger_pct: f64,
}

impl Default for HealthThresholds {
    fn default() -> Self {
        Self {
            disk_warn_pct: 80,
            disk_danger_pct: 90,
            mem_warn_pct: 85.0,
            mem_danger_pct: 95.0,
            load_ratio_warn_pct: 80.0,
            load_ratio_danger_pct: 100.0,
            cpu_warn_pct: 80.0,
            cpu_danger_pct: 95.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthAlertLevel {
    Warn,
    Danger,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthAlert {
    pub metric: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub value: f64,
    pub level: HealthAlertLevel,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterHealthStatus {
    Healthy,
    Warn,
    Danger,
    Unconnected,
    NeedsManualAuth,
    ExecRestricted,
    BlockedByPolicy,
    Failed,
}

impl ClusterHealthStatus {
    pub fn is_anomaly(self) -> bool {
        !matches!(self, ClusterHealthStatus::Healthy)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterHealthHostRow {
    pub index: usize,
    pub target_key: String,
    pub host_id: Option<String>,
    pub session_id: Option<String>,
    pub host_label: String,
    pub address: Option<String>,
    pub environment: HostEnvironment,
    pub on_demand_connected: bool,
    pub status: ClusterHealthStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<RemoteHostStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_usage_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_disk_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_disk_mount: Option<String>,
    #[serde(default)]
    pub alerts: Vec<HealthAlert>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterHealthSummary {
    pub matched_hosts: usize,
    pub collected_count: usize,
    pub healthy_count: usize,
    pub warn_count: usize,
    pub danger_count: usize,
    pub unconnected_count: usize,
    pub exec_restricted_count: usize,
    pub needs_manual_auth_count: usize,
    pub blocked_by_policy_count: usize,
    pub error_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avg_load_ratio_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_load_ratio_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_load_ratio_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avg_cpu_usage_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpu_usage_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpu_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_mem_usage_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_mem_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_disk_root_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_disk_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_mount_disk_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_mount_disk_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterHealthReport {
    pub sampled_at: String,
    pub sample_true_cpu: bool,
    pub thresholds: HealthThresholds,
    pub summary: ClusterHealthSummary,
    pub rows: Vec<ClusterHealthHostRow>,
    pub anomaly_hosts: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ClusterHealthRequest {
    pub actor: ClusterActor,
    pub on_demand_connect: bool,
    /// GUI-only opt-in Trust-On-First-Use (TOFU) for brand-new unseen host keys (`NotFound` only;
    /// `Changed` and `@revoked` remain strictly denied, and MCP actors NEVER honor this flag).
    pub accept_new_host_keys: bool,
    pub sample_true_cpu: bool,
    pub max_concurrency: usize,
    pub per_host_timeout: Duration,
    pub total_deadline: Option<Instant>,
    pub thresholds: HealthThresholds,
}

impl Default for ClusterHealthRequest {
    fn default() -> Self {
        Self {
            actor: ClusterActor::HumanGui {
                owner_window: "main".into(),
            },
            on_demand_connect: false,
            accept_new_host_keys: false,
            sample_true_cpu: false,
            max_concurrency: DEFAULT_CLUSTER_CONCURRENCY,
            per_host_timeout: Duration::from_secs(8),
            total_deadline: None,
            thresholds: HealthThresholds::default(),
        }
    }
}

pub fn evaluate_health_alerts(
    stats: &RemoteHostStats,
    thresholds: HealthThresholds,
) -> (
    ClusterHealthStatus,
    Option<f64>,
    Option<u8>,
    Option<String>,
    Vec<HealthAlert>,
) {
    let mut alerts = Vec::new();

    // 1. Memory usage
    let mem_pct = match (stats.mem_used_mib, stats.mem_total_mib) {
        (Some(used), Some(total)) if total > 0 => {
            Some(((used as f64 / total as f64) * 1000.0).round() / 10.0)
        }
        _ => None,
    };
    if let Some(mp) = mem_pct {
        if mp >= thresholds.mem_danger_pct {
            alerts.push(HealthAlert {
                metric: "memory".into(),
                target: None,
                value: mp,
                level: HealthAlertLevel::Danger,
                message: format!(
                    "Memory usage {mp:.1}% (>= {:.0}%)",
                    thresholds.mem_danger_pct
                ),
            });
        } else if mp >= thresholds.mem_warn_pct {
            alerts.push(HealthAlert {
                metric: "memory".into(),
                target: None,
                value: mp,
                level: HealthAlertLevel::Warn,
                message: format!("Memory usage {mp:.1}% (>= {:.0}%)", thresholds.mem_warn_pct),
            });
        }
    }

    // 2. Load/Core ratio (unclamped)
    if let Some(lr) = stats.load_ratio_pct {
        if lr >= thresholds.load_ratio_danger_pct {
            alerts.push(HealthAlert {
                metric: "load_ratio".into(),
                target: None,
                value: lr,
                level: HealthAlertLevel::Danger,
                message: format!(
                    "Load/Core ratio {lr:.1}% (>= {:.0}%)",
                    thresholds.load_ratio_danger_pct
                ),
            });
        } else if lr >= thresholds.load_ratio_warn_pct {
            alerts.push(HealthAlert {
                metric: "load_ratio".into(),
                target: None,
                value: lr,
                level: HealthAlertLevel::Warn,
                message: format!(
                    "Load/Core ratio {lr:.1}% (>= {:.0}%)",
                    thresholds.load_ratio_warn_pct
                ),
            });
        }
    }

    // 3. True CPU sample (only when sampled)
    if let Some(cp) = stats.cpu_sample_pct {
        if cp >= thresholds.cpu_danger_pct {
            alerts.push(HealthAlert {
                metric: "cpu_sample".into(),
                target: None,
                value: cp,
                level: HealthAlertLevel::Danger,
                message: format!(
                    "CPU utilization {cp:.1}% (>= {:.0}%)",
                    thresholds.cpu_danger_pct
                ),
            });
        } else if cp >= thresholds.cpu_warn_pct {
            alerts.push(HealthAlert {
                metric: "cpu_sample".into(),
                target: None,
                value: cp,
                level: HealthAlertLevel::Warn,
                message: format!(
                    "CPU utilization {cp:.1}% (>= {:.0}%)",
                    thresholds.cpu_warn_pct
                ),
            });
        }
    }

    // 4. All real disk mounts (fall back to root disk if `disks` is empty)
    let mut max_disk_pct: Option<u8> = None;
    let mut max_disk_mount: Option<String> = None;

    if !stats.disks.is_empty() {
        for d in &stats.disks {
            if max_disk_pct.is_none_or(|cur| d.used_pct > cur) {
                max_disk_pct = Some(d.used_pct);
                max_disk_mount = Some(d.mount_point.clone());
            }
            if d.used_pct >= thresholds.disk_danger_pct {
                alerts.push(HealthAlert {
                    metric: "disk".into(),
                    target: Some(d.mount_point.clone()),
                    value: d.used_pct as f64,
                    level: HealthAlertLevel::Danger,
                    message: format!(
                        "Disk {} at {}% (>= {}%)",
                        d.mount_point, d.used_pct, thresholds.disk_danger_pct
                    ),
                });
            } else if d.used_pct >= thresholds.disk_warn_pct {
                alerts.push(HealthAlert {
                    metric: "disk".into(),
                    target: Some(d.mount_point.clone()),
                    value: d.used_pct as f64,
                    level: HealthAlertLevel::Warn,
                    message: format!(
                        "Disk {} at {}% (>= {}%)",
                        d.mount_point, d.used_pct, thresholds.disk_warn_pct
                    ),
                });
            }
        }
    } else if let Some(root_pct) = stats.disk_root_pct {
        max_disk_pct = Some(root_pct);
        max_disk_mount = Some("/".into());
        if root_pct >= thresholds.disk_danger_pct {
            alerts.push(HealthAlert {
                metric: "disk".into(),
                target: Some("/".into()),
                value: root_pct as f64,
                level: HealthAlertLevel::Danger,
                message: format!("Disk / at {root_pct}% (>= {}%)", thresholds.disk_danger_pct),
            });
        } else if root_pct >= thresholds.disk_warn_pct {
            alerts.push(HealthAlert {
                metric: "disk".into(),
                target: Some("/".into()),
                value: root_pct as f64,
                level: HealthAlertLevel::Warn,
                message: format!("Disk / at {root_pct}% (>= {}%)", thresholds.disk_warn_pct),
            });
        }
    }

    let status = if alerts.iter().any(|a| a.level == HealthAlertLevel::Danger) {
        ClusterHealthStatus::Danger
    } else if !alerts.is_empty() {
        ClusterHealthStatus::Warn
    } else {
        ClusterHealthStatus::Healthy
    };

    (status, mem_pct, max_disk_pct, max_disk_mount, alerts)
}

pub async fn collect_cluster_health(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    frozen_set: Arc<FrozenTargetSet>,
    req: ClusterHealthRequest,
) -> ClusterHealthReport {
    let sampled_at = now_iso_utc();
    let concurrency = req.max_concurrency.clamp(1, MAX_CLUSTER_CONCURRENCY);
    let sem = Arc::new(Semaphore::new(concurrency));
    let (_cancel_tx, cancel_rx) = watch::channel(false);

    let mut join_set = JoinSet::new();
    let mut spawned_meta: HashMap<TaskId, FrozenClusterTarget> =
        HashMap::with_capacity(frozen_set.targets.len());

    for target in &frozen_set.targets {
        let store_c = Arc::clone(&store);
        let sessions_c = Arc::clone(&sessions);
        let frozen_c = Arc::clone(&frozen_set);
        let target_c = target.clone();
        let req_c = req.clone();
        let sem_c = Arc::clone(&sem);
        let cancel_c = cancel_rx.clone();

        let abort_handle = join_set.spawn(async move {
            let deadline_fut = async {
                if let Some(dl) = req_c.total_deadline {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            let _permit = tokio::select! {
                biased;
                _ = deadline_fut => {
                    return ClusterHealthHostRow {
                        index: target_c.index,
                        target_key: target_c.target_key.clone(),
                        host_id: target_c.host_id.clone(),
                        session_id: target_c.session_id.clone(),
                        host_label: target_c.host_label.clone(),
                        address: target_c.connection_identity.address.clone(),
                        environment: target_c.environment,
                        on_demand_connected: false,
                        status: ClusterHealthStatus::Failed,
                        stats: None,
                        mem_usage_pct: None,
                        max_disk_pct: None,
                        max_disk_mount: None,
                        alerts: Vec::new(),
                        duration_ms: 0,
                        error: Some("overall health check time budget exceeded while waiting for concurrency slot".into()),
                    };
                }
                p = sem_c.acquire_owned() => p.ok(),
            };
            probe_single_health_target(store_c, sessions_c, frozen_c, target_c, &req_c, cancel_c)
                .await
        });
        spawned_meta.insert(abort_handle.id(), target.clone());
    }

    let mut rows_by_key: HashMap<String, ClusterHealthHostRow> =
        HashMap::with_capacity(frozen_set.targets.len());
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(row) => {
                rows_by_key.insert(row.target_key.clone(), row);
            }
            Err(join_err) => {
                if let Some(target) = spawned_meta.remove(&join_err.id()) {
                    rows_by_key.insert(
                        target.target_key.clone(),
                        ClusterHealthHostRow {
                            index: target.index,
                            target_key: target.target_key.clone(),
                            host_id: target.host_id.clone(),
                            session_id: target.session_id.clone(),
                            host_label: target.host_label.clone(),
                            address: target.connection_identity.address.clone(),
                            environment: target.environment,
                            on_demand_connected: false,
                            status: ClusterHealthStatus::Failed,
                            stats: None,
                            mem_usage_pct: None,
                            max_disk_pct: None,
                            max_disk_mount: None,
                            alerts: Vec::new(),
                            duration_ms: 0,
                            error: Some(format!(
                                "health probe worker terminated abnormally: {join_err}"
                            )),
                        },
                    );
                }
            }
        }
    }

    let mut rows: Vec<ClusterHealthHostRow> = Vec::with_capacity(frozen_set.targets.len());
    for target in &frozen_set.targets {
        let row = rows_by_key
            .remove(&target.target_key)
            .unwrap_or_else(|| ClusterHealthHostRow {
                index: target.index,
                target_key: target.target_key.clone(),
                host_id: target.host_id.clone(),
                session_id: target.session_id.clone(),
                host_label: target.host_label.clone(),
                address: target.connection_identity.address.clone(),
                environment: target.environment,
                on_demand_connected: false,
                status: ClusterHealthStatus::Failed,
                stats: None,
                mem_usage_pct: None,
                max_disk_pct: None,
                max_disk_mount: None,
                alerts: Vec::new(),
                duration_ms: 0,
                error: Some("internal error: missing health probe row".into()),
            });
        rows.push(row);
    }

    let summary = build_health_summary(&rows);
    let anomaly_hosts: Vec<String> = rows
        .iter()
        .filter(|r| r.status.is_anomaly())
        .map(|r| r.host_label.clone())
        .collect();

    ClusterHealthReport {
        sampled_at,
        sample_true_cpu: req.sample_true_cpu,
        thresholds: req.thresholds,
        summary,
        rows,
        anomaly_hosts,
    }
}

async fn probe_single_health_target(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    frozen_set: Arc<FrozenTargetSet>,
    target: FrozenClusterTarget,
    req: &ClusterHealthRequest,
    cancel_rx: watch::Receiver<bool>,
) -> ClusterHealthHostRow {
    let started = Instant::now();
    let mk_row = |status: ClusterHealthStatus,
                  sid: Option<String>,
                  on_demand: bool,
                  err: Option<String>| ClusterHealthHostRow {
        index: target.index,
        target_key: target.target_key.clone(),
        host_id: target.host_id.clone(),
        session_id: sid.or_else(|| target.session_id.clone()),
        host_label: target.host_label.clone(),
        address: target.connection_identity.address.clone(),
        environment: target.environment,
        on_demand_connected: on_demand,
        status,
        stats: None,
        mem_usage_pct: None,
        max_disk_pct: None,
        max_disk_mount: None,
        alerts: Vec::new(),
        duration_ms: started.elapsed().as_millis() as u64,
        error: err,
    };

    // Check overall deadline
    let effective_timeout = if let Some(dl) = req.total_deadline {
        let now = Instant::now();
        if now >= dl {
            return mk_row(
                ClusterHealthStatus::Failed,
                None,
                false,
                Some("overall health check time budget exceeded".into()),
            );
        }
        req.per_host_timeout.min(dl.saturating_duration_since(now))
    } else {
        req.per_host_timeout
    };

    // Verify frozen connection identity + BuiltinHealthProbe ExecOnly policy
    if let TargetPolicyDecision::Deny { code, reason } = evaluate_target_execution_policy(
        &store,
        &sessions,
        &frozen_set,
        &target,
        ClusterOperationKind::BuiltinHealthProbe,
        &req.actor,
        ClusterExecMode::ExecOnly,
        None,
        "",
    ) {
        return mk_row(
            ClusterHealthStatus::BlockedByPolicy,
            None,
            false,
            Some(format!("[{code}] {reason}")),
        );
    }

    let mut temp_handle_to_close = None;
    let mut used_sid = target.session_id.clone();
    let mut on_demand_connected = false;

    let host_deadline = Instant::now() + effective_timeout;
    let ssh_handle = if let Some(ref sid) = target.session_id {
        match sessions.get_ssh_handle(sid) {
            Some(h) if !h.is_closed() => h,
            _ => {
                return mk_row(
                    ClusterHealthStatus::Unconnected,
                    Some(sid.clone()),
                    false,
                    Some("session does not have an active SSH connection".into()),
                );
            }
        }
    } else if let Some(ref hid) = target.host_id {
        if let Some((sid, _gen, h)) = sessions.get_non_private_ssh_handle_for_host(hid) {
            used_sid = Some(sid);
            h
        } else if req.on_demand_connect {
            // Re-check that MCP client is not restricted to `Readonly` on this host before dialing a new SSH connection
            if let ClusterActor::McpClient {
                ref client_id,
                ref client_name,
            } = req.actor
            {
                let ctx = crate::mcp::policy::McpVisibilityContext::build(&store);
                if let Ok(Some(fresh_client)) = store.get_mcp_client_by_id(client_id)
                    && let Some(host_rec) = ctx.hosts_by_id.get(hid)
                    && let crate::mcp::policy::HostTargetAccess::Allowed {
                        forced_rule: Some(crate::mcp::store::ProdAccessPolicy::Readonly),
                        readonly_from_prod,
                    } = crate::mcp::policy::evaluate_host_target_access(
                        &fresh_client,
                        host_rec,
                        &ctx,
                    )
                {
                    let code = if readonly_from_prod {
                        "PROD_ACCESS_DENIED"
                    } else {
                        "MCP_TARGET_READONLY_DENIED"
                    };
                    return mk_row(
                        ClusterHealthStatus::BlockedByPolicy,
                        None,
                        false,
                        Some(format!(
                            "[{code}] MCP client '{client_name}' is readonly on '{}' and cannot dial on-demand SSH",
                            target.host_label
                        )),
                    );
                }
            }
            let allow_tofu =
                req.accept_new_host_keys && matches!(req.actor, ClusterActor::HumanGui { .. });
            match dial_non_interactive_ssh_handle(
                Arc::clone(&store),
                hid,
                "cluster-health",
                host_deadline,
                cancel_rx.clone(),
                allow_tofu,
            )
            .await
            {
                Ok(auth) => {
                    let h = Arc::new(auth.handle);
                    temp_handle_to_close = Some((Arc::clone(&h), auth.chain_guard));
                    on_demand_connected = true;
                    h
                }
                Err(DialSshError::NeedsManualAuth(msg)) => {
                    return mk_row(ClusterHealthStatus::NeedsManualAuth, None, true, Some(msg));
                }
                Err(DialSshError::TimedOut(msg)) => {
                    return mk_row(ClusterHealthStatus::Failed, None, true, Some(msg));
                }
                Err(DialSshError::Cancelled) => {
                    return mk_row(
                        ClusterHealthStatus::Failed,
                        None,
                        true,
                        Some("health check cancelled while dialing SSH host".into()),
                    );
                }
                Err(DialSshError::Failed(msg)) => {
                    return mk_row(ClusterHealthStatus::Failed, None, true, Some(msg));
                }
            }
        } else {
            return mk_row(
                ClusterHealthStatus::Unconnected,
                None,
                false,
                Some("host has no running non-private SSH session".into()),
            );
        }
    } else {
        return mk_row(
            ClusterHealthStatus::Unconnected,
            None,
            false,
            Some("target lacks host_id and session_id".into()),
        );
    };

    let remaining_probe_timeout = host_deadline.saturating_duration_since(Instant::now());
    if remaining_probe_timeout.is_zero() {
        if let Some((temp_h, chain_guard)) = temp_handle_to_close {
            let _ = tokio::time::timeout(
                Duration::from_millis(300),
                temp_h.disconnect(
                    russh::Disconnect::ByApplication,
                    "cluster health timeout",
                    "en",
                ),
            )
            .await;
            drop(chain_guard);
        }
        return mk_row(
            ClusterHealthStatus::Failed,
            used_sid,
            on_demand_connected,
            Some("per-host health probe timeout exhausted during SSH connect".into()),
        );
    }

    let res = collect_cluster_host_stats(
        &ssh_handle,
        req.sample_true_cpu,
        remaining_probe_timeout,
        cancel_rx,
    )
    .await;

    if let Some((temp_h, chain_guard)) = temp_handle_to_close {
        let _ = tokio::time::timeout(
            Duration::from_millis(300),
            temp_h.disconnect(
                russh::Disconnect::ByApplication,
                "cluster health probe finished",
                "en",
            ),
        )
        .await;
        drop(chain_guard);
    }

    match res {
        Ok(stats) => {
            let (status, mem_pct, max_disk_pct, max_disk_mount, alerts) =
                evaluate_health_alerts(&stats, req.thresholds);
            ClusterHealthHostRow {
                index: target.index,
                target_key: target.target_key,
                host_id: target.host_id,
                session_id: used_sid,
                host_label: target.host_label,
                address: target.connection_identity.address,
                environment: target.environment,
                on_demand_connected,
                status,
                stats: Some(stats),
                mem_usage_pct: mem_pct,
                max_disk_pct,
                max_disk_mount,
                alerts,
                duration_ms: started.elapsed().as_millis() as u64,
                error: None,
            }
        }
        Err(FlipError::SshProtocol {
            ref stage,
            ref message,
        }) if stage == "stats_exec_restricted" => mk_row(
            ClusterHealthStatus::ExecRestricted,
            used_sid,
            on_demand_connected,
            Some(message.clone()),
        ),
        Err(e) => mk_row(
            ClusterHealthStatus::Failed,
            used_sid,
            on_demand_connected,
            Some(e.to_string()),
        ),
    }
}

fn build_health_summary(rows: &[ClusterHealthHostRow]) -> ClusterHealthSummary {
    let mut collected_count = 0usize;
    let mut healthy_count = 0usize;
    let mut warn_count = 0usize;
    let mut danger_count = 0usize;
    let mut unconnected_count = 0usize;
    let mut exec_restricted_count = 0usize;
    let mut needs_manual_auth_count = 0usize;
    let mut blocked_by_policy_count = 0usize;
    let mut error_count = 0usize;

    let mut lr_sum = 0.0f64;
    let mut lr_cnt = 0usize;
    let mut max_lr: Option<(f64, String)> = None;

    let mut cpu_sum = 0.0f64;
    let mut cpu_cnt = 0usize;
    let mut max_cpu: Option<(f64, String)> = None;

    let mut max_mem: Option<(f64, String)> = None;
    let mut max_root_disk: Option<(u8, String)> = None;
    let mut max_mount_disk: Option<(u8, String)> = None;

    for row in rows {
        match row.status {
            ClusterHealthStatus::Healthy => {
                collected_count += 1;
                healthy_count += 1;
            }
            ClusterHealthStatus::Warn => {
                collected_count += 1;
                warn_count += 1;
            }
            ClusterHealthStatus::Danger => {
                collected_count += 1;
                danger_count += 1;
            }
            ClusterHealthStatus::Unconnected => unconnected_count += 1,
            ClusterHealthStatus::ExecRestricted => {
                exec_restricted_count += 1;
                error_count += 1;
            }
            ClusterHealthStatus::NeedsManualAuth => {
                needs_manual_auth_count += 1;
                error_count += 1;
            }
            ClusterHealthStatus::BlockedByPolicy => {
                blocked_by_policy_count += 1;
                error_count += 1;
            }
            ClusterHealthStatus::Failed => error_count += 1,
        }

        if let Some(ref st) = row.stats {
            if let Some(lr) = st.load_ratio_pct {
                lr_sum += lr;
                lr_cnt += 1;
                if max_lr.as_ref().is_none_or(|(m, _)| lr > *m) {
                    max_lr = Some((lr, row.host_label.clone()));
                }
            }
            if let Some(cpu) = st.cpu_usage_pct {
                cpu_sum += cpu;
                cpu_cnt += 1;
                if max_cpu.as_ref().is_none_or(|(m, _)| cpu > *m) {
                    max_cpu = Some((cpu, row.host_label.clone()));
                }
            }
            if let Some(mp) = row.mem_usage_pct
                && max_mem.as_ref().is_none_or(|(m, _)| mp > *m)
            {
                max_mem = Some((mp, row.host_label.clone()));
            }
            if let Some(root_d) = st.disk_root_pct
                && max_root_disk.as_ref().is_none_or(|(m, _)| root_d > *m)
            {
                max_root_disk = Some((root_d, row.host_label.clone()));
            }
            if let Some(md) = row.max_disk_pct
                && max_mount_disk.as_ref().is_none_or(|(m, _)| md > *m)
            {
                let target_desc = match row.max_disk_mount.as_deref() {
                    Some(m) => format!("{}:{m}", row.host_label),
                    None => row.host_label.clone(),
                };
                max_mount_disk = Some((md, target_desc));
            }
        }
    }

    ClusterHealthSummary {
        matched_hosts: rows.len(),
        collected_count,
        healthy_count,
        warn_count,
        danger_count,
        unconnected_count,
        exec_restricted_count,
        needs_manual_auth_count,
        blocked_by_policy_count,
        error_count,
        avg_load_ratio_pct: (lr_cnt > 0).then(|| ((lr_sum / lr_cnt as f64) * 10.0).round() / 10.0),
        max_load_ratio_pct: max_lr.as_ref().map(|(v, _)| *v),
        max_load_ratio_host: max_lr.map(|(_, h)| h),
        avg_cpu_usage_pct: (cpu_cnt > 0)
            .then(|| ((cpu_sum / cpu_cnt as f64) * 10.0).round() / 10.0),
        max_cpu_usage_pct: max_cpu.as_ref().map(|(v, _)| *v),
        max_cpu_host: max_cpu.map(|(_, h)| h),
        max_mem_usage_pct: max_mem.as_ref().map(|(v, _)| *v),
        max_mem_host: max_mem.map(|(_, h)| h),
        max_disk_root_pct: max_root_disk.as_ref().map(|(v, _)| *v),
        max_disk_host: max_root_disk.map(|(_, h)| h),
        max_mount_disk_pct: max_mount_disk.as_ref().map(|(v, _)| *v),
        max_mount_disk_target: max_mount_disk.map(|(_, t)| t),
    }
}
