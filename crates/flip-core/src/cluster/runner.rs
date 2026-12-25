//! Unified multi-host cluster task scheduler (`ClusterManager`).
//!
//! Executes frozen target sets across `Parallel`, `Canary`, and `Serial` strategies with:
//! - Per-host pre-execution governance & connection-identity drift re-validation
//! - Strict `Auto` PTY fallback guard (confirmed idle non-private interactive shell only; 0-byte bastion invariant)
//! - Immediate cancellation (`CancelledBeforeStart` vs `CancelledOutcomeUnknown`)
//! - Explicit `tokio::task::JoinError` capture so no target can silently vanish
//! - Pre-redaction output fingerprinting + post-redaction display/history
//! - Window-scoped progress events, pullable snapshots, and bounded in-memory history

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, broadcast, watch};
use tokio::task::{Id as TaskId, JoinSet};

use crate::cluster::exec::{
    DialSshError, SingleExecOutput, compute_pre_redaction_compare_hash,
    dial_non_interactive_ssh_handle, run_pty_marker_command, run_ssh_exec_command, wait_cancelled,
};
use crate::cluster::patch::ClusterPatchManager;
use crate::cluster::structured::parse_cluster_results_structured_with_custom;
use crate::cluster::{
    ClusterActor, ClusterChannelUsed, ClusterConsensus, ClusterExecMode, ClusterHistoryStore,
    ClusterHostResult, ClusterHostStatus, ClusterOperationKind, ClusterParseStatus,
    ClusterStrategy, ClusterTaskAuthorization, ClusterTaskProgressEvent, ClusterTaskReport,
    ClusterTaskSummary, FrozenClusterTarget, FrozenTargetSet, TargetPolicyDecision,
    determine_consensus, evaluate_target_execution_policy, sha256_hex_str,
};
use crate::session::{SessionInputActor, SessionManager, SessionState};
use crate::store::{Store, new_uuid_v7, now_iso_utc};

pub const DEFAULT_CLUSTER_CONCURRENCY: usize = 8;
pub const MAX_CLUSTER_CONCURRENCY: usize = 24;
/// Maximum number of hosts allowed in a single cluster command/health/patch batch (v0.7.x).
pub const MAX_CLUSTER_BATCH_HOSTS: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterOutputGroup {
    pub count: usize,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub truncated: bool,
    pub channel_used: ClusterChannelUsed,
    pub hosts: Vec<String>,
    pub sample_output: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sample_stderr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterTaskSnapshot {
    pub task_id: String,
    pub owner_window: String,
    pub command: String,
    pub total_count: usize,
    pub done_count: usize,
    pub cancelled: bool,
    pub host_statuses: Vec<(usize, String, String, ClusterHostStatus, ClusterChannelUsed)>,
}

#[derive(Debug, Clone)]
pub struct ClusterRunRequest {
    pub task_id: Option<String>,
    pub owner_window: String,
    pub actor: ClusterActor,
    pub op_kind: ClusterOperationKind,
    pub command: String,
    pub exec_mode: ClusterExecMode,
    pub allow_pty_fallback: bool,
    pub on_demand_connect: bool,
    /// GUI-only opt-in Trust-On-First-Use (TOFU) for brand-new unseen host keys (`NotFound` only;
    /// `Changed` and `@revoked` remain strictly denied, and MCP actors NEVER honor this flag).
    pub accept_new_host_keys: bool,
    pub strategy: ClusterStrategy,
    pub fail_fast: bool,
    pub max_concurrency: usize,
    pub per_host_timeout: Duration,
    /// Optional overall deadline (e.g. MCP 600s budget measured from RPC entry).
    pub total_deadline: Option<Instant>,
    pub max_bytes_per_host: usize,
    pub strip_ansi: bool,
    pub task_auth: Option<ClusterTaskAuthorization>,
}

#[derive(Debug, Clone)]
pub struct ClusterRunOutcome {
    pub report: ClusterTaskReport,
    pub output_groups: Vec<ClusterOutputGroup>,
}

struct ActiveTaskEntry {
    owner_window: String,
    command: String,
    cancel_tx: watch::Sender<bool>,
    snapshot_statuses: Mutex<Vec<(usize, String, String, ClusterHostStatus, ClusterChannelUsed)>>,
    done_count: AtomicU64,
    total_count: usize,
}

pub struct ClusterManager {
    progress_tx: broadcast::Sender<ClusterTaskProgressEvent>,
    progress_seq: AtomicU64,
    active_tasks: Mutex<HashMap<String, Arc<ActiveTaskEntry>>>,
    session_write_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    history: ClusterHistoryStore,
    patches: Arc<ClusterPatchManager>,
}

impl Default for ClusterManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusterManager {
    pub fn new() -> Self {
        let (progress_tx, _) = broadcast::channel(256);
        Self {
            progress_tx,
            progress_seq: AtomicU64::new(0),
            active_tasks: Mutex::new(HashMap::new()),
            session_write_locks: Mutex::new(HashMap::new()),
            history: ClusterHistoryStore::default(),
            patches: Arc::new(ClusterPatchManager::default()),
        }
    }

    pub fn patches(&self) -> Arc<ClusterPatchManager> {
        Arc::clone(&self.patches)
    }

    /// Attach persistent SQLite store so cluster rollback indexes survive app restarts
    /// and can recover from remote `.flip-bak.*` backups.
    pub fn attach_store(&self, store: Arc<Store>) {
        self.patches.attach_store(store);
    }

    pub fn subscribe_progress(&self) -> broadcast::Receiver<ClusterTaskProgressEvent> {
        self.progress_tx.subscribe()
    }

    pub fn history(&self) -> &ClusterHistoryStore {
        &self.history
    }

    /// Cancel an active cluster task owned by `owner_window`. Returns `true` if found and signalled.
    pub fn cancel_task(&self, owner_window: &str, task_id: &str) -> bool {
        let entry = self
            .active_tasks
            .lock()
            .unwrap()
            .get(task_id)
            .filter(|e| e.owner_window == owner_window)
            .cloned();
        if let Some(e) = entry {
            let _ = e.cancel_tx.send(true);
            true
        } else {
            false
        }
    }

    /// Fetch a live progress snapshot for an in-flight task scoped to `owner_window`.
    pub fn get_task_snapshot(
        &self,
        owner_window: &str,
        task_id: &str,
    ) -> Option<ClusterTaskSnapshot> {
        let entry = self
            .active_tasks
            .lock()
            .unwrap()
            .get(task_id)
            .filter(|e| e.owner_window == owner_window)
            .cloned()?;
        let statuses = entry.snapshot_statuses.lock().unwrap().clone();
        Some(ClusterTaskSnapshot {
            task_id: task_id.to_string(),
            owner_window: entry.owner_window.clone(),
            command: entry.command.clone(),
            total_count: entry.total_count,
            done_count: entry.done_count.load(Ordering::Acquire) as usize,
            cancelled: *entry.cancel_tx.borrow(),
            host_statuses: statuses,
        })
    }

    fn session_write_lock(&self, session_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.session_write_locks.lock().unwrap();
        map.entry(session_id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    fn record_progress(
        &self,
        entry: &ActiveTaskEntry,
        task_id: &str,
        target: &FrozenClusterTarget,
        status: ClusterHostStatus,
        channel_used: ClusterChannelUsed,
    ) {
        let was_terminal = {
            let mut list = entry.snapshot_statuses.lock().unwrap();
            if let Some(slot) = list.get_mut(target.index) {
                let prev = slot.3.is_terminal();
                slot.3 = status;
                slot.4 = channel_used;
                prev
            } else {
                false
            }
        };
        let done_count = if !was_terminal && status.is_terminal() {
            (entry.done_count.fetch_add(1, Ordering::AcqRel) + 1) as usize
        } else {
            entry.done_count.load(Ordering::Acquire) as usize
        };
        let seq = self.progress_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.progress_tx.send(ClusterTaskProgressEvent {
            task_id: task_id.to_string(),
            owner_window: entry.owner_window.clone(),
            seq,
            host_index: target.index,
            target_key: target.target_key.clone(),
            host_label: target.host_label.clone(),
            status,
            channel_used,
            done_count,
            total_count: entry.total_count,
        });
    }

    /// Execute a frozen target set according to strategy, governance, cancellation, and deadlines.
    ///
    /// Optional `external_cancel` lets callers (such as unit tests or external abort signals) cancel
    /// in addition to `ClusterManager::cancel_task`.
    pub async fn run_task(
        self: &Arc<Self>,
        store: Arc<Store>,
        sessions: Arc<SessionManager>,
        frozen_set: Arc<FrozenTargetSet>,
        req: ClusterRunRequest,
        external_write_locks: Option<Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>>,
    ) -> ClusterRunOutcome {
        let task_id = req
            .task_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(new_uuid_v7);
        let created_at = now_iso_utc();
        let command_hash = sha256_hex_str(&req.command);
        let total_count = frozen_set.targets.len();

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let initial_statuses: Vec<_> = frozen_set
            .targets
            .iter()
            .map(|t| {
                (
                    t.index,
                    t.target_key.clone(),
                    t.host_label.clone(),
                    ClusterHostStatus::Pending,
                    ClusterChannelUsed::None,
                )
            })
            .collect();

        let redacted_command = crate::redact::redact_text(&req.command, &[]).redacted_text;
        let active_entry = Arc::new(ActiveTaskEntry {
            owner_window: req.owner_window.clone(),
            command: redacted_command,
            cancel_tx,
            snapshot_statuses: Mutex::new(initial_statuses),
            done_count: AtomicU64::new(0),
            total_count,
        });
        self.active_tasks
            .lock()
            .unwrap()
            .insert(task_id.clone(), Arc::clone(&active_entry));

        struct ActiveTaskCleanup<'a> {
            mgr: &'a ClusterManager,
            task_id: String,
        }
        impl Drop for ActiveTaskCleanup<'_> {
            fn drop(&mut self) {
                self.mgr.active_tasks.lock().unwrap().remove(&self.task_id);
            }
        }
        let _cleanup = ActiveTaskCleanup {
            mgr: self,
            task_id: task_id.clone(),
        };

        let mut completed: HashMap<String, (ClusterHostResult, String)> =
            HashMap::with_capacity(total_count);
        let mut aborted_by_fail_fast = false;

        match req.strategy {
            ClusterStrategy::Serial => {
                for (pos, target) in frozen_set.targets.iter().enumerate() {
                    if *cancel_rx.borrow()
                        || req.total_deadline.is_some_and(|dl| Instant::now() >= dl)
                    {
                        let reason = if *cancel_rx.borrow() {
                            "task cancelled before starting host"
                        } else {
                            "overall cluster task time budget exceeded before starting host"
                        };
                        let res = make_non_exec_result(
                            target,
                            ClusterHostStatus::CancelledBeforeStart,
                            reason.into(),
                        );
                        self.record_progress(
                            &active_entry,
                            &task_id,
                            target,
                            res.0.status,
                            res.0.channel_used,
                        );
                        completed.insert(target.target_key.clone(), res);
                        continue;
                    }
                    self.record_progress(
                        &active_entry,
                        &task_id,
                        target,
                        ClusterHostStatus::Running,
                        ClusterChannelUsed::None,
                    );
                    let submitted = Arc::new(AtomicBool::new(false));
                    let res = self
                        .execute_single_target(
                            Arc::clone(&store),
                            Arc::clone(&sessions),
                            Arc::clone(&frozen_set),
                            target.clone(),
                            &req,
                            &command_hash,
                            cancel_rx.clone(),
                            &submitted,
                            external_write_locks.as_ref(),
                        )
                        .await;
                    let ok = res.0.status == ClusterHostStatus::Succeeded;
                    self.record_progress(
                        &active_entry,
                        &task_id,
                        target,
                        res.0.status,
                        res.0.channel_used,
                    );
                    completed.insert(target.target_key.clone(), res);

                    if !ok && req.fail_fast && pos + 1 < total_count {
                        aborted_by_fail_fast = true;
                        let reason = format!(
                            "skipped by failFast after '{}' finished with {:?}",
                            target.host_label, completed[&target.target_key].0.status
                        );
                        for rem in &frozen_set.targets[pos + 1..] {
                            let sk = make_non_exec_result(
                                rem,
                                ClusterHostStatus::SkippedByFailFast,
                                reason.clone(),
                            );
                            self.record_progress(
                                &active_entry,
                                &task_id,
                                rem,
                                sk.0.status,
                                sk.0.channel_used,
                            );
                            completed.insert(rem.target_key.clone(), sk);
                        }
                        break;
                    }
                }
            }
            ClusterStrategy::Canary => {
                if let Some(first) = frozen_set.targets.first() {
                    self.record_progress(
                        &active_entry,
                        &task_id,
                        first,
                        ClusterHostStatus::Running,
                        ClusterChannelUsed::None,
                    );
                    let submitted = Arc::new(AtomicBool::new(false));
                    let first_res = self
                        .execute_single_target(
                            Arc::clone(&store),
                            Arc::clone(&sessions),
                            Arc::clone(&frozen_set),
                            first.clone(),
                            &req,
                            &command_hash,
                            cancel_rx.clone(),
                            &submitted,
                            external_write_locks.as_ref(),
                        )
                        .await;
                    let canary_ok = first_res.0.status == ClusterHostStatus::Succeeded;
                    self.record_progress(
                        &active_entry,
                        &task_id,
                        first,
                        first_res.0.status,
                        first_res.0.channel_used,
                    );
                    let first_status = first_res.0.status;
                    completed.insert(first.target_key.clone(), first_res);

                    if !canary_ok && req.fail_fast && total_count > 1 {
                        aborted_by_fail_fast = true;
                        let reason = format!(
                            "aborted after canary host '{}' finished with {:?}",
                            first.host_label, first_status
                        );
                        for rem in &frozen_set.targets[1..] {
                            let sk = make_non_exec_result(
                                rem,
                                ClusterHostStatus::SkippedByFailFast,
                                reason.clone(),
                            );
                            self.record_progress(
                                &active_entry,
                                &task_id,
                                rem,
                                sk.0.status,
                                sk.0.channel_used,
                            );
                            completed.insert(rem.target_key.clone(), sk);
                        }
                    } else if total_count > 1 {
                        self.run_parallel_slice(
                            &active_entry,
                            &task_id,
                            Arc::clone(&store),
                            Arc::clone(&sessions),
                            Arc::clone(&frozen_set),
                            &frozen_set.targets[1..],
                            &req,
                            &command_hash,
                            cancel_rx.clone(),
                            external_write_locks.as_ref(),
                            &mut completed,
                        )
                        .await;
                    }
                }
            }
            ClusterStrategy::Parallel => {
                self.run_parallel_slice(
                    &active_entry,
                    &task_id,
                    Arc::clone(&store),
                    Arc::clone(&sessions),
                    Arc::clone(&frozen_set),
                    &frozen_set.targets,
                    &req,
                    &command_hash,
                    cancel_rx.clone(),
                    external_write_locks.as_ref(),
                    &mut completed,
                )
                .await;
            }
        }

        // Order results strictly by frozen index and verify 1-to-1 target completeness.
        let mut ordered_pairs: Vec<(ClusterHostResult, String)> = Vec::with_capacity(total_count);
        for target in &frozen_set.targets {
            let pair = completed.remove(&target.target_key).unwrap_or_else(|| {
                make_non_exec_result(
                    target,
                    ClusterHostStatus::OutcomeUnknown,
                    "internal error: target result missing from scheduler".into(),
                )
            });
            ordered_pairs.push(pair);
        }

        let mut ordered_results: Vec<ClusterHostResult> =
            ordered_pairs.iter().map(|(r, _)| r.clone()).collect();
        debug_assert!(
            frozen_set
                .verify_result_completeness(&ordered_results)
                .is_ok(),
            "frozen target completeness invariant violated"
        );

        let (mut summary, output_groups, outliers, truncated_hosts, unknown_outcome_hosts) =
            summarize_cluster_results(&ordered_pairs, req.strategy, aborted_by_fail_fast);

        // Structured output parsing (M4 + v0.5.1 M2 custom lenses): strictly decoupled from
        // `all_complete` and `all_identical`, runs on post-redaction outputs, and skips any
        // truncated/failed hosts cleanly.
        let custom_lenses = store
            .get_settings()
            .map(|s| s.custom_lenses)
            .unwrap_or_default();
        let (parse_status, structured) = parse_cluster_results_structured_with_custom(
            &req.command,
            &mut ordered_results,
            &custom_lenses,
        );
        summary.parse_status = parse_status;

        let report = ClusterTaskReport {
            task_id,
            owner_window: req.owner_window.clone(),
            created_at,
            command: crate::redact::redact_text(&req.command, &[]).redacted_text,
            exec_mode: req.exec_mode,
            private_task: frozen_set.private_task,
            summary,
            results: ordered_results,
            output_groups: output_groups.clone(),
            structured,
            outliers,
            truncated_hosts,
            unknown_outcome_hosts,
        };

        // Store non-private tasks in bounded in-memory history
        self.history.push(report.clone());

        ClusterRunOutcome {
            report,
            output_groups,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_parallel_slice(
        self: &Arc<Self>,
        active_entry: &Arc<ActiveTaskEntry>,
        task_id: &str,
        store: Arc<Store>,
        sessions: Arc<SessionManager>,
        frozen_set: Arc<FrozenTargetSet>,
        slice: &[FrozenClusterTarget],
        req: &ClusterRunRequest,
        command_hash: &str,
        cancel_rx: watch::Receiver<bool>,
        external_write_locks: Option<&Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>>,
        completed: &mut HashMap<String, (ClusterHostResult, String)>,
    ) {
        let concurrency = req.max_concurrency.clamp(1, MAX_CLUSTER_CONCURRENCY);
        let sem = Arc::new(Semaphore::new(concurrency));
        let mut join_set = JoinSet::new();
        let mut spawned_meta: HashMap<TaskId, (FrozenClusterTarget, Arc<AtomicBool>)> =
            HashMap::with_capacity(slice.len());

        for target in slice {
            let mgr = Arc::clone(self);
            let entry_c = Arc::clone(active_entry);
            let tid_c = task_id.to_string();
            let store_c = Arc::clone(&store);
            let sessions_c = Arc::clone(&sessions);
            let frozen_c = Arc::clone(&frozen_set);
            let target_c = target.clone();
            let req_c = req.clone();
            let cmd_hash_c = command_hash.to_string();
            let mut cancel_c = cancel_rx.clone();
            let sem_c = Arc::clone(&sem);
            let ext_locks_c = external_write_locks.cloned();
            let submitted = Arc::new(AtomicBool::new(false));
            let submitted_c = Arc::clone(&submitted);

            let abort_handle = join_set.spawn(async move {
                // Acquire concurrency permit while immediately respecting cancellation & total_deadline
                let pre_stop_reason = if *cancel_c.borrow() {
                    Some("task cancelled before acquiring concurrency slot")
                } else if req_c.total_deadline.is_some_and(|dl| Instant::now() >= dl) {
                    Some("overall cluster task time budget exceeded before starting host")
                } else {
                    None
                };
                if let Some(reason) = pre_stop_reason {
                    let res = make_non_exec_result(
                        &target_c,
                        ClusterHostStatus::CancelledBeforeStart,
                        reason.into(),
                    );
                    mgr.record_progress(&entry_c, &tid_c, &target_c, res.0.status, res.0.channel_used);
                    return (target_c.target_key.clone(), res);
                }

                let deadline_fut = async {
                    if let Some(dl) = req_c.total_deadline {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                let _permit = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_c) => {
                        let res = make_non_exec_result(
                            &target_c,
                            ClusterHostStatus::CancelledBeforeStart,
                            "task cancelled while waiting for concurrency slot".into(),
                        );
                        mgr.record_progress(&entry_c, &tid_c, &target_c, res.0.status, res.0.channel_used);
                        return (target_c.target_key.clone(), res);
                    }
                    _ = deadline_fut => {
                        let res = make_non_exec_result(
                            &target_c,
                            ClusterHostStatus::CancelledBeforeStart,
                            "overall cluster task time budget exceeded while waiting for concurrency slot".into(),
                        );
                        mgr.record_progress(&entry_c, &tid_c, &target_c, res.0.status, res.0.channel_used);
                        return (target_c.target_key.clone(), res);
                    }
                    res = sem_c.acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => {
                            let res = make_non_exec_result(
                                &target_c,
                                ClusterHostStatus::Failed,
                                "cluster concurrency semaphore closed".into(),
                            );
                            mgr.record_progress(
                                &entry_c,
                                &tid_c,
                                &target_c,
                                res.0.status,
                                res.0.channel_used,
                            );
                            return (target_c.target_key.clone(), res);
                        }
                    }
                };

                if *cancel_c.borrow() || req_c.total_deadline.is_some_and(|dl| Instant::now() >= dl) {
                    let reason = if *cancel_c.borrow() {
                        "task cancelled before starting host"
                    } else {
                        "overall cluster task time budget exceeded before starting host"
                    };
                    let res = make_non_exec_result(
                        &target_c,
                        ClusterHostStatus::CancelledBeforeStart,
                        reason.into(),
                    );
                    mgr.record_progress(&entry_c, &tid_c, &target_c, res.0.status, res.0.channel_used);
                    return (target_c.target_key.clone(), res);
                }

                mgr.record_progress(
                    &entry_c,
                    &tid_c,
                    &target_c,
                    ClusterHostStatus::Running,
                    ClusterChannelUsed::None,
                );
                let res = mgr
                    .execute_single_target(
                        store_c,
                        sessions_c,
                        frozen_c,
                        target_c.clone(),
                        &req_c,
                        &cmd_hash_c,
                        cancel_c,
                        &submitted_c,
                        ext_locks_c.as_ref(),
                    )
                    .await;
                mgr.record_progress(&entry_c, &tid_c, &target_c, res.0.status, res.0.channel_used);
                (target_c.target_key.clone(), res)
            });

            spawned_meta.insert(abort_handle.id(), (target.clone(), submitted));
        }

        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((key, res)) => {
                    completed.insert(key, res);
                }
                Err(join_err) => {
                    let task_key_id = join_err.id();
                    if let Some((target, submitted)) = spawned_meta.remove(&task_key_id) {
                        let was_submitted = submitted.load(Ordering::Acquire);
                        let status = if was_submitted {
                            ClusterHostStatus::OutcomeUnknown
                        } else if join_err.is_cancelled() {
                            ClusterHostStatus::CancelledBeforeStart
                        } else {
                            ClusterHostStatus::Failed
                        };
                        let msg = if was_submitted {
                            format!(
                                "worker task terminated abnormally AFTER command submission (remote outcome unknown): {join_err}"
                            )
                        } else {
                            format!(
                                "worker task terminated abnormally before submission: {join_err}"
                            )
                        };
                        let res = make_non_exec_result(&target, status, msg);
                        self.record_progress(
                            active_entry,
                            task_id,
                            &target,
                            res.0.status,
                            res.0.channel_used,
                        );
                        completed.insert(target.target_key.clone(), res);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_single_target(
        &self,
        store: Arc<Store>,
        sessions: Arc<SessionManager>,
        frozen_set: Arc<FrozenTargetSet>,
        target: FrozenClusterTarget,
        req: &ClusterRunRequest,
        command_hash: &str,
        cancel_rx: watch::Receiver<bool>,
        submitted_flag: &AtomicBool,
        external_write_locks: Option<&Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>>,
    ) -> (ClusterHostResult, String) {
        if *cancel_rx.borrow() {
            return make_non_exec_result(
                &target,
                ClusterHostStatus::CancelledBeforeStart,
                "task cancelled before execution".into(),
            );
        }

        // Check overall RPC/task budget before starting this host (Rev.2.1 MCP 600s budget)
        let effective_timeout = if let Some(total_dl) = req.total_deadline {
            let now = Instant::now();
            if now >= total_dl {
                return make_non_exec_result(
                    &target,
                    ClusterHostStatus::CancelledBeforeStart,
                    "overall cluster task time budget exceeded before starting host".into(),
                );
            }
            req.per_host_timeout
                .min(total_dl.saturating_duration_since(now))
        } else {
            req.per_host_timeout
        };

        // Re-validate frozen connection identity & live governance RIGHT BEFORE running this host
        if let TargetPolicyDecision::Deny { code, reason } = evaluate_target_execution_policy(
            &store,
            &sessions,
            &frozen_set,
            &target,
            req.op_kind,
            &req.actor,
            req.exec_mode,
            req.task_auth.as_ref(),
            command_hash,
        ) {
            return make_non_exec_result(
                &target,
                ClusterHostStatus::BlockedByPolicy,
                format!("[{code}] {reason}"),
            );
        }

        let input_actor = match req.actor {
            ClusterActor::McpClient { .. } => SessionInputActor::McpClient,
            ClusterActor::HumanGui { .. } => SessionInputActor::AutomatedGui,
        };

        let get_lock = |sid: &str| -> Arc<tokio::sync::Mutex<()>> {
            if let Some(ext) = external_write_locks {
                let mut map = ext.lock().unwrap();
                map.entry(sid.to_string())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                    .clone()
            } else {
                self.session_write_lock(sid)
            }
        };

        // InteractivePty mode or local terminal target -> direct PTY Marker execution
        if req.exec_mode == ClusterExecMode::InteractivePty || target.is_local_session {
            let sid = if let Some(ref explicit_sid) = target.session_id {
                if let Ok(info) = sessions.get_session(explicit_sid)
                    && info.tmux_binding.is_some()
                {
                    return make_non_exec_result(
                        &target,
                        ClusterHostStatus::BlockedByPolicy,
                        "TMUX_SESSION_AUTOMATED_INPUT_DENIED: cannot execute InteractivePty marker commands inside a tmux-attached session".into(),
                    );
                }
                explicit_sid.clone()
            } else if let Some(ref hid) = target.host_id {
                match sessions.get_non_private_plain_pty_session_for_host(hid) {
                    Some((sid, _, _)) => sid,
                    None => {
                        return make_non_exec_result(
                            &target,
                            ClusterHostStatus::ConnectFailed,
                            "host has no active non-private, non-tmux plain SSH session for PTY execution".into(),
                        );
                    }
                }
            } else {
                return make_non_exec_result(
                    &target,
                    ClusterHostStatus::ConnectFailed,
                    "no session available for PTY execution".into(),
                );
            };
            let lock = get_lock(&sid);
            let out = run_pty_marker_command(
                sessions,
                lock,
                &sid,
                &req.command,
                input_actor,
                effective_timeout,
                req.max_bytes_per_host,
                req.strip_ansi,
                cancel_rx,
                submitted_flag,
            )
            .await;
            return to_host_result(&target, Some(sid), out);
        }

        // ExecOnly / Auto mode -> acquire SSH Handle (reuse existing non-private handle or on-demand connect)
        let mut temp_handle_to_close: Option<(
            Arc<russh::client::Handle<crate::ssh::client::FlipSshHandler>>,
            Option<Arc<crate::ssh::client::JumpChainGuard>>,
        )> = None;
        let mut reused_session_id: Option<String> = target.session_id.clone();

        let host_deadline = Instant::now() + effective_timeout;
        let ssh_handle = if let Some(ref sid) = target.session_id {
            match sessions.get_ssh_handle(sid) {
                Some(h) if !h.is_closed() => h,
                _ => {
                    return make_non_exec_result(
                        &target,
                        ClusterHostStatus::ConnectFailed,
                        format!("session '{sid}' does not have an active SSH connection"),
                    );
                }
            }
        } else if let Some(ref hid) = target.host_id {
            if let Some((sid, _gen, h)) = sessions.get_non_private_ssh_handle_for_host(hid) {
                reused_session_id = Some(sid);
                h
            } else if req.on_demand_connect {
                let allow_tofu =
                    req.accept_new_host_keys && matches!(req.actor, ClusterActor::HumanGui { .. });
                match dial_non_interactive_ssh_handle(
                    Arc::clone(&store),
                    hid,
                    "cluster-exec",
                    host_deadline,
                    cancel_rx.clone(),
                    allow_tofu,
                )
                .await
                {
                    Ok(auth) => {
                        let handle = Arc::new(auth.handle);
                        temp_handle_to_close = Some((Arc::clone(&handle), auth.chain_guard));
                        handle
                    }
                    Err(DialSshError::Cancelled) => {
                        return make_non_exec_result(
                            &target,
                            ClusterHostStatus::CancelledBeforeStart,
                            "task cancelled while dialing SSH host".into(),
                        );
                    }
                    Err(DialSshError::TimedOut(msg)) => {
                        return make_non_exec_result(
                            &target,
                            ClusterHostStatus::ConnectFailed,
                            msg,
                        );
                    }
                    Err(DialSshError::NeedsManualAuth(msg)) => {
                        return make_non_exec_result(
                            &target,
                            ClusterHostStatus::NeedsManualAuth,
                            msg,
                        );
                    }
                    Err(DialSshError::Failed(msg)) => {
                        return make_non_exec_result(
                            &target,
                            ClusterHostStatus::ConnectFailed,
                            msg,
                        );
                    }
                }
            } else {
                return make_non_exec_result(
                    &target,
                    ClusterHostStatus::ConnectFailed,
                    "host has no active non-private SSH session (enable onDemandConnect to dial on demand)"
                        .into(),
                );
            }
        } else {
            return make_non_exec_result(
                &target,
                ClusterHostStatus::ConnectFailed,
                "target lacks both host_id and session_id".into(),
            );
        };

        let remaining_exec_timeout = host_deadline.saturating_duration_since(Instant::now());
        if remaining_exec_timeout.is_zero() {
            if let Some((temp_h, chain_guard)) = temp_handle_to_close {
                let _ = tokio::time::timeout(
                    Duration::from_millis(300),
                    temp_h.disconnect(
                        russh::Disconnect::ByApplication,
                        "cluster exec budget expired before command start",
                        "en",
                    ),
                )
                .await;
                drop(chain_guard);
            }
            return make_non_exec_result(
                &target,
                ClusterHostStatus::ConnectFailed,
                "per-host timeout exhausted during SSH connect before submitting command".into(),
            );
        }

        let exec_out = run_ssh_exec_command(
            &ssh_handle,
            &req.command,
            remaining_exec_timeout,
            req.max_bytes_per_host,
            req.strip_ansi,
            cancel_rx.clone(),
            submitted_flag,
        )
        .await;

        if let Some((temp_h, chain_guard)) = temp_handle_to_close {
            let _ = tokio::time::timeout(
                Duration::from_millis(300),
                temp_h.disconnect(
                    russh::Disconnect::ByApplication,
                    "cluster exec task finished",
                    "en",
                ),
            )
            .await;
            drop(chain_guard);
        }

        // Strict `Auto` PTY fallback guard (Rev.2.1 P1-2):
        // ONLY when `exec` was explicitly rejected BEFORE sending any command (`ExecRejectedBeforeSend`)
        // AND a pre-existing, non-private, confirmed-idle, non-alt-screen interactive shell exists!
        if req.exec_mode == ClusterExecMode::Auto
            && req.allow_pty_fallback
            && exec_out.status == ClusterHostStatus::ExecRejectedBeforeSend
        {
            // Server explicitly rejected `exec` BEFORE execution started -> reset submitted flag
            // so a pre-send panic during PTY fallback is not misclassified as OutcomeUnknown.
            submitted_flag.store(false, Ordering::Release);
            let fallback_sid = reused_session_id.clone().or_else(|| {
                target
                    .host_id
                    .as_deref()
                    .and_then(|hid| sessions.get_non_private_ssh_handle_for_host(hid))
                    .map(|(sid, _, _)| sid)
            });

            if let Some(sid) = fallback_sid
                && sessions.is_pty_idle_for_auto_fallback(&sid)
                && sessions.get_session(&sid).ok().is_some_and(|info| {
                    info.state == SessionState::Running && info.host_id == target.host_id
                })
            {
                let remaining_pty_timeout = host_deadline.saturating_duration_since(Instant::now());
                if remaining_pty_timeout.is_zero() {
                    return make_non_exec_result(
                        &target,
                        ClusterHostStatus::CancelledBeforeStart,
                        "per-host timeout exhausted before PTY fallback started".into(),
                    );
                }
                let lock = get_lock(&sid);
                let pty_out = run_pty_marker_command(
                    sessions,
                    lock,
                    &sid,
                    &req.command,
                    input_actor,
                    remaining_pty_timeout,
                    req.max_bytes_per_host,
                    req.strip_ansi,
                    cancel_rx,
                    submitted_flag,
                )
                .await;
                return to_host_result(&target, Some(sid), pty_out);
            }

            // Refuse blind fallback (protects bastion menus, vim/top, running cmds, half-typed input)
            let mut refused = exec_out;
            refused.error = Some(format!(
                "{}; automatic PTY fallback refused (no confirmed idle non-private interactive shell)",
                refused.error.unwrap_or_else(|| "SSH exec rejected".into())
            ));
            return to_host_result(&target, reused_session_id, refused);
        }

        to_host_result(&target, reused_session_id, exec_out)
    }
}

fn make_non_exec_result(
    target: &FrozenClusterTarget,
    status: ClusterHostStatus,
    error: String,
) -> (ClusterHostResult, String) {
    let hash = compute_pre_redaction_compare_hash(ClusterChannelUsed::None, None, None, "", &error);
    (
        ClusterHostResult {
            index: target.index,
            target_key: target.target_key.clone(),
            host_id: target.host_id.clone(),
            session_id: target.session_id.clone(),
            host_label: target.host_label.clone(),
            environment: target.environment,
            status,
            channel_used: ClusterChannelUsed::None,
            exit_code: None,
            exit_signal: None,
            stdout: String::new(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            truncated: false,
            parse_status: ClusterParseStatus::NotApplicable,
            duration_ms: 0,
            error: Some(error),
        },
        hash,
    )
}

fn to_host_result(
    target: &FrozenClusterTarget,
    session_id: Option<String>,
    out: SingleExecOutput,
) -> (ClusterHostResult, String) {
    (
        ClusterHostResult {
            index: target.index,
            target_key: target.target_key.clone(),
            host_id: target.host_id.clone(),
            session_id: session_id.or_else(|| target.session_id.clone()),
            host_label: target.host_label.clone(),
            environment: target.environment,
            status: out.status,
            channel_used: out.channel_used,
            exit_code: out.exit_code,
            exit_signal: out.exit_signal,
            stdout: out.stdout,
            stderr: out.stderr,
            stdout_truncated: out.stdout_truncated,
            stderr_truncated: out.stderr_truncated,
            truncated: out.truncated,
            parse_status: ClusterParseStatus::NotApplicable,
            duration_ms: out.duration_ms,
            error: out.error,
        },
        out.raw_compare_hash,
    )
}

fn clip_sample(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut cut = max_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = text[..cut].to_string();
    out.push('…');
    out
}

/// Summarize ordered cluster results using pre-redaction comparison hashes while rendering
/// strictly redacted display samples.
pub fn summarize_cluster_results(
    pairs: &[(ClusterHostResult, String)],
    strategy: ClusterStrategy,
    aborted_by_fail_fast: bool,
) -> (
    ClusterTaskSummary,
    Vec<ClusterOutputGroup>,
    Vec<String>,
    Vec<String>,
    Vec<String>,
) {
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut timed_out = 0usize;
    let mut truncated = 0usize;
    let mut unknown_outcome = 0usize;
    let mut missing_exit = 0usize;
    let mut cancelled = 0usize;
    let mut skipped = 0usize;
    let mut blocked_by_policy = 0usize;
    let mut connect_failed = 0usize;

    let mut truncated_hosts: BTreeSet<String> = BTreeSet::new();
    let mut unknown_hosts: BTreeSet<String> = BTreeSet::new();
    let mut failed_or_incomplete_outliers: BTreeSet<String> = BTreeSet::new();

    // Group ONLY executed hosts (exclude SkippedByFailFast / CancelledBeforeStart / ConnectFailed / BlockedByPolicy / NeedsManualAuth)
    // Key uses pre-redaction `raw_compare_hash` + channel + truncated + timed_out + exit_code!
    let mut group_index: HashMap<(Option<i32>, bool, bool, ClusterChannelUsed, String), usize> =
        HashMap::new();
    let mut groups: Vec<ClusterOutputGroup> = Vec::new();

    for (r, raw_hash) in pairs {
        if r.truncated {
            truncated += 1;
            truncated_hosts.insert(r.host_label.clone());
        }
        match r.status {
            ClusterHostStatus::Succeeded => succeeded += 1,
            ClusterHostStatus::Failed => {
                failed += 1;
                failed_or_incomplete_outliers.insert(r.host_label.clone());
            }
            ClusterHostStatus::TimedOut => {
                timed_out += 1;
                failed += 1;
                failed_or_incomplete_outliers.insert(r.host_label.clone());
            }
            ClusterHostStatus::OutcomeUnknown => {
                unknown_outcome += 1;
                unknown_hosts.insert(r.host_label.clone());
                failed_or_incomplete_outliers.insert(r.host_label.clone());
            }
            ClusterHostStatus::CancelledOutcomeUnknown => {
                cancelled += 1;
                unknown_outcome += 1;
                unknown_hosts.insert(r.host_label.clone());
                failed_or_incomplete_outliers.insert(r.host_label.clone());
            }
            ClusterHostStatus::CompletedMissingExit => {
                missing_exit += 1;
                failed_or_incomplete_outliers.insert(r.host_label.clone());
            }
            ClusterHostStatus::CancelledBeforeStart => {
                cancelled += 1;
            }
            ClusterHostStatus::SkippedByFailFast => {
                skipped += 1;
            }
            ClusterHostStatus::BlockedByPolicy => {
                blocked_by_policy += 1;
                failed_or_incomplete_outliers.insert(r.host_label.clone());
            }
            ClusterHostStatus::ConnectFailed
            | ClusterHostStatus::NeedsManualAuth
            | ClusterHostStatus::ExecRejectedBeforeSend => {
                connect_failed += 1;
                failed_or_incomplete_outliers.insert(r.host_label.clone());
            }
            ClusterHostStatus::Pending | ClusterHostStatus::Running => {
                unknown_outcome += 1;
                unknown_hosts.insert(r.host_label.clone());
                failed_or_incomplete_outliers.insert(r.host_label.clone());
            }
        }

        let include_in_output_groups = matches!(
            r.status,
            ClusterHostStatus::Succeeded
                | ClusterHostStatus::Failed
                | ClusterHostStatus::TimedOut
                | ClusterHostStatus::CompletedMissingExit
                | ClusterHostStatus::OutcomeUnknown
                | ClusterHostStatus::CancelledOutcomeUnknown
        );
        if include_in_output_groups {
            let is_to = r.status == ClusterHostStatus::TimedOut;
            let key = (
                r.exit_code,
                is_to,
                r.truncated,
                r.channel_used,
                raw_hash.clone(),
            );
            if let Some(&idx) = group_index.get(&key) {
                groups[idx].count += 1;
                groups[idx].hosts.push(r.host_label.clone());
            } else {
                let idx = groups.len();
                group_index.insert(key, idx);
                let sample_stdout = if r.stdout.is_empty() && r.stderr.is_empty() {
                    r.error
                        .as_deref()
                        .map(|e| format!("[error] {}", e.trim()))
                        .unwrap_or_default()
                } else {
                    r.stdout.trim().to_string()
                };
                groups.push(ClusterOutputGroup {
                    count: 1,
                    exit_code: r.exit_code,
                    timed_out: is_to,
                    truncated: r.truncated,
                    channel_used: r.channel_used,
                    hosts: vec![r.host_label.clone()],
                    sample_output: clip_sample(&sample_stdout, 2048),
                    sample_stderr: clip_sample(r.stderr.trim(), 1024),
                });
            }
        }
    }

    groups.sort_by(|a, b| {
        let a_ok = a.exit_code == Some(0) && !a.timed_out && !a.truncated;
        let b_ok = b.exit_code == Some(0) && !b.timed_out && !b.truncated;
        b.count
            .cmp(&a.count)
            .then_with(|| b_ok.cmp(&a_ok))
            .then_with(|| (b.exit_code == Some(0)).cmp(&(a.exit_code == Some(0))))
            .then_with(|| a.hosts.first().cmp(&b.hosts.first()))
    });

    let target_total = pairs.len();
    let all_complete = target_total > 0
        && timed_out == 0
        && truncated == 0
        && unknown_outcome == 0
        && missing_exit == 0
        && cancelled == 0
        && skipped == 0
        && blocked_by_policy == 0
        && connect_failed == 0;
    let all_succeeded = target_total > 0 && succeeded == target_total;
    let group_counts: Vec<usize> = groups.iter().map(|g| g.count).collect();
    let consensus = determine_consensus(&group_counts, all_complete, all_succeeded);
    let all_identical = all_complete && all_succeeded && groups.len() == 1;

    // Only treat minority groups as outliers when there is a strict majority (`MajorityWithOutliers`);
    // on an equal split (e.g. 2 vs 2 -> `Split`), do NOT arbitrarily label one half as outliers!
    if consensus == ClusterConsensus::MajorityWithOutliers && groups.len() > 1 {
        for g in groups.iter().skip(1) {
            for h in &g.hosts {
                failed_or_incomplete_outliers.insert(h.clone());
            }
        }
    }

    let summary = ClusterTaskSummary {
        target_total,
        succeeded,
        failed,
        timed_out,
        truncated,
        unknown_outcome,
        missing_exit,
        cancelled,
        skipped,
        blocked_by_policy,
        connect_failed,
        all_complete,
        all_identical,
        consensus,
        parse_status: ClusterParseStatus::FallbackRaw,
        strategy,
        aborted_by_fail_fast,
    };

    (
        summary,
        groups,
        failed_or_incomplete_outliers.into_iter().collect(),
        truncated_hosts.into_iter().collect(),
        unknown_hosts.into_iter().collect(),
    )
}
