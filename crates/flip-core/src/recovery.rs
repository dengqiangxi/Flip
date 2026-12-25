use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, broadcast};

use crate::error::{FlipError, FlipErrorPayload};
use crate::pf::{PfHealthOutcome, PortForwardManager};
use crate::session::{SessionKind, SessionManager, SessionState};
use crate::sftp::{SftpManager, SftpProbeOutcome, SftpReconnectResult};
use crate::ssh::client::{
    HandleProbeOutcome, PromptRequester, RECOVERY_NEEDS_MANUAL_AUTH,
    make_non_interactive_prompt_requester, probe_ssh_handle_alive,
};
use crate::store::{Store, new_uuid_v7, now_iso_utc};

/// Default per-handle probe timeout for zombie SSH / SFTP / PF detection (v0.3 M1).
pub const DEFAULT_RECOVERY_PROBE_TIMEOUT_MS: u64 = 4_000;
/// Default debounce window coalescing burst wake + online + wall-clock triggers.
pub const DEFAULT_RECOVERY_DEBOUNCE_MS: u64 = 2_000;
/// Default max wait for a single SSH session reconnect attempt during recovery.
pub const DEFAULT_SSH_RECONNECT_WAIT_SECS: u64 = 25;
/// Maximum number of hosts recovered concurrently across the fleet.
pub const MAX_CONCURRENT_HOST_RECOVERIES: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryTrigger {
    SystemWake,
    NetworkOnline,
    WallClockGap,
    ManualRetry,
    ManualAuthHost,
}

impl RecoveryTrigger {
    pub fn is_automatic(self) -> bool {
        matches!(
            self,
            RecoveryTrigger::SystemWake
                | RecoveryTrigger::NetworkOnline
                | RecoveryTrigger::WallClockGap
        )
    }

    pub fn is_interactive(self) -> bool {
        matches!(self, RecoveryTrigger::ManualAuthHost)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryStageStatus {
    Idle,
    Probing,
    Recovering,
    Healthy,
    Recovered,
    NeedsManualAuth,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRecoveryItem {
    pub group_key: String,
    pub host_id: Option<String>,
    pub label: String,
    pub ssh_status: RecoveryStageStatus,
    pub ssh_session_ids: Vec<String>,
    pub ssh_recovered_count: usize,
    pub ssh_failed_count: usize,
    pub sftp_status: RecoveryStageStatus,
    pub sftp_ids: Vec<String>,
    pub sftp_recovered_count: usize,
    pub sftp_cwd_fallback_count: usize,
    pub pf_status: RecoveryStageStatus,
    pub pf_rule_ids: Vec<String>,
    pub pf_recovered_count: usize,
    pub pf_failed_count: usize,
    pub overall: RecoveryStageStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sftp_reconnected: Vec<SftpReconnectResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryProgressEvent {
    pub run_id: String,
    pub trigger: RecoveryTrigger,
    pub in_progress: bool,
    pub had_actionable_work: bool,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    pub hosts: Vec<HostRecoveryItem>,
    pub total_hosts: usize,
    pub completed_hosts: usize,
    pub needs_manual_auth_count: usize,
    pub failed_count: usize,
}

#[derive(Debug, Clone)]
struct HostRecoveryPlan {
    group_key: String,
    host_id: Option<String>,
    label: String,
    ssh_session_ids: Vec<String>,
    sftp_ids: Vec<String>,
    pf_rule_ids: Vec<String>,
}

enum SshRecoveryError {
    NeedsManualAuth(String),
    Failed(String),
}

struct InFlightGuard {
    in_flight: Arc<Mutex<HashSet<String>>>,
    keys: Vec<String>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut guard = self.in_flight.lock().unwrap();
        for k in &self.keys {
            guard.remove(k);
        }
    }
}

/// Rust-side single-source-of-truth connection recovery orchestrator (v0.3 M1).
/// Coordinates:
/// - Sleep/wake gating + 2s burst debounce + per-host single-flight deduplication;
/// - Bounded cross-host concurrency (`Semaphore(4)`);
/// - Per-host strict 3-stage serial pipeline: `Stage 1 SSH -> Stage 2 SFTP -> Stage 3 PF`;
/// - Non-interactive recovery guard preventing concurrent password/2FA/host-key modal storms.
pub struct RecoveryOrchestrator {
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    sftp: Arc<SftpManager>,
    pf: Arc<PortForwardManager>,
    probe_timeout_ms: AtomicU64,
    debounce_ms: AtomicU64,
    ssh_wait_secs: AtomicU64,
    is_sleeping: AtomicBool,
    wake_epoch: AtomicU64,
    last_sleep_at_ms: AtomicU64,
    in_flight_hosts: Arc<Mutex<HashSet<String>>>,
    last_auto_trigger_at: Mutex<Option<Instant>>,
    latest_snapshot: Arc<Mutex<Option<RecoveryProgressEvent>>>,
    progress_tx: broadcast::Sender<RecoveryProgressEvent>,
    sftp_reconnected_tx: broadcast::Sender<SftpReconnectResult>,
    /// Counter of executed host recovery pipelines (exposed for deterministic single-flight tests).
    runs_executed: AtomicU64,
}

impl RecoveryOrchestrator {
    pub fn new(
        store: Arc<Store>,
        sessions: Arc<SessionManager>,
        sftp: Arc<SftpManager>,
        pf: Arc<PortForwardManager>,
    ) -> Self {
        let (progress_tx, _) = broadcast::channel(128);
        let (sftp_reconnected_tx, _) = broadcast::channel(64);
        Self {
            store,
            sessions,
            sftp,
            pf,
            probe_timeout_ms: AtomicU64::new(DEFAULT_RECOVERY_PROBE_TIMEOUT_MS),
            debounce_ms: AtomicU64::new(DEFAULT_RECOVERY_DEBOUNCE_MS),
            ssh_wait_secs: AtomicU64::new(DEFAULT_SSH_RECONNECT_WAIT_SECS),
            is_sleeping: AtomicBool::new(false),
            wake_epoch: AtomicU64::new(0),
            last_sleep_at_ms: AtomicU64::new(0),
            in_flight_hosts: Arc::new(Mutex::new(HashSet::new())),
            last_auto_trigger_at: Mutex::new(None),
            latest_snapshot: Arc::new(Mutex::new(None)),
            progress_tx,
            sftp_reconnected_tx,
            runs_executed: AtomicU64::new(0),
        }
    }

    pub fn set_probe_timeout(&self, timeout: Duration) {
        self.probe_timeout_ms
            .store(timeout.as_millis().max(50) as u64, Ordering::Release);
    }

    pub fn set_debounce_window(&self, window: Duration) {
        self.debounce_ms
            .store(window.as_millis() as u64, Ordering::Release);
    }

    pub fn set_ssh_reconnect_wait(&self, wait: Duration) {
        self.ssh_wait_secs
            .store(wait.as_secs().max(1), Ordering::Release);
    }

    pub fn subscribe_progress(&self) -> broadcast::Receiver<RecoveryProgressEvent> {
        self.progress_tx.subscribe()
    }

    pub fn subscribe_sftp_reconnected(&self) -> broadcast::Receiver<SftpReconnectResult> {
        self.sftp_reconnected_tx.subscribe()
    }

    pub fn latest_status(&self) -> Option<RecoveryProgressEvent> {
        self.latest_snapshot.lock().unwrap().clone()
    }

    pub fn clear_status(&self) {
        *self.latest_snapshot.lock().unwrap() = None;
    }

    pub fn runs_executed_count(&self) -> u64 {
        self.runs_executed.load(Ordering::Acquire)
    }

    /// Invoked on macOS `NSWorkspaceWillSleepNotification` to suppress spurious triggers while going to sleep.
    pub fn on_system_will_sleep(&self) {
        self.wake_epoch.fetch_add(1, Ordering::AcqRel);
        self.is_sleeping.store(true, Ordering::Release);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.last_sleep_at_ms.store(now_ms, Ordering::Release);
    }

    /// Invoked on macOS `NSWorkspaceDidWakeNotification` to clear the sleeping flag before delayed recovery.
    /// Returns the new monotonic `wake_epoch` so delayed wake tasks can verify the machine did not re-enter sleep.
    pub fn on_system_did_wake(&self) -> u64 {
        self.is_sleeping.store(false, Ordering::Release);
        self.wake_epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn current_wake_epoch(&self) -> u64 {
        self.wake_epoch.load(Ordering::Acquire)
    }

    pub fn is_sleeping(&self) -> bool {
        self.is_sleeping.load(Ordering::Acquire)
    }

    /// Trigger a full recovery sweep across all eligible hosts (or a single `target_group_key`).
    /// Runs asynchronously and returns the final `RecoveryProgressEvent`.
    pub async fn run_recovery(
        &self,
        trigger: RecoveryTrigger,
        target_group_key: Option<&str>,
    ) -> RecoveryProgressEvent {
        // Ignore all automatic triggers (including delayed SystemWake tasks) while macOS is sleeping.
        if trigger.is_automatic() && self.is_sleeping.load(Ordering::Acquire) {
            return self.empty_event(trigger);
        }

        // 2s burst debounce for automatic triggers (SystemWake + online + wall-clock gap).
        if trigger.is_automatic() && target_group_key.is_none() {
            let window = Duration::from_millis(self.debounce_ms.load(Ordering::Acquire));
            let now = Instant::now();
            let mut last = self.last_auto_trigger_at.lock().unwrap();
            if let Some(prev) = *last
                && now.duration_since(prev) < window
            {
                drop(last);
                if let Some(snap) = self.latest_status() {
                    return snap;
                }
                return self.empty_event(trigger);
            }
            *last = Some(now);
        }

        let include_manual_failed = matches!(
            trigger,
            RecoveryTrigger::ManualRetry | RecoveryTrigger::ManualAuthHost
        );
        let all_plans = self.collect_plans(
            include_manual_failed,
            trigger == RecoveryTrigger::ManualAuthHost,
            target_group_key,
        );

        // Single-flight admission per group_key
        let mut admitted: Vec<HostRecoveryPlan> = Vec::new();
        let mut acquired_keys: Vec<String> = Vec::new();
        {
            let mut inflight = self.in_flight_hosts.lock().unwrap();
            for plan in all_plans {
                if inflight.insert(plan.group_key.clone()) {
                    acquired_keys.push(plan.group_key.clone());
                    admitted.push(plan);
                }
            }
        }

        if admitted.is_empty() {
            if let Some(snap) = self.latest_status()
                && snap.in_progress
            {
                return snap;
            }
            return self.empty_event(trigger);
        }

        let _guard = InFlightGuard {
            in_flight: Arc::clone(&self.in_flight_hosts),
            keys: acquired_keys,
        };
        self.runs_executed.fetch_add(1, Ordering::AcqRel);

        let run_id = new_uuid_v7();
        let started_at = now_iso_utc();

        // When targeting a single host (e.g. clicking "Auth & Reconnect" on Host A while Host B
        // still needs auth or failed), preserve sibling hosts from the previous snapshot so they
        // do not disappear from RecoveryStatusBar (CR-P2-01).
        let preserved_siblings: Vec<HostRecoveryItem> = if target_group_key.is_some() {
            let admitted_keys: HashSet<&str> =
                admitted.iter().map(|p| p.group_key.as_str()).collect();
            self.latest_status()
                .map(|prev| {
                    prev.hosts
                        .into_iter()
                        .filter(|h| !admitted_keys.contains(h.group_key.as_str()))
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let mut initial_items: Vec<HostRecoveryItem> = admitted
            .iter()
            .map(|p| HostRecoveryItem {
                group_key: p.group_key.clone(),
                host_id: p.host_id.clone(),
                label: p.label.clone(),
                ssh_status: if p.ssh_session_ids.is_empty() {
                    RecoveryStageStatus::Idle
                } else {
                    RecoveryStageStatus::Probing
                },
                ssh_session_ids: p.ssh_session_ids.clone(),
                ssh_recovered_count: 0,
                ssh_failed_count: 0,
                sftp_status: if p.sftp_ids.is_empty() {
                    RecoveryStageStatus::Idle
                } else {
                    RecoveryStageStatus::Probing
                },
                sftp_ids: p.sftp_ids.clone(),
                sftp_recovered_count: 0,
                sftp_cwd_fallback_count: 0,
                pf_status: if p.pf_rule_ids.is_empty() {
                    RecoveryStageStatus::Idle
                } else {
                    RecoveryStageStatus::Probing
                },
                pf_rule_ids: p.pf_rule_ids.clone(),
                pf_recovered_count: 0,
                pf_failed_count: 0,
                overall: RecoveryStageStatus::Probing,
                error: None,
                sftp_reconnected: Vec::new(),
            })
            .collect();
        initial_items.extend(preserved_siblings);
        let total_hosts = initial_items.len();

        let shared_items = Arc::new(Mutex::new(initial_items));
        let emit_progress = |in_progress: bool, finished_at: Option<String>| {
            let items = shared_items.lock().unwrap().clone();
            let ev = build_progress_event(
                run_id.clone(),
                trigger,
                in_progress,
                started_at.clone(),
                finished_at,
                items,
                total_hosts,
            );
            *self.latest_snapshot.lock().unwrap() = Some(ev.clone());
            let _ = self.progress_tx.send(ev.clone());
            ev
        };

        // Emit initial progress snapshot (if manual trigger, immediately visible; for automatic
        // triggers, `had_actionable_work` starts false until a probe finds a zombie/failed item).
        emit_progress(true, None);

        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HOST_RECOVERIES));
        let probe_timeout = Duration::from_millis(self.probe_timeout_ms.load(Ordering::Acquire));
        let ssh_wait = Duration::from_secs(self.ssh_wait_secs.load(Ordering::Acquire));
        let interactive = trigger.is_interactive();

        let mut handles = Vec::with_capacity(admitted.len());
        for (idx, plan) in admitted.into_iter().enumerate() {
            let permit = Arc::clone(&sem).acquire_owned().await.unwrap();
            let store = Arc::clone(&self.store);
            let sessions = Arc::clone(&self.sessions);
            let sftp = Arc::clone(&self.sftp);
            let pf = Arc::clone(&self.pf);
            let sftp_tx = self.sftp_reconnected_tx.clone();
            let updater = HostProgressUpdater {
                idx,
                run_id: run_id.clone(),
                trigger,
                started_at: started_at.clone(),
                total_hosts,
                items_ref: Arc::clone(&shared_items),
                snap_ref: Arc::clone(&self.latest_snapshot),
                prog_tx: self.progress_tx.clone(),
            };

            handles.push(tokio::spawn(async move {
                let _permit = permit;
                run_single_host_pipeline(
                    &plan,
                    &store,
                    &sessions,
                    &sftp,
                    &pf,
                    probe_timeout,
                    ssh_wait,
                    interactive,
                    &sftp_tx,
                    &updater,
                )
                .await;
            }));
        }

        for h in handles {
            let _ = h.await;
        }

        emit_progress(false, Some(now_iso_utc()))
    }

    fn empty_event(&self, trigger: RecoveryTrigger) -> RecoveryProgressEvent {
        let now = now_iso_utc();
        RecoveryProgressEvent {
            run_id: new_uuid_v7(),
            trigger,
            in_progress: false,
            had_actionable_work: false,
            started_at: now.clone(),
            finished_at: Some(now),
            hosts: Vec::new(),
            total_hosts: 0,
            completed_hosts: 0,
            needs_manual_auth_count: 0,
            failed_count: 0,
        }
    }

    fn collect_plans(
        &self,
        include_manual_failed: bool,
        include_targeted_exited: bool,
        target_group_key: Option<&str>,
    ) -> Vec<HostRecoveryPlan> {
        let mut by_key: BTreeMap<String, HostRecoveryPlan> = BTreeMap::new();
        let host_labels: BTreeMap<String, String> = self
            .store
            .list_hosts()
            .unwrap_or_default()
            .into_iter()
            .map(|h| (h.id, h.label))
            .collect();

        // 1. Eligible SSH sessions
        //    - Running: always probed for half-open zombie state
        //    - Failed: eligible when auto_reconnect=true (or on explicit manual retry/auth)
        //    - Exited (clean remote shell `exit`): NEVER auto-reconnected on wake/online (CR-P2-02)
        //    - Closed: NEVER recovered
        for s in self.sessions.list_sessions() {
            if s.kind != SessionKind::Ssh || s.state == SessionState::Closed {
                continue;
            }
            // v0.6.0 CR P1-05: Never automatically recover a tmux-attached session unless it
            // carries a frozen Strong identity (`server_pid` + `server_start_time` + `$id` +
            // `session_created`). Legacy tmux (< 2.1) and AttachOrCreate sessions whose identity
            // was not yet frozen require manual re-selection from the tmux drawer.
            if let Some(ref tb) = s.tmux_binding {
                let has_strong_identity = tb.identity.as_ref().is_some_and(|id| {
                    id.identity_strength == crate::tmux::TmuxIdentityStrength::Strong
                });
                if !has_strong_identity {
                    continue;
                }
            }
            let eligible = match s.state {
                SessionState::Running => true,
                SessionState::Failed => s.auto_reconnect || include_manual_failed,
                SessionState::Exited => include_targeted_exited && target_group_key.is_some(),
                SessionState::Starting => include_manual_failed,
                SessionState::Closed => false,
            };
            if !eligible {
                continue;
            }
            let (group_key, label) = match &s.host_id {
                Some(hid) => (
                    hid.clone(),
                    host_labels
                        .get(hid)
                        .cloned()
                        .unwrap_or_else(|| s.title.clone()),
                ),
                None => (format!("qc-ssh:{}", s.session_id), s.title.clone()),
            };
            let entry = by_key
                .entry(group_key.clone())
                .or_insert_with(|| HostRecoveryPlan {
                    group_key,
                    host_id: s.host_id.clone(),
                    label,
                    ssh_session_ids: Vec::new(),
                    sftp_ids: Vec::new(),
                    pf_rule_ids: Vec::new(),
                });
            entry.ssh_session_ids.push(s.session_id);
        }

        // 2. Active SFTP sessions
        for sftp_info in self.sftp.list_sessions() {
            let (group_key, label) = match &sftp_info.host_id {
                Some(hid) => (
                    hid.clone(),
                    host_labels
                        .get(hid)
                        .cloned()
                        .unwrap_or_else(|| sftp_info.label.clone()),
                ),
                None => (
                    format!("qc-sftp:{}", sftp_info.sftp_id),
                    sftp_info.label.clone(),
                ),
            };
            let entry = by_key
                .entry(group_key.clone())
                .or_insert_with(|| HostRecoveryPlan {
                    group_key,
                    host_id: sftp_info.host_id.clone(),
                    label,
                    ssh_session_ids: Vec::new(),
                    sftp_ids: Vec::new(),
                    pf_rule_ids: Vec::new(),
                });
            entry.sftp_ids.push(sftp_info.sftp_id);
        }

        // 3. Running or suspended Port Forward rules
        let all_rules = self.store.list_port_forward_rules().unwrap_or_default();
        for st in self.pf.list_states() {
            let hid = st.host_id.clone();
            let label = host_labels
                .get(&hid)
                .cloned()
                .unwrap_or_else(|| hid.clone());
            let entry = by_key
                .entry(hid.clone())
                .or_insert_with(|| HostRecoveryPlan {
                    group_key: hid.clone(),
                    host_id: Some(hid),
                    label,
                    ssh_session_ids: Vec::new(),
                    sftp_ids: Vec::new(),
                    pf_rule_ids: Vec::new(),
                });
            if !entry.pf_rule_ids.contains(&st.rule_id) {
                entry.pf_rule_ids.push(st.rule_id);
            }
        }

        for hid in self.pf.suspended_host_ids() {
            let suspended_ids = self.pf.suspended_rule_ids_for_host(&hid);
            if suspended_ids.is_empty() {
                continue;
            }
            let label = host_labels
                .get(&hid)
                .cloned()
                .unwrap_or_else(|| hid.clone());
            let entry = by_key
                .entry(hid.clone())
                .or_insert_with(|| HostRecoveryPlan {
                    group_key: hid.clone(),
                    host_id: Some(hid),
                    label,
                    ssh_session_ids: Vec::new(),
                    sftp_ids: Vec::new(),
                    pf_rule_ids: Vec::new(),
                });
            for rid in suspended_ids {
                if !entry.pf_rule_ids.contains(&rid) {
                    entry.pf_rule_ids.push(rid);
                }
            }
        }

        // Attach enabled `auto_start` rules for hosts already participating in recovery (respecting user_stopped)
        for plan in by_key.values_mut() {
            if let Some(ref hid) = plan.host_id {
                for r in &all_rules {
                    if r.host_id == *hid
                        && r.enabled
                        && r.auto_start
                        && !self.pf.is_user_stopped(&r.id)
                        && !plan.pf_rule_ids.contains(&r.id)
                    {
                        plan.pf_rule_ids.push(r.id.clone());
                    }
                }
            }
        }

        if let Some(target_key) = target_group_key {
            by_key.retain(|k, _| k == target_key);
        }

        by_key.into_values().collect()
    }
}

struct HostProgressUpdater {
    idx: usize,
    run_id: String,
    trigger: RecoveryTrigger,
    started_at: String,
    total_hosts: usize,
    items_ref: Arc<Mutex<Vec<HostRecoveryItem>>>,
    snap_ref: Arc<Mutex<Option<RecoveryProgressEvent>>>,
    prog_tx: broadcast::Sender<RecoveryProgressEvent>,
}

impl HostProgressUpdater {
    fn update(&self, f: impl FnOnce(&mut HostRecoveryItem)) {
        let snapshot_items = {
            let mut guard = self.items_ref.lock().unwrap();
            if let Some(slot) = guard.get_mut(self.idx) {
                f(slot);
            }
            guard.clone()
        };
        let ev = build_progress_event(
            self.run_id.clone(),
            self.trigger,
            true,
            self.started_at.clone(),
            None,
            snapshot_items,
            self.total_hosts,
        );
        *self.snap_ref.lock().unwrap() = Some(ev.clone());
        let _ = self.prog_tx.send(ev);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_single_host_pipeline(
    plan: &HostRecoveryPlan,
    store: &Arc<Store>,
    sessions: &Arc<SessionManager>,
    sftp: &Arc<SftpManager>,
    pf: &Arc<PortForwardManager>,
    probe_timeout: Duration,
    ssh_wait: Duration,
    interactive: bool,
    sftp_tx: &broadcast::Sender<SftpReconnectResult>,
    updater: &HostProgressUpdater,
) {
    let mut ssh_status = if plan.ssh_session_ids.is_empty() {
        RecoveryStageStatus::Idle
    } else {
        RecoveryStageStatus::Healthy
    };
    let mut ssh_recovered = 0usize;
    let mut ssh_failed = 0usize;
    let mut first_error: Option<String> = None;
    let mut needs_manual_auth = false;

    // -----------------------------------------------------------------
    // Stage 1: SSH Sessions (deduplicated concurrent handle probe + pooled reconnect)
    // -----------------------------------------------------------------
    // 1a. Deduplicate active SSH handles by Arc pointer so N multiplexed sessions sharing one
    //     transport only perform 1 keepalive probe instead of N serial probes!
    let mut sessions_needing_reconnect: Vec<String> = Vec::new();
    let mut handle_probe_groups: Vec<(
        Arc<russh::client::Handle<crate::ssh::client::FlipSshHandler>>,
        Vec<String>,
    )> = Vec::new();

    for sid in &plan.ssh_session_ids {
        let Ok(info) = sessions.get_session(sid) else {
            continue;
        };
        if info.state == SessionState::Closed {
            continue;
        }
        match info.state {
            SessionState::Running => {
                if let Some(handle) = sessions.get_ssh_handle(sid) {
                    if let Some((_, group)) = handle_probe_groups
                        .iter_mut()
                        .find(|(h, _)| Arc::ptr_eq(h, &handle))
                    {
                        group.push(sid.clone());
                    } else {
                        handle_probe_groups.push((handle, vec![sid.clone()]));
                    }
                } else {
                    sessions_needing_reconnect.push(sid.clone());
                }
            }
            SessionState::Failed | SessionState::Exited => {
                sessions_needing_reconnect.push(sid.clone());
            }
            SessionState::Starting if interactive => {
                sessions_needing_reconnect.push(sid.clone());
            }
            SessionState::Starting | SessionState::Closed => {}
        }
    }

    // Probe distinct handles concurrently.
    let mut probe_set = tokio::task::JoinSet::new();
    for (handle, sids) in handle_probe_groups {
        probe_set.spawn(async move {
            let outcome = probe_ssh_handle_alive(&handle, probe_timeout).await;
            (handle, sids, outcome)
        });
    }
    while let Some(joined) = probe_set.join_next().await {
        let Ok((handle, sids, outcome)) = joined else {
            continue;
        };
        match outcome {
            HandleProbeOutcome::Alive => {}
            HandleProbeOutcome::ZombieTimeout => {
                sessions.transport_pool().evict_handle(&handle);
                for sid in sids {
                    let _ = sessions.force_disconnect_zombie_session(
                        &sid,
                        "SSH keepalive ping timed out after wake/network change",
                    );
                    sessions_needing_reconnect.push(sid);
                }
            }
            HandleProbeOutcome::Dead(reason) => {
                sessions.transport_pool().evict_handle(&handle);
                for sid in sids {
                    let _ = sessions.force_disconnect_zombie_session(&sid, &reason);
                    sessions_needing_reconnect.push(sid);
                }
            }
        }
    }

    // 1b. Reconnect first session to warm the pooled transport (and detect NeedsManualAuth once
    //     without causing modal storms), then reconnect remaining sessions concurrently over the
    //     warmed pool!
    if let Some((first_sid, rest_sids)) = sessions_needing_reconnect.split_first() {
        updater.update(|it| {
            it.ssh_status = RecoveryStageStatus::Recovering;
            it.overall = RecoveryStageStatus::Recovering;
        });

        match reconnect_and_await_ssh(
            Arc::clone(store),
            sessions,
            first_sid,
            !interactive,
            ssh_wait,
        )
        .await
        {
            Ok(()) => {
                ssh_recovered += 1;
                if !rest_sids.is_empty() {
                    let mut rest_set = tokio::task::JoinSet::new();
                    for sid in rest_sids {
                        let st = Arc::clone(store);
                        let sess = Arc::clone(sessions);
                        let sid_owned = sid.clone();
                        rest_set.spawn(async move {
                            reconnect_and_await_ssh(st, &sess, &sid_owned, !interactive, ssh_wait)
                                .await
                        });
                    }
                    while let Some(joined) = rest_set.join_next().await {
                        let Ok(res) = joined else { continue };
                        match res {
                            Ok(()) => ssh_recovered += 1,
                            Err(SshRecoveryError::NeedsManualAuth(msg)) => {
                                needs_manual_auth = true;
                                ssh_failed += 1;
                                if first_error.is_none() {
                                    first_error = Some(msg);
                                }
                            }
                            Err(SshRecoveryError::Failed(msg)) => {
                                ssh_failed += 1;
                                if first_error.is_none() {
                                    first_error = Some(msg);
                                }
                            }
                        }
                    }
                }
            }
            Err(SshRecoveryError::NeedsManualAuth(msg)) => {
                needs_manual_auth = true;
                ssh_failed += 1;
                if first_error.is_none() {
                    first_error = Some(msg);
                }
            }
            Err(SshRecoveryError::Failed(msg)) => {
                ssh_failed += 1;
                if first_error.is_none() {
                    first_error = Some(msg);
                }
                for sid in rest_sids {
                    match reconnect_and_await_ssh(
                        Arc::clone(store),
                        sessions,
                        sid,
                        !interactive,
                        ssh_wait,
                    )
                    .await
                    {
                        Ok(()) => ssh_recovered += 1,
                        Err(SshRecoveryError::NeedsManualAuth(m)) => {
                            needs_manual_auth = true;
                            ssh_failed += 1;
                            if first_error.is_none() {
                                first_error = Some(m);
                            }
                            break;
                        }
                        Err(SshRecoveryError::Failed(m)) => {
                            ssh_failed += 1;
                            if first_error.is_none() {
                                first_error = Some(m);
                            }
                        }
                    }
                }
            }
        }
    }

    if needs_manual_auth {
        ssh_status = RecoveryStageStatus::NeedsManualAuth;
    } else if !plan.ssh_session_ids.is_empty() {
        if ssh_failed > 0 && ssh_recovered == 0 && ssh_failed == plan.ssh_session_ids.len() {
            ssh_status = RecoveryStageStatus::Failed;
        } else if ssh_recovered > 0 {
            ssh_status = if ssh_failed > 0 {
                RecoveryStageStatus::Failed
            } else {
                RecoveryStageStatus::Recovered
            };
        } else {
            ssh_status = RecoveryStageStatus::Healthy;
        }
    }

    let ssh_completely_blocked = needs_manual_auth
        || (!plan.ssh_session_ids.is_empty() && ssh_failed == plan.ssh_session_ids.len());

    updater.update(|it| {
        it.ssh_status = ssh_status;
        it.ssh_recovered_count = ssh_recovered;
        it.ssh_failed_count = ssh_failed;
        if first_error.is_some() {
            it.error = first_error.clone();
        }
        if ssh_completely_blocked {
            if !it.sftp_ids.is_empty() {
                it.sftp_status = RecoveryStageStatus::Skipped;
            }
            if !it.pf_rule_ids.is_empty() {
                it.pf_status = RecoveryStageStatus::Skipped;
            }
            it.overall = if needs_manual_auth {
                RecoveryStageStatus::NeedsManualAuth
            } else {
                RecoveryStageStatus::Failed
            };
        }
    });

    if ssh_completely_blocked {
        return;
    }

    // -----------------------------------------------------------------
    // Stage 2: SFTP Sessions (probe cwd, reconnect in-place keeping sftp_id & restoring cwd)
    // -----------------------------------------------------------------
    let mut sftp_status = if plan.sftp_ids.is_empty() {
        RecoveryStageStatus::Idle
    } else {
        RecoveryStageStatus::Healthy
    };
    let mut sftp_recovered = 0usize;
    let mut sftp_failed = 0usize;
    let mut sftp_cwd_fallback = 0usize;
    let mut sftp_reconnected_list: Vec<SftpReconnectResult> = Vec::new();

    for sftp_id in &plan.sftp_ids {
        match sftp.probe_session(sftp_id, probe_timeout).await {
            SftpProbeOutcome::Alive => continue,
            SftpProbeOutcome::Timeout | SftpProbeOutcome::Dead(_) => {}
        }

        updater.update(|it| {
            it.sftp_status = RecoveryStageStatus::Recovering;
            it.overall = RecoveryStageStatus::Recovering;
        });

        let reuse_handle = plan
            .host_id
            .as_deref()
            .and_then(|hid| sessions.get_ssh_handle_for_host(hid));
        let prompt_req: PromptRequester = if interactive {
            sessions.make_prompt_requester(format!("sftp-recover-{sftp_id}"))
        } else {
            make_non_interactive_prompt_requester()
        };

        match sftp
            .reconnect_sftp_in_place(sftp_id, Arc::clone(store), reuse_handle, prompt_req)
            .await
        {
            Ok(res) => {
                sftp_recovered += 1;
                if res.cwd_fallback {
                    sftp_cwd_fallback += 1;
                }
                let _ = sftp_tx.send(res.clone());
                sftp_reconnected_list.push(res);
            }
            Err(e) => {
                if is_manual_auth_flip_error(&e) {
                    needs_manual_auth = true;
                    sftp_status = RecoveryStageStatus::NeedsManualAuth;
                    if first_error.is_none() {
                        first_error = Some(e.to_string());
                    }
                    break;
                }
                sftp_failed += 1;
                if first_error.is_none() {
                    first_error = Some(e.to_string());
                }
            }
        }
    }

    if !needs_manual_auth && !plan.sftp_ids.is_empty() {
        sftp_status = if sftp_failed > 0 {
            RecoveryStageStatus::Failed
        } else if sftp_recovered > 0 {
            RecoveryStageStatus::Recovered
        } else {
            RecoveryStageStatus::Healthy
        };
    }

    updater.update(|it| {
        it.sftp_status = sftp_status;
        it.sftp_recovered_count = sftp_recovered;
        it.sftp_cwd_fallback_count = sftp_cwd_fallback;
        it.sftp_reconnected = sftp_reconnected_list.clone();
        if first_error.is_some() {
            it.error = first_error.clone();
        }
        if needs_manual_auth {
            if !it.pf_rule_ids.is_empty() {
                it.pf_status = RecoveryStageStatus::Skipped;
            }
            it.overall = RecoveryStageStatus::NeedsManualAuth;
        }
    });

    if needs_manual_auth {
        return;
    }

    // -----------------------------------------------------------------
    // Stage 3: Port Forwarding Rules (probe active rules, restart suspended & auto_start rules)
    // -----------------------------------------------------------------
    let mut pf_status = if plan.pf_rule_ids.is_empty() {
        RecoveryStageStatus::Idle
    } else {
        RecoveryStageStatus::Healthy
    };
    let mut pf_recovered = 0usize;
    let mut pf_failed = 0usize;

    if !plan.pf_rule_ids.is_empty() {
        let store_rules: BTreeMap<String, _> = store
            .list_port_forward_rules()
            .unwrap_or_default()
            .into_iter()
            .map(|r| (r.id.clone(), r))
            .collect();

        for rid in &plan.pf_rule_ids {
            if pf.is_user_stopped(rid) {
                continue;
            }
            let needs_restart = match pf.probe_rule_health(rid, probe_timeout).await {
                PfHealthOutcome::Alive => false,
                PfHealthOutcome::NotRunning => true,
                PfHealthOutcome::TaskFinished
                | PfHealthOutcome::ZombieTimeout
                | PfHealthOutcome::Dead(_) => {
                    let _ = pf
                        .suspend_rule(rid, "Port forward unhealthy after wake/network change")
                        .await;
                    true
                }
            };
            if !needs_restart {
                continue;
            }

            let Some(rule) = store_rules.get(rid).cloned() else {
                continue;
            };
            if !rule.enabled {
                continue;
            }

            updater.update(|it| {
                it.pf_status = RecoveryStageStatus::Recovering;
                it.overall = RecoveryStageStatus::Recovering;
            });

            let socks5_auth = pf.take_suspended_socks5_auth(rid);
            let prompt_req: PromptRequester = if interactive {
                sessions.make_prompt_requester(format!("pf-recover-{rid}"))
            } else {
                make_non_interactive_prompt_requester()
            };

            match pf
                .start_rule(Arc::clone(store), rule, None, socks5_auth, prompt_req)
                .await
            {
                Ok(_) => {
                    pf_recovered += 1;
                }
                Err(e) => {
                    if is_manual_auth_flip_error(&e) {
                        needs_manual_auth = true;
                        pf_status = RecoveryStageStatus::NeedsManualAuth;
                        if first_error.is_none() {
                            first_error = Some(e.to_string());
                        }
                        break;
                    }
                    pf_failed += 1;
                    if first_error.is_none() {
                        first_error = Some(e.to_string());
                    }
                }
            }
        }

        if !needs_manual_auth {
            pf_status = if pf_failed > 0 {
                RecoveryStageStatus::Failed
            } else if pf_recovered > 0 {
                RecoveryStageStatus::Recovered
            } else {
                RecoveryStageStatus::Healthy
            };
        }
    }

    let overall = compute_overall_status(ssh_status, sftp_status, pf_status);
    updater.update(|it| {
        it.pf_status = pf_status;
        it.pf_recovered_count = pf_recovered;
        it.pf_failed_count = pf_failed;
        it.overall = overall;
        if first_error.is_some() {
            it.error = first_error.clone();
        }
    });
}

async fn reconnect_and_await_ssh(
    store: Arc<Store>,
    sessions: &Arc<SessionManager>,
    session_id: &str,
    non_interactive: bool,
    wait_timeout: Duration,
) -> Result<(), SshRecoveryError> {
    let mut rx = sessions.subscribe_events();
    if let Err(e) = sessions.reconnect_ssh_session_with_options(store, session_id, non_interactive)
    {
        return Err(classify_flip_error(&e));
    }

    let deadline = tokio::time::Instant::now() + wait_timeout;
    loop {
        if let Ok(cur) = sessions.get_session(session_id) {
            match cur.state {
                SessionState::Running => return Ok(()),
                SessionState::Failed | SessionState::Exited | SessionState::Closed => {
                    return Err(classify_session_error(
                        cur.error.as_deref(),
                        cur.error_payload.as_ref(),
                    ));
                }
                SessionState::Starting => {}
            }
        }

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(SshRecoveryError::Failed(format!(
                "SSH reconnect timed out after {}s",
                wait_timeout.as_secs()
            )));
        }

        match tokio::time::timeout(remaining.min(Duration::from_millis(500)), rx.recv()).await {
            Ok(Ok(ev)) => {
                if ev.session_id != session_id {
                    continue;
                }
                match ev.state {
                    SessionState::Running => return Ok(()),
                    SessionState::Failed | SessionState::Exited | SessionState::Closed => {
                        return Err(classify_session_error(
                            ev.error.as_deref(),
                            ev.error_payload.as_ref(),
                        ));
                    }
                    SessionState::Starting => {}
                }
            }
            Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
            Ok(Err(broadcast::error::RecvError::Closed)) => {
                return Err(SshRecoveryError::Failed(
                    "session event channel closed".into(),
                ));
            }
            Err(_) => continue,
        }
    }
}

fn is_manual_auth_flip_error(err: &FlipError) -> bool {
    let s = err.to_string();
    s.contains(RECOVERY_NEEDS_MANUAL_AUTH)
        || matches!(
            err,
            FlipError::VaultLocked(_)
                | FlipError::SshAuthFailed { .. }
                | FlipError::SshAuthMethodsExhausted(_)
                | FlipError::HostKeyMismatch(_)
                | FlipError::HostKeyRevoked(_)
                | FlipError::HostKeyRejected(_)
        )
}

fn classify_flip_error(err: &FlipError) -> SshRecoveryError {
    if is_manual_auth_flip_error(err) {
        SshRecoveryError::NeedsManualAuth(err.to_string())
    } else {
        SshRecoveryError::Failed(err.to_string())
    }
}

fn classify_session_error(
    error: Option<&str>,
    payload: Option<&FlipErrorPayload>,
) -> SshRecoveryError {
    let msg = error
        .map(str::to_string)
        .or_else(|| payload.map(|p| p.detail.clone()))
        .unwrap_or_else(|| "SSH reconnect failed".into());
    let code = payload.map(|p| p.code.as_str()).unwrap_or("");
    let is_auth = msg.contains(RECOVERY_NEEDS_MANUAL_AUTH)
        || matches!(
            code,
            "VAULT_LOCKED"
                | "AUTH_FAILED"
                | "AUTH_METHODS_EXHAUSTED"
                | "HOST_KEY_MISMATCH"
                | "HOST_KEY_REVOKED"
                | "HOST_KEY_REJECTED"
        );
    if is_auth {
        SshRecoveryError::NeedsManualAuth(msg)
    } else {
        SshRecoveryError::Failed(msg)
    }
}

fn compute_overall_status(
    ssh: RecoveryStageStatus,
    sftp: RecoveryStageStatus,
    pf: RecoveryStageStatus,
) -> RecoveryStageStatus {
    let stages = [ssh, sftp, pf];
    if stages.contains(&RecoveryStageStatus::NeedsManualAuth) {
        RecoveryStageStatus::NeedsManualAuth
    } else if stages.contains(&RecoveryStageStatus::Failed) {
        RecoveryStageStatus::Failed
    } else if stages.contains(&RecoveryStageStatus::Recovering) {
        RecoveryStageStatus::Recovering
    } else if stages.contains(&RecoveryStageStatus::Recovered) {
        RecoveryStageStatus::Recovered
    } else if stages.contains(&RecoveryStageStatus::Probing) {
        RecoveryStageStatus::Probing
    } else {
        RecoveryStageStatus::Healthy
    }
}

fn is_terminal_status(s: RecoveryStageStatus) -> bool {
    matches!(
        s,
        RecoveryStageStatus::Healthy
            | RecoveryStageStatus::Recovered
            | RecoveryStageStatus::NeedsManualAuth
            | RecoveryStageStatus::Failed
            | RecoveryStageStatus::Skipped
    )
}

fn build_progress_event(
    run_id: String,
    trigger: RecoveryTrigger,
    in_progress: bool,
    started_at: String,
    finished_at: Option<String>,
    hosts: Vec<HostRecoveryItem>,
    total_hosts: usize,
) -> RecoveryProgressEvent {
    let completed_hosts = hosts
        .iter()
        .filter(|h| is_terminal_status(h.overall))
        .count();
    let needs_manual_auth_count = hosts
        .iter()
        .filter(|h| h.overall == RecoveryStageStatus::NeedsManualAuth)
        .count();
    let failed_count = hosts
        .iter()
        .filter(|h| h.overall == RecoveryStageStatus::Failed)
        .count();
    let had_actionable_work = hosts.iter().any(|h| {
        matches!(
            h.overall,
            RecoveryStageStatus::Recovering
                | RecoveryStageStatus::Recovered
                | RecoveryStageStatus::NeedsManualAuth
                | RecoveryStageStatus::Failed
        ) || h.ssh_recovered_count > 0
            || h.sftp_recovered_count > 0
            || h.pf_recovered_count > 0
            || h.ssh_failed_count > 0
            || h.pf_failed_count > 0
    });
    RecoveryProgressEvent {
        run_id,
        trigger,
        in_progress,
        had_actionable_work,
        started_at,
        finished_at,
        hosts,
        total_hosts,
        completed_hosts,
        needs_manual_auth_count,
        failed_count,
    }
}
