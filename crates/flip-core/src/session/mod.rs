#![allow(unused_imports)]
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use portable_pty::{ChildKiller, MasterPty, PtySize};
use russh::{ChannelMsg, client};
use russh_sftp::client::RawSftpSession;
use russh_sftp::client::error::Error as SftpClientError;
use russh_sftp::protocol::{FileAttributes, OpenFlags, SftpHandle, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, broadcast, mpsc, oneshot};

use crate::cluster::custom_lens::CustomLensRule;
use crate::cluster::structured::export_single_table_csv;
use crate::discovery::{ContainerExecRequest, build_container_exec_command};
use crate::error::{FlipError, FlipErrorPayload, FlipResult};
use crate::mosh::{MoshConnectRequest, build_mosh_launch_spec};
use crate::pty::buffer::{AttachSnapshot, DEFAULT_RING_CAPACITY, OutputChunk, SessionBuffer};
use crate::pty::{LocalPtyOptions, is_password_prompt_fd, spawn_command_pty, spawn_local_pty};
use crate::recording::{
    AsyncSessionRecorder, SessionLogRecord, SessionRecorder, delete_session_log,
};
#[cfg(unix)]
use crate::serial::{SerialConnectRequest, open_serial_port};
use crate::shell_integration::osc::{
    CommandBlock, CommandBlockDetail, CoreOscTracker, DeferredOscItem, ProgramStatusKind,
    ShellEvent, ShellIntegrationStatus,
};
use crate::shell_integration::scripts::{
    LocalIntegrationAssets, ensure_local_integration_assets, remote_bootstrap_oneliner,
};
use crate::ssh::client::{
    DISCONNECT_RESET_SEQ, FlipSshHandler, JumpChainGuard, PromptRequester, SshConnectContext,
    make_non_interactive_prompt_requester, open_ssh_shell_connection_with_pool,
    resolve_connect_target,
};
use crate::ssh::pool::{PooledSshLease, SshTransportPool};
use crate::ssh::stats::{RemoteHostStats, collect_ssh_host_stats};
use crate::ssh::types::{
    AuthPromptRequest, AuthPromptResponse, ConnectionLogEntry, ConnectionStage, SshConnectRequest,
};
use crate::store::entities::{
    HostEnvironment, HostProtectionMode, TempProtectionUnlockStatus, suggest_environment_from_text,
};
use crate::store::{Store, new_uuid_v7, now_iso_utc};
use crate::trzsz::{
    TrzszClient, TrzszDetector, TrzszMode, TrzszProgressEvent, TrzszTransferRequest, TrzszTrigger,
};

mod aux_preview;
mod ssh_runner;
#[cfg(test)]
mod tests;
mod types;

use aux_preview::*;
use ssh_runner::*;
pub use types::*;

/// Read-only auxiliary SFTP channel bound strictly to a single `(session_id, ssh_conn_epoch)` (v0.6.1 P1-02 / P1-04 / P2-01).
struct EphemeralAuxSftp {
    epoch: u64,
    raw: Arc<RawSftpSession>,
    home_dir: Option<String>,
}

impl EphemeralAuxSftp {
    fn close(&self) {
        let _ = self.raw.close_session();
    }
}

/// RAII guard ensuring an open `RawSftpSession` directory/file handle is ALWAYS closed,
/// including when a `tokio::time::timeout` cancels the enclosing future mid-flight (v0.6.1 P2-01).
struct RawHandleGuard {
    raw: Arc<RawSftpSession>,
    handle: Option<SftpHandle>,
}

impl RawHandleGuard {
    fn new(raw: Arc<RawSftpSession>, handle: SftpHandle) -> Self {
        Self {
            raw,
            handle: Some(handle),
        }
    }

    fn handle(&self) -> SftpHandle {
        self.handle.clone().unwrap_or_default()
    }

    async fn close_now(mut self) {
        if let Some(h) = self.handle.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), self.raw.close(h)).await;
        }
    }
}

impl Drop for RawHandleGuard {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let raw = Arc::clone(&self.raw);
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_millis(800), raw.close(h)).await;
                });
            }
        }
    }
}

pub struct TmuxControlPaneHandle {
    pub session_id: String,
    pub output_tx: mpsc::Sender<Vec<u8>>,
    pub input_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    pub resize_rx: mpsc::UnboundedReceiver<(u16, u16)>,
    pub close_notify: Arc<Notify>,
}

#[allow(clippy::large_enum_variant)]
enum SessionTransport {
    Local {
        master: Mutex<Box<dyn MasterPty + Send>>,
        master_fd: Option<i32>,
        killer: Mutex<Option<Box<dyn ChildKiller + Send + Sync>>>,
    },
    #[cfg_attr(windows, allow(dead_code))]
    Serial { stop_flag: Arc<AtomicBool> },
    TmuxControlPane {
        resize_tx: Mutex<mpsc::UnboundedSender<(u16, u16)>>,
        close_notify: Arc<Notify>,
    },
    Ssh {
        resize_tx: Mutex<mpsc::UnboundedSender<(u16, u16)>>,
        cancel: Mutex<Arc<Notify>>,
        detach_request: Arc<Notify>,
        generation: Arc<AtomicU64>,
        ssh_conn_epoch: Arc<AtomicU64>,
        aux_sftp: Arc<tokio::sync::Mutex<Option<EphemeralAuxSftp>>>,
        aux_sftp_raw_slot: Arc<Mutex<Option<(u64, Arc<RawSftpSession>)>>>,
        aux_sftp_unsupported_epoch: Arc<AtomicU64>,
        request: Mutex<SshConnectRequest>,
        ssh_handle: Mutex<Option<Arc<client::Handle<FlipSshHandler>>>>,
        connected_identity_hash: Mutex<Option<String>>,
        chain_guard: Mutex<Option<Arc<JumpChainGuard>>>,
        pool_lease: Mutex<Option<Arc<PooledSshLease>>>,
    },
}

struct ActiveTrzsz {
    rx_tx: mpsc::UnboundedSender<Vec<u8>>,
    cancel: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
}

struct TrzszHub {
    pending_requests: Mutex<HashMap<String, (String, oneshot::Sender<Option<Vec<PathBuf>>>)>>,
    requests_tx: broadcast::Sender<TrzszTransferRequest>,
    progress_tx: broadcast::Sender<TrzszProgressEvent>,
}

impl TrzszHub {
    fn new() -> Self {
        let (requests_tx, _) = broadcast::channel(64);
        let (progress_tx, _) = broadcast::channel(256);
        Self {
            pending_requests: Mutex::new(HashMap::new()),
            requests_tx,
            progress_tx,
        }
    }
}

const SHELL_PERSISTENCE_QUEUE_CAPACITY: usize = 512;

#[allow(clippy::large_enum_variant)]
enum ShellPersistenceJob {
    CommandFinished {
        store: Arc<Store>,
        environment: String,
        block: CommandBlock,
    },
    Clear {
        store: Arc<Store>,
        scope: String,
        reply: oneshot::Sender<FlipResult<usize>>,
    },
    Flush(oneshot::Sender<()>),
    #[cfg(test)]
    Pause(std::sync::mpsc::Receiver<()>),
}

/// History inserts and clears share a FIFO. Only the producer knows the event's environment.
#[derive(Clone)]
struct ShellPersistenceHandle {
    tx: mpsc::Sender<ShellPersistenceJob>,
    // Clear and shutdown wait for in-flight batches, including pending environment lookups.
    closed: Arc<tokio::sync::RwLock<bool>>,
}

impl ShellPersistenceHandle {
    fn new() -> Self {
        let (tx, mut rx) = mpsc::channel::<ShellPersistenceJob>(SHELL_PERSISTENCE_QUEUE_CAPACITY);
        std::thread::Builder::new()
            .name("flip-shell-persist".into())
            .spawn(move || {
                while let Some(job) = rx.blocking_recv() {
                    match job {
                        ShellPersistenceJob::CommandFinished {
                            store,
                            environment,
                            block,
                        } => {
                            if store
                                .record_command_block_with_env(&block, Some(&environment))
                                .is_err()
                            {
                                tracing::warn!("failed to persist command history");
                            }
                        }
                        ShellPersistenceJob::Clear {
                            store,
                            scope,
                            reply,
                        } => {
                            let _ = reply.send(store.clear_command_history(&scope));
                        }
                        ShellPersistenceJob::Flush(reply) => {
                            let _ = reply.send(());
                        }
                        #[cfg(test)]
                        ShellPersistenceJob::Pause(release) => {
                            let _ = release.recv();
                        }
                    }
                }
            })
            .expect("spawn shell persistence worker");
        Self {
            tx,
            closed: Arc::new(tokio::sync::RwLock::new(false)),
        }
    }

    async fn enqueue_command_finished(
        &self,
        store: Arc<Store>,
        kind: SessionKind,
        host_id: Option<String>,
        title: String,
        block: CommandBlock,
    ) {
        // Resolve before queuing or publishing CommandFinished. A later host/group edit
        // must not relax the historical visibility of this command.
        let environment = if let Some(id) = host_id {
            let db = Arc::clone(&store);
            match tokio::task::spawn_blocking(move || db.resolve_host_governance(&id)).await {
                Ok(Ok(gov)) => gov.environment.as_str().to_owned(),
                _ => {
                    tracing::warn!("could not snapshot command environment, restricting history");
                    HostEnvironment::Prod.as_str().to_owned()
                }
            }
        } else {
            resolve_session_env_snapshot(None, kind, None, &title)
        };
        let job = ShellPersistenceJob::CommandFinished {
            store,
            environment,
            block,
        };
        // Backpressure keeps command history intact during bursts without blocking Tokio.
        if self.tx.send(job).await.is_err() {
            tracing::warn!("shell persistence worker stopped");
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum OscPostJob {
    Item {
        rt: Arc<SessionRuntime>,
        shell_events_tx: broadcast::Sender<SessionShellEvent>,
        item: DeferredOscItem,
        record_marker: bool,
    },
    Flush(oneshot::Sender<()>),
}

fn spawn_osc_post_worker() -> mpsc::UnboundedSender<OscPostJob> {
    let (tx, mut rx) = mpsc::unbounded_channel::<OscPostJob>();
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            while let Some(job) = rx.recv().await {
                match job {
                    OscPostJob::Item {
                        rt,
                        shell_events_tx,
                        item,
                        record_marker,
                    } => match item {
                        DeferredOscItem::Immediate(ev) => {
                            dispatch_shell_event(&rt, &shell_events_tx, ev, record_marker).await;
                        }
                        DeferredOscItem::PendingFinalize(pending) => {
                            let computed = match tokio::task::spawn_blocking(move || {
                                CoreOscTracker::compute_command_finalization(pending)
                            })
                            .await
                            {
                                Ok(c) => c,
                                Err(e) => {
                                    tracing::error!(
                                        "osc command finalization worker panicked: {e}"
                                    );
                                    continue;
                                }
                            };
                            let finished =
                                lock_osc_tracker(&rt).commit_command_finalization(computed);
                            if let Some(block) = finished {
                                dispatch_shell_event(
                                    &rt,
                                    &shell_events_tx,
                                    ShellEvent::CommandFinished { block },
                                    record_marker,
                                )
                                .await;
                            }
                        }
                    },
                    OscPostJob::Flush(reply) => {
                        let _ = reply.send(());
                    }
                }
            }
        });
    }
    tx
}

struct SessionRuntime {
    info: Mutex<SessionInfo>,
    buffer: Arc<SessionBuffer>,
    transport: SessionTransport,
    input_tx: Mutex<mpsc::UnboundedSender<Vec<u8>>>,
    input_queued_bytes: Arc<AtomicUsize>,
    inflight_bytes: Arc<AtomicUsize>,
    ack_notify: Arc<Notify>,
    attached_flag: Arc<AtomicBool>,
    attach_seq: AtomicU64,
    owner_window: Mutex<Option<String>>,
    shutdown: Arc<Notify>,
    logs: Mutex<VecDeque<ConnectionLogEntry>>,
    osc_tracker: Mutex<CoreOscTracker>,
    prompt_input_dirty: Arc<AtomicBool>,
    osc_post_tx: mpsc::UnboundedSender<OscPostJob>,
    status_notify: Arc<Notify>,
    recorder: Mutex<Option<AsyncSessionRecorder>>,
    shell_persistence: ShellPersistenceHandle,
    store: Option<Arc<Store>>,
    metrics: Arc<SessionMetrics>,
    trzsz_detector: Mutex<TrzszDetector>,
    trzsz_active: Mutex<Option<ActiveTrzsz>>,
    trzsz_hub: Arc<TrzszHub>,
}

struct LiveWindowLayoutEntry {
    seq: u64,
    layout_json: String,
    closed: bool,
}

fn collect_live_pane_ids(node: &LiveLayoutNode, out: &mut Vec<String>) {
    match node {
        LiveLayoutNode::Pane { id, .. } => out.push(id.clone()),
        LiveLayoutNode::Split { first, second, .. } => {
            collect_live_pane_ids(first, out);
            collect_live_pane_ids(second, out);
        }
    }
}

fn prune_live_layout_node(
    node: LiveLayoutNode,
    is_allowed: &mut dyn FnMut(&str) -> bool,
    pruned: &mut Vec<String>,
) -> Option<LiveLayoutNode> {
    match node {
        LiveLayoutNode::Pane {
            id,
            session_id,
            title,
        } => {
            if is_allowed(&session_id) {
                Some(LiveLayoutNode::Pane {
                    id,
                    session_id,
                    title,
                })
            } else {
                pruned.push(session_id);
                None
            }
        }
        LiveLayoutNode::Split {
            id,
            direction,
            ratio,
            first,
            second,
        } => {
            let next_first = prune_live_layout_node(*first, is_allowed, pruned);
            let next_second = prune_live_layout_node(*second, is_allowed, pruned);
            match (next_first, next_second) {
                (None, None) => None,
                (Some(f), None) => Some(f),
                (None, Some(s)) => Some(s),
                (Some(f), Some(s)) => {
                    let clamped_ratio = if ratio.is_finite() {
                        ratio.clamp(0.15, 0.85)
                    } else {
                        0.5
                    };
                    let norm_dir = if direction == "vertical" {
                        "vertical".to_string()
                    } else {
                        "horizontal".to_string()
                    };
                    Some(LiveLayoutNode::Split {
                        id,
                        direction: norm_dir,
                        ratio: clamped_ratio,
                        first: Box::new(f),
                        second: Box::new(s),
                    })
                }
            }
        }
    }
}

fn sanitize_live_layout_doc(
    doc: LiveWindowLayoutDoc,
    mut is_allowed: impl FnMut(&str) -> bool,
) -> (LiveWindowLayoutDoc, Vec<String>) {
    let mut seen_sessions: HashSet<String> = HashSet::new();
    let mut pruned = Vec::new();
    let mut tabs = Vec::with_capacity(doc.tabs.len());

    let mut check = |sid: &str| {
        if !is_allowed(sid) {
            return false;
        }
        seen_sessions.insert(sid.to_string())
    };

    for tab in doc.tabs {
        let Some(root) = prune_live_layout_node(tab.root, &mut check, &mut pruned) else {
            continue;
        };
        let mut pane_ids = Vec::new();
        collect_live_pane_ids(&root, &mut pane_ids);
        let active_pane_id = if pane_ids.iter().any(|p| p == &tab.active_pane_id) {
            tab.active_pane_id
        } else {
            pane_ids.first().cloned().unwrap_or_default()
        };
        let zoomed_pane_id = if pane_ids.len() > 1 {
            tab.zoomed_pane_id
                .filter(|zp| pane_ids.iter().any(|p| p == zp))
        } else {
            None
        };
        tabs.push(LiveLayoutTab {
            id: tab.id,
            title: tab.title,
            custom_title: tab.custom_title,
            active_pane_id,
            env_tag: tab.env_tag,
            pinned: tab.pinned,
            mcp_group_path: tab.mcp_group_path,
            zoomed_pane_id,
            root,
        });
    }

    let active_tab_id = if tabs.iter().any(|t| t.id == doc.active_tab_id) {
        doc.active_tab_id
    } else {
        tabs.first().map(|t| t.id.clone()).unwrap_or_default()
    };

    (
        LiveWindowLayoutDoc {
            version: 1,
            active_tab_id,
            tabs,
        },
        pruned,
    )
}

/// Cached resolved protection mode for one session (see `SessionManager::protection_cache`).
#[derive(Debug, Clone)]
struct ProtectionCacheEntry {
    store_key: usize,
    epoch: u64,
    host_id: Option<String>,
    protection: HostProtectionMode,
}

/// Manages local PTY and SSH sessions with per-session panic isolation,
/// 2 MiB atomic-attach ring buffers, ack-driven backpressure, 1 MiB bounded input queues,
/// async interactive auth prompts, connection logs, shell integration OSC tracking,
/// encrypted session recording, jump-host chains, and configurable exponential auto-reconnect.
pub struct SessionManager {
    sessions: Mutex<HashMap<String, Arc<SessionRuntime>>>,
    pending_prompts: Arc<Mutex<HashMap<String, (String, oneshot::Sender<AuthPromptResponse>)>>>,
    events_tx: broadcast::Sender<SessionEvent>,
    logs_tx: broadcast::Sender<SessionLogEvent>,
    prompts_tx: broadcast::Sender<AuthPromptRequest>,
    shell_events_tx: broadcast::Sender<SessionShellEvent>,
    trzsz_hub: Arc<TrzszHub>,
    store: Mutex<Option<Arc<Store>>>,
    data_dir: Mutex<Option<PathBuf>>,
    integration_assets: Mutex<Option<LocalIntegrationAssets>>,
    reconnect_base_delay_ms: AtomicU64,
    /// Subject-scoped temporary protection unlocks (`session_id -> expires_at`).
    /// Strictly limited to `HumanGui` actions — NEVER expands external MCP client permissions!
    temp_unlocks: Mutex<HashMap<String, Instant>>,
    /// Hot-path cache for `check_input_protection` (runs on EVERY keystroke):
    /// `session_id -> (store ptr, store governance epoch, host_id, resolved protection)`.
    /// Entries are only trusted while the store's `governance_epoch()` is unchanged, so any
    /// host/group write (protection toggle, group move, delete, bundle import…) re-resolves.
    protection_cache: Mutex<HashMap<String, ProtectionCacheEntry>>,
    /// Per-window live split layout snapshots keyed by `window.label()` (RAM-only, v0.2 M4).
    /// Lock ordering: ALWAYS acquire `live_window_layouts` before `sessions` / `rt.owner_window`.
    live_window_layouts: Mutex<HashMap<String, LiveWindowLayoutEntry>>,
    custom_lenses: Arc<Mutex<Vec<CustomLensRule>>>,
    shell_persistence: ShellPersistenceHandle,
    // Each worker owns one receiver until finalization, even after its session is removed.
    recording_workers: tokio::sync::watch::Sender<bool>,
    ssh_pool: Mutex<Arc<SshTransportPool>>,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionManager {
    pub fn new() -> Self {
        let (events_tx, _) = broadcast::channel(512);
        let (logs_tx, _) = broadcast::channel(512);
        let (prompts_tx, _) = broadcast::channel(128);
        let (shell_events_tx, _) = broadcast::channel(512);
        Self {
            sessions: Mutex::new(HashMap::new()),
            pending_prompts: Arc::new(Mutex::new(HashMap::new())),
            events_tx,
            logs_tx,
            prompts_tx,
            shell_events_tx,
            trzsz_hub: Arc::new(TrzszHub::new()),
            store: Mutex::new(None),
            data_dir: Mutex::new(None),
            integration_assets: Mutex::new(None),
            reconnect_base_delay_ms: AtomicU64::new(1000),
            temp_unlocks: Mutex::new(HashMap::new()),
            protection_cache: Mutex::new(HashMap::new()),
            live_window_layouts: Mutex::new(HashMap::new()),
            custom_lenses: Arc::new(Mutex::new(Vec::new())),
            shell_persistence: ShellPersistenceHandle::new(),
            recording_workers: tokio::sync::watch::channel(false).0,
            ssh_pool: Mutex::new(Arc::new(SshTransportPool::new())),
        }
    }

    pub fn set_transport_pool(&self, pool: Arc<SshTransportPool>) {
        *self.ssh_pool.lock().unwrap() = pool;
    }

    pub fn transport_pool(&self) -> Arc<SshTransportPool> {
        Arc::clone(&self.ssh_pool.lock().unwrap())
    }

    /// Wait for earlier shell events (including off-lock OSC redaction/lens FIFO) to reach SQLite.
    pub async fn flush_shell_persistence(&self) -> FlipResult<()> {
        let osc_txs: Vec<mpsc::UnboundedSender<OscPostJob>> = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .map(|rt| rt.osc_post_tx.clone())
            .collect();
        for osc_tx in osc_txs {
            let (tx, rx) = oneshot::channel();
            if osc_tx.send(OscPostJob::Flush(tx)).is_ok() {
                let _ = rx.await;
            }
        }
        let (tx, rx) = oneshot::channel();
        let stopped = || FlipError::Storage("shell persistence worker stopped".into());
        self.shell_persistence
            .tx
            .send(ShellPersistenceJob::Flush(tx))
            .await
            .map_err(|_| stopped())?;
        rx.await.map_err(|_| stopped())
    }

    pub async fn clear_command_history(&self, store: Arc<Store>, scope: &str) -> FlipResult<usize> {
        let (reply, result) = oneshot::channel();
        let stopped = || FlipError::Storage("shell persistence worker stopped".into());
        {
            let closed = self.shell_persistence.closed.write().await;
            if *closed {
                return Err(stopped());
            }
            self.shell_persistence
                .tx
                .send(ShellPersistenceJob::Clear {
                    store,
                    scope: scope.to_owned(),
                    reply,
                })
                .await
                .map_err(|_| stopped())?;
        }
        result.await.map_err(|_| stopped())?
    }

    /// Grant a time-bounded (`30..=3600` secs, default `900s` = 15 min) human-GUI-only
    /// protection unlock for `session_id`. NEVER grants permissions to external MCP clients.
    pub fn grant_temp_unlock(
        &self,
        session_id: &str,
        duration_secs: u64,
    ) -> FlipResult<TempProtectionUnlockStatus> {
        let _ = self.get_runtime(session_id)?;
        let secs = if duration_secs == 0 {
            900
        } else {
            duration_secs.clamp(30, 3600)
        };
        let expires_at = Instant::now() + Duration::from_secs(secs);
        self.temp_unlocks
            .lock()
            .unwrap()
            .insert(session_id.to_string(), expires_at);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        Ok(TempProtectionUnlockStatus {
            target_id: session_id.to_string(),
            subject: "human_gui".into(),
            expires_at_epoch_ms: now_ms.saturating_add(secs * 1000),
            remaining_secs: secs,
        })
    }

    pub fn revoke_temp_unlock(&self, session_id: &str) -> FlipResult<()> {
        self.temp_unlocks.lock().unwrap().remove(session_id);
        Ok(())
    }

    pub fn get_temp_unlock_status(&self, session_id: &str) -> Option<TempProtectionUnlockStatus> {
        let mut map = self.temp_unlocks.lock().unwrap();
        let exp = *map.get(session_id)?;
        let now = Instant::now();
        if now >= exp {
            map.remove(session_id);
            return None;
        }
        let rem = exp.saturating_duration_since(now).as_secs().max(1);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        Some(TempProtectionUnlockStatus {
            target_id: session_id.to_string(),
            subject: "human_gui".into(),
            expires_at_epoch_ms: now_ms.saturating_add(rem * 1000),
            remaining_secs: rem,
        })
    }

    pub fn has_active_human_unlock(&self, session_id: &str) -> bool {
        let mut map = self.temp_unlocks.lock().unwrap();
        let Some(&exp) = map.get(session_id) else {
            return false;
        };
        if Instant::now() >= exp {
            map.remove(session_id);
            return false;
        }
        true
    }

    /// Resolve live `(HostEnvironment, HostProtectionMode)` for a session directly from SQLite.
    pub fn resolve_session_governance(
        &self,
        session_id: &str,
    ) -> (HostEnvironment, HostProtectionMode) {
        let Ok(rt) = self.get_runtime(session_id) else {
            return (HostEnvironment::Unknown, HostProtectionMode::Standard);
        };
        let (kind, host_id, title) = {
            let info = rt.info.lock().unwrap();
            (info.kind, info.host_id.clone(), info.title.clone())
        };
        let store = rt
            .store
            .clone()
            .or_else(|| self.store.lock().unwrap().clone());
        resolve_session_governance_from(store.as_deref(), kind, host_id.as_deref(), &title)
    }

    /// Same protection result as `resolve_session_governance(..).1`, but served from an
    /// in-memory cache that is invalidated whenever the backing store reports a host/group
    /// write (`Store::governance_epoch`) or the session's `host_id` changes.
    fn cached_session_protection(
        &self,
        rt: &SessionRuntime,
        session_id: &str,
    ) -> HostProtectionMode {
        let (kind, host_id, title) = {
            let info = rt.info.lock().unwrap();
            (info.kind, info.host_id.clone(), info.title.clone())
        };
        let store = rt
            .store
            .clone()
            .or_else(|| self.store.lock().unwrap().clone());
        let Some(store) = store else {
            // No store: resolution is pure (no SQLite), nothing worth caching.
            return resolve_session_governance_from(None, kind, host_id.as_deref(), &title).1;
        };
        let store_key = Arc::as_ptr(&store) as usize;
        // Read the epoch BEFORE querying so a concurrent write always invalidates what we cache.
        let epoch = store.governance_epoch();
        if let Some(hit) = self.protection_cache.lock().unwrap().get(session_id)
            && hit.store_key == store_key
            && hit.epoch == epoch
            && hit.host_id == host_id
        {
            return hit.protection;
        }
        let (_, protection) =
            resolve_session_governance_from(Some(&store), kind, host_id.as_deref(), &title);
        self.protection_cache.lock().unwrap().insert(
            session_id.to_string(),
            ProtectionCacheEntry {
                store_key,
                epoch,
                host_id,
                protection,
            },
        );
        protection
    }

    /// Enforce dual-tier host protection mode AND v0.6.0 remote `tmux` input invariants.
    /// - `HumanGui` temporary unlocks NEVER expand privileges for `SessionInputActor::McpClient`.
    /// - Read-only `tmux` attachments (`read_only = true`) block ALL actors (including `HumanGui`)
    ///   independently of `HostProtectionMode`.
    /// - Any `tmux`-attached session blocks `AutomatedGui` and `McpClient` inputs to prevent blind
    ///   injection into interactive programs (e.g. Vim, DB clients, live deploys) inside `tmux`.
    pub fn check_input_protection(
        &self,
        session_id: &str,
        actor: SessionInputActor,
    ) -> FlipResult<()> {
        let Ok(rt) = self.get_runtime(session_id) else {
            // Unknown session resolves to Standard (matches `resolve_session_governance`).
            return Ok(());
        };
        let tmux_check = rt
            .info
            .lock()
            .unwrap()
            .tmux_binding
            .as_ref()
            .map(|b| (b.read_only, b.session_name.clone()));
        if let Some((read_only, tmux_session_name)) = tmux_check {
            if read_only {
                return Err(FlipError::PolicyDenied {
                    code: "TMUX_READONLY_ATTACH_DENIED".into(),
                    stage: "tmux".into(),
                    message: format!(
                        "Session {session_id} is attached to remote tmux '{tmux_session_name}' in Read-Only observer mode (-r): all terminal input is blocked."
                    ),
                });
            }
            if actor != SessionInputActor::HumanGui {
                return Err(FlipError::PolicyDenied {
                    code: "TMUX_SESSION_AUTOMATED_INPUT_DENIED".into(),
                    stage: "tmux".into(),
                    message: format!(
                        "Session {session_id} is attached to remote tmux '{tmux_session_name}': automated/batch/snippet/MCP inputs are strictly blocked."
                    ),
                });
            }
        }
        let prot = self.cached_session_protection(&rt, session_id);
        match prot {
            HostProtectionMode::Standard => Ok(()),
            HostProtectionMode::Guarded => match actor {
                SessionInputActor::HumanGui => Ok(()),
                SessionInputActor::AutomatedGui => {
                    if self.has_active_human_unlock(session_id) {
                        Ok(())
                    } else {
                        Err(FlipError::PolicyDenied {
                            code: "HOST_PROTECTED_DENIED".into(),
                            stage: "protection".into(),
                            message: format!(
                                "Session {session_id} is in Guarded protection mode: automated/batch/snippet inputs are blocked until temporarily unlocked."
                            ),
                        })
                    }
                }
                SessionInputActor::McpClient => Err(FlipError::PolicyDenied {
                    code: "HOST_PROTECTED_DENIED".into(),
                    stage: "protection".into(),
                    message: format!(
                        "Session {session_id} is in Guarded protection mode: external MCP command/input execution is strictly denied."
                    ),
                }),
            },
            HostProtectionMode::StrictReadonly => match actor {
                SessionInputActor::HumanGui | SessionInputActor::AutomatedGui => {
                    if self.has_active_human_unlock(session_id) {
                        Ok(())
                    } else {
                        Err(FlipError::PolicyDenied {
                            code: "HOST_STRICT_READONLY_DENIED".into(),
                            stage: "protection".into(),
                            message: format!(
                                "Session {session_id} is in Strict Read-Only mode: terminal input is blocked in Rust until temporarily unlocked."
                            ),
                        })
                    }
                }
                SessionInputActor::McpClient => Err(FlipError::PolicyDenied {
                    code: "HOST_STRICT_READONLY_DENIED".into(),
                    stage: "protection".into(),
                    message: format!(
                        "Session {session_id} is in Strict Read-Only mode: external MCP command/input execution is strictly denied."
                    ),
                }),
            },
        }
    }

    /// Attach persistent SQLite store and materialize local shell integration assets under `<data_dir>`.
    pub fn configure_shell_integration(
        &self,
        store: Arc<Store>,
        data_dir: &Path,
    ) -> FlipResult<LocalIntegrationAssets> {
        let assets = ensure_local_integration_assets(data_dir)?;
        let initial_lenses = store
            .get_settings()
            .map(|s| s.custom_lenses)
            .unwrap_or_default();
        *self.custom_lenses.lock().unwrap() = initial_lenses;
        *self.store.lock().unwrap() = Some(store);
        *self.data_dir.lock().unwrap() = Some(data_dir.to_path_buf());
        *self.integration_assets.lock().unwrap() = Some(assets.clone());
        Ok(assets)
    }

    pub fn refresh_custom_lenses(&self) {
        if let Some(store) = self.store.lock().unwrap().clone()
            && let Ok(cfg) = store.get_settings()
        {
            *self.custom_lenses.lock().unwrap() = cfg.custom_lenses;
        }
    }

    pub fn start_recording(
        &self,
        session_id: &str,
        encrypted_override: Option<bool>,
        record_input_override: Option<bool>,
    ) -> FlipResult<String> {
        let rt = self.get_runtime(session_id)?;
        let mut slot = rt.recorder.lock().unwrap();
        // Closing removes the session before taking this slot.
        self.get_runtime(session_id)?;
        let worker = self.recording_workers.subscribe();
        if *worker.borrow() {
            return Err(FlipError::Storage(
                "session manager is shutting down".into(),
            ));
        }
        {
            let info = rt.info.lock().unwrap();
            if info.private_mode {
                return Err(FlipError::PolicyDenied {
                    code: "PRIVATE_SESSION_RECORDING_BLOCKED".into(),
                    stage: "recording".into(),
                    message: "Cannot start recording on a private session".into(),
                });
            }
            if let Some(existing) = info.recording_log_id.clone() {
                return Ok(existing);
            }
        }
        let store = rt
            .store
            .clone()
            .or_else(|| self.store.lock().unwrap().clone())
            .ok_or_else(|| FlipError::Storage("store not configured on SessionManager".into()))?;
        let data_dir = self.data_dir.lock().unwrap().clone().ok_or_else(|| {
            FlipError::Storage("data_dir not configured on SessionManager".into())
        })?;
        let rec_settings = store
            .get_settings()
            .map(|s| s.recording)
            .unwrap_or_default();
        let encrypted = encrypted_override.unwrap_or(rec_settings.encrypt);
        let record_input = record_input_override.unwrap_or(rec_settings.record_input);
        let (label, kind_str, initial_cwd, host_id, cols, rows, env_snap) = {
            let info = rt.info.lock().unwrap();
            let k = match info.kind {
                SessionKind::Local => "local",
                SessionKind::Ssh => "ssh",
                SessionKind::Mosh => "mosh",
                SessionKind::Container => "container",
                SessionKind::Serial => "serial",
            };
            let lbl = if matches!(info.kind, SessionKind::Ssh | SessionKind::Mosh)
                && !info.shell.is_empty()
                && info.shell != info.title
            {
                format!("{} ({})", info.title, info.shell)
            } else {
                info.title.clone()
            };
            let env_snap = resolve_session_env_snapshot(
                Some(&store),
                info.kind,
                info.host_id.as_deref(),
                &info.title,
            );
            (
                lbl,
                k,
                info.cwd.clone(),
                info.host_id.clone(),
                info.cols,
                info.rows,
                env_snap,
            )
        };
        let recorder = SessionRecorder::start_with_governance(
            store,
            &data_dir,
            session_id,
            &label,
            kind_str,
            initial_cwd.as_deref(),
            host_id.as_deref(),
            Some(env_snap.as_str()),
            cols,
            rows,
            encrypted,
            record_input,
        )?;
        let log_id = recorder.log_id.clone();
        *slot = Some(AsyncSessionRecorder::tracked(recorder, worker));
        rt.info.lock().unwrap().recording_log_id = Some(log_id.clone());
        Ok(log_id)
    }

    /// Return `true` if `session_id` currently exists and is marked private.
    pub fn is_session_private(&self, session_id: &str) -> bool {
        let map = self.sessions.lock().unwrap();
        map.get(session_id)
            .is_some_and(|rt| rt.info.lock().unwrap().private_mode)
    }

    /// Toggle ephemeral private mode on a running session.
    /// When enabling private mode: immediately stops any active recording (optionally deleting the
    /// prior partial recording file + SQLite row), clears in-memory command blocks & connection logs,
    /// and suppresses all subsequent history persistence and recordings for this session.
    pub fn set_session_private_mode(
        &self,
        session_id: &str,
        enabled: bool,
        delete_prior_recording: bool,
    ) -> FlipResult<SessionInfo> {
        let rt = self.get_runtime(session_id)?;
        {
            let mut info = rt.info.lock().unwrap();
            info.private_mode = enabled;
            if enabled {
                info.program_status_message = None;
            }
        }
        lock_osc_tracker(&rt).set_private_mode(enabled);
        // Keep SSH reconnect request in sync so subsequent auto/manual reconnects preserve private_mode
        if let SessionTransport::Ssh { request, .. } = &rt.transport {
            request.lock().unwrap().private_mode = enabled;
        }
        if enabled {
            let stopped = self.stop_recording(session_id)?;
            if delete_prior_recording
                && let Some(meta) = stopped
                && let (Some(store), Some(data_dir)) = (
                    rt.store
                        .clone()
                        .or_else(|| self.store.lock().unwrap().clone()),
                    self.data_dir.lock().unwrap().clone(),
                )
            {
                let _ = delete_session_log(&store, &data_dir, &meta.id);
            }
            lock_osc_tracker(&rt).clear_blocks();
            rt.logs.lock().unwrap().clear();
            // Immediately wake any in-flight `wait_for_session` so privacy takes effect without leaking tail output (CR P1-04).
            rt.status_notify.notify_waiters();
        }
        Ok(rt.info.lock().unwrap().clone())
    }

    /// Keep the private-mode transition and prior recording cleanup on the same code path.
    pub async fn set_session_private_mode_async(
        self: &Arc<Self>,
        session_id: &str,
        enabled: bool,
        delete_prior_recording: bool,
    ) -> FlipResult<SessionInfo> {
        let sessions = Arc::clone(self);
        let session_id = session_id.to_owned();
        tokio::task::spawn_blocking(move || {
            sessions.set_session_private_mode(&session_id, enabled, delete_prior_recording)
        })
        .await
        .map_err(|e| FlipError::Storage(format!("private mode update failed: {e}")))?
    }

    pub fn stop_recording(&self, session_id: &str) -> FlipResult<Option<SessionLogRecord>> {
        let rt = self.get_runtime(session_id)?;
        let maybe_rec = rt.recorder.lock().unwrap().take();
        rt.info.lock().unwrap().recording_log_id = None;
        if let Some(rec) = maybe_rec {
            let retention = rt
                .store
                .clone()
                .or_else(|| self.store.lock().unwrap().clone())
                .zip(self.data_dir.lock().unwrap().clone());
            let meta = rec.finish_sync(None, retention)?;
            Ok(Some(meta))
        } else {
            Ok(None)
        }
    }

    /// Async variant of `stop_recording` that drains queued recording events and awaits
    /// finalization + retention cleanup via a `oneshot` reply channel without blocking Tokio.
    pub async fn stop_recording_async(
        &self,
        session_id: &str,
    ) -> FlipResult<Option<SessionLogRecord>> {
        let rt = self.get_runtime(session_id)?;
        let maybe_rec = rt.recorder.lock().unwrap().take();
        rt.info.lock().unwrap().recording_log_id = None;
        if let Some(rec) = maybe_rec {
            let retention = rt
                .store
                .clone()
                .or_else(|| self.store.lock().unwrap().clone())
                .zip(self.data_dir.lock().unwrap().clone());
            let meta = rec.finish_async(None, retention).await?;
            Ok(Some(meta))
        } else {
            Ok(None)
        }
    }

    /// Override base backoff delay (used by automated reconnect tests for sub-second verification).
    pub fn set_reconnect_base_delay_ms(&self, ms: u64) {
        self.reconnect_base_delay_ms
            .store(ms.max(1), Ordering::Release);
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<SessionEvent> {
        self.events_tx.subscribe()
    }

    pub fn subscribe_logs(&self) -> broadcast::Receiver<SessionLogEvent> {
        self.logs_tx.subscribe()
    }

    pub fn subscribe_prompts(&self) -> broadcast::Receiver<AuthPromptRequest> {
        self.prompts_tx.subscribe()
    }

    pub fn subscribe_shell_events(&self) -> broadcast::Receiver<SessionShellEvent> {
        self.shell_events_tx.subscribe()
    }

    pub fn subscribe_trzsz_requests(&self) -> broadcast::Receiver<TrzszTransferRequest> {
        self.trzsz_hub.requests_tx.subscribe()
    }

    pub fn subscribe_trzsz_progress(&self) -> broadcast::Receiver<TrzszProgressEvent> {
        self.trzsz_hub.progress_tx.subscribe()
    }

    pub fn respond_trzsz_request(
        &self,
        request_id: &str,
        paths: Option<Vec<PathBuf>>,
    ) -> FlipResult<()> {
        let entry = self
            .trzsz_hub
            .pending_requests
            .lock()
            .unwrap()
            .remove(request_id);
        let Some((_sid, tx)) = entry else {
            return Err(FlipError::NotFound(format!(
                "trzsz request not found or expired: {request_id}"
            )));
        };
        let _ = tx.send(paths);
        Ok(())
    }

    pub fn cancel_trzsz_session(&self, session_id: &str) -> FlipResult<()> {
        let rt = self.get_runtime(session_id)?;
        if let Some(active) = rt.trzsz_active.lock().unwrap().as_ref() {
            active.cancel.store(true, Ordering::Relaxed);
            active.cancel_notify.notify_waiters();
        }
        Ok(())
    }

    /// Build a reusable interactive `PromptRequester` bridged to the same `auth_prompt_requested`
    /// / `respond_auth_prompt` UI flow (used by SFTP and Port Forwarding connections).
    pub fn make_prompt_requester(&self, owner_id: String) -> PromptRequester {
        self.prompt_requester_for(owner_id, None)
    }

    fn prompt_requester_for(
        &self,
        owner_id: String,
        generation: Option<(Arc<AtomicU64>, u64)>,
    ) -> PromptRequester {
        let pending = Arc::clone(&self.pending_prompts);
        let events = self.prompts_tx.clone();
        Arc::new(move |request, responder| {
            // Serialize publication with close/reconnect so a late handshake cannot ask for credentials.
            let mut prompts = pending.lock().unwrap();
            if generation
                .as_ref()
                .is_some_and(|(live, expected)| live.load(Ordering::Acquire) != *expected)
            {
                return Err(FlipError::SessionNotFound(owner_id.clone()));
            }
            let id = request.request_id.clone();
            prompts.insert(id.clone(), (owner_id.clone(), responder));
            if events.send(request).is_err() {
                prompts.remove(&id);
                return Err(FlipError::SessionNotFound(owner_id.clone()));
            }
            Ok(())
        })
    }

    fn retire_ssh_prompts(&self, session_id: &str, generation: &AtomicU64) -> u64 {
        let mut prompts = self.pending_prompts.lock().unwrap();
        let next = generation.fetch_add(1, Ordering::AcqRel) + 1;
        prompts.retain(|_, (sid, _)| sid != session_id);
        next
    }

    pub fn get_command_blocks(&self, session_id: &str) -> FlipResult<Vec<CommandBlock>> {
        let rt = self.get_runtime(session_id)?;
        Ok(lock_osc_tracker(&rt).blocks.clone())
    }

    pub fn get_command_block_detail(
        &self,
        session_id: &str,
        block_id: &str,
    ) -> FlipResult<CommandBlockDetail> {
        let rt = self.get_runtime(session_id)?;
        lock_osc_tracker(&rt)
            .get_block_detail(block_id)
            .ok_or_else(|| FlipError::NotFound(format!("command block {block_id}")))
    }

    pub fn export_command_block_csv(&self, session_id: &str, block_id: &str) -> FlipResult<String> {
        let detail = self.get_command_block_detail(session_id, block_id)?;
        let Some(ref table) = detail.structured else {
            return Err(FlipError::InvalidArgument(
                "command block has no structured lens table to export".into(),
            ));
        };
        Ok(export_single_table_csv(table))
    }

    /// Read-only in-memory search across all live sessions (tabs, splits, Parked Panes, PiP).
    ///
    /// Security & privacy invariants (v0.5.2 M2):
    /// - Private sessions are excluded unless `req.include_private == true`.
    /// - Even when `include_private == true`, private sessions belonging to a different window
    ///   than `caller_window` are strictly isolated.
    /// - All searched texts & snippets are already redacted in `CoreOscTracker`.
    pub fn search_live_command_blocks(
        &self,
        req: &LiveBlockSearchQuery,
        caller_window: Option<&str>,
    ) -> Vec<LiveBlockSearchHit> {
        let q_lower = req.query.trim().to_lowercase();
        let limit = req.limit.unwrap_or(50).clamp(1, 100);
        let runtimes: Vec<Arc<SessionRuntime>> =
            self.sessions.lock().unwrap().values().cloned().collect();

        let mut all_hits: Vec<LiveBlockSearchHit> = Vec::new();

        for rt in runtimes {
            let info = rt.info.lock().unwrap().clone();
            if info.private_mode {
                if !req.include_private {
                    continue;
                }
                if let Some(win) = caller_window {
                    let owner = rt.owner_window.lock().unwrap().clone();
                    if owner.as_deref() != Some(win) {
                        continue;
                    }
                }
            }

            let matches = lock_osc_tracker(&rt).search_blocks(
                &q_lower,
                req.only_failed,
                req.only_anomalies,
                req.lens_filter,
            );

            for m in matches {
                all_hits.push(LiveBlockSearchHit {
                    session_id: info.session_id.clone(),
                    session_title: info.title.clone(),
                    host_id: info.host_id.clone(),
                    private_session: info.private_mode,
                    block_id: m.block.id,
                    block_seq: m.block.block_seq,
                    command: m.block.command,
                    cwd: m.block.cwd,
                    exit_code: m.block.exit_code,
                    duration_ms: m.block.duration_ms,
                    started_at: m.block.started_at,
                    ended_at: m.block.ended_at,
                    lens_kind: m.block.lens_kind,
                    lens_row_count: m.block.lens_row_count,
                    lens_anomaly_count: m.block.lens_anomaly_count,
                    output_evicted: m.output_evicted,
                    output_truncated: m.output_truncated,
                    match_source: m.match_source,
                    snippet: m.snippet,
                });
            }
        }

        all_hits.sort_by(|a, b| {
            let ta = a.ended_at.as_deref().unwrap_or(&a.started_at);
            let tb = b.ended_at.as_deref().unwrap_or(&b.started_at);
            tb.cmp(ta).then_with(|| b.block_seq.cmp(&a.block_seq))
        });
        all_hits.truncate(limit);
        all_hits
    }

    pub fn get_ssh_handle(&self, session_id: &str) -> Option<Arc<client::Handle<FlipSshHandler>>> {
        let rt = self.get_runtime(session_id).ok()?;
        match &rt.transport {
            SessionTransport::Ssh { ssh_handle, .. } => ssh_handle.lock().unwrap().clone(),
            SessionTransport::Local { .. }
            | SessionTransport::Serial { .. }
            | SessionTransport::TmuxControlPane { .. } => None,
        }
    }

    /// Return the connect-time frozen `ConnectionIdentitySnapshot` hash for an active SSH session (CR P1-03).
    pub fn get_ssh_connected_identity_hash(&self, session_id: &str) -> Option<String> {
        let rt = self.get_runtime(session_id).ok()?;
        match &rt.transport {
            SessionTransport::Ssh {
                connected_identity_hash,
                ..
            } => connected_identity_hash.lock().unwrap().clone(),
            SessionTransport::Local { .. }
            | SessionTransport::Serial { .. }
            | SessionTransport::TmuxControlPane { .. } => None,
        }
    }

    /// Return the monotonic SSH connection generation for an SSH session (used to detect
    /// reconnect/re-binding drift in frozen cluster targets).
    pub fn get_ssh_generation(&self, session_id: &str) -> Option<u64> {
        let rt = self.get_runtime(session_id).ok()?;
        match &rt.transport {
            SessionTransport::Ssh { generation, .. } => Some(generation.load(Ordering::Acquire)),
            SessionTransport::Local { .. }
            | SessionTransport::Serial { .. }
            | SessionTransport::TmuxControlPane { .. } => None,
        }
    }

    /// Return the independent SSH connection epoch for an SSH session (v0.6.1 P1-02).
    /// Increments on every new SSH handle binding AND on every disconnect/invalidation,
    /// including automatic reconnects that reuse the same worker `generation`.
    pub fn get_ssh_conn_epoch(&self, session_id: &str) -> Option<u64> {
        let rt = self.get_runtime(session_id).ok()?;
        match &rt.transport {
            SessionTransport::Ssh { ssh_conn_epoch, .. } => {
                Some(ssh_conn_epoch.load(Ordering::Acquire))
            }
            SessionTransport::Local { .. }
            | SessionTransport::Serial { .. }
            | SessionTransport::TmuxControlPane { .. } => None,
        }
    }

    /// Return the live SSH handle together with its current `ssh_conn_epoch` and optional `host_id`.
    /// Rejects non-running sessions or closed handles so callers (such as borrowed ephemeral PF)
    /// bind strictly to a single active connection epoch (v0.6.1 P1-05).
    pub fn get_ssh_handle_with_epoch(
        &self,
        session_id: &str,
    ) -> Option<(Arc<client::Handle<FlipSshHandler>>, u64, Option<String>)> {
        let rt = self.get_runtime(session_id).ok()?;
        let (running, host_id) = {
            let info = rt.info.lock().unwrap();
            (info.state == SessionState::Running, info.host_id.clone())
        };
        if !running {
            return None;
        }
        match &rt.transport {
            SessionTransport::Ssh {
                ssh_handle,
                ssh_conn_epoch,
                ..
            } => {
                let epoch = ssh_conn_epoch.load(Ordering::Acquire);
                let handle = ssh_handle.lock().unwrap().clone()?;
                if handle.is_closed() || ssh_conn_epoch.load(Ordering::Acquire) != epoch {
                    return None;
                }
                Some((handle, epoch, host_id))
            }
            SessionTransport::Local { .. }
            | SessionTransport::Serial { .. }
            | SessionTransport::TmuxControlPane { .. } => None,
        }
    }

    /// Register a virtual Flip terminal session backed by one pane of a remote `tmux -CC` client.
    /// Automatically wires Flip's native coalesced output pump, ring buffer, OSC block tracker,
    /// search, recording, and input/resize/close channels.
    #[allow(clippy::too_many_arguments)]
    pub fn open_tmux_control_pane_session(
        &self,
        host_id: String,
        title: String,
        binding: crate::tmux::TmuxSessionBinding,
        cols: u16,
        rows: u16,
        owner_window: Option<String>,
        private_mode: bool,
    ) -> FlipResult<(SessionInfo, TmuxControlPaneHandle)> {
        let session_id = new_uuid_v7();
        let c = cols.clamp(2, 1000);
        let r = rows.clamp(1, 500);
        let info = SessionInfo {
            session_id: session_id.clone(),
            kind: SessionKind::Ssh,
            title,
            shell: "tmux -CC".into(),
            cwd: None,
            host_id: Some(host_id),
            state: SessionState::Running,
            connection_stage: Some(ConnectionStage::Connected),
            exit_code: None,
            error: None,
            error_payload: None,
            negotiated_kex: None,
            auto_reconnect: false,
            reconnect_attempt: 0,
            cols: c,
            rows: r,
            pid: None,
            shell_integration_status: ShellIntegrationStatus::Active,
            recording_log_id: None,
            owner_window: owner_window.clone(),
            private_mode,
            program_status: None,
            program_status_message: None,
            program_status_updated_at_ms: None,
            tmux_binding: Some(binding),
            ssh_conn_epoch: 0,
            created_at: now_iso_utc(),
        };

        let buffer = Arc::new(SessionBuffer::new(DEFAULT_RING_CAPACITY));
        let (rt_input_tx, mut rt_input_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (pane_input_tx, pane_input_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (resize_tx, resize_rx) = mpsc::unbounded_channel::<(u16, u16)>();
        let input_queued_bytes = Arc::new(AtomicUsize::new(0));
        let inflight_bytes = Arc::new(AtomicUsize::new(0));
        let ack_notify = Arc::new(Notify::new());
        let attached_flag = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(Notify::new());
        let close_notify = Arc::new(Notify::new());
        let metrics = Arc::new(SessionMetrics::default());
        let store = self.store.lock().unwrap().clone();
        let mut osc_tracker =
            CoreOscTracker::new(session_id.clone(), None, ShellIntegrationStatus::Active);
        osc_tracker.set_private_mode(private_mode);
        osc_tracker.set_custom_lenses_source(Arc::clone(&self.custom_lenses));
        let prompt_input_dirty = osc_tracker.prompt_dirty_flag();
        let osc_post_tx = spawn_osc_post_worker();

        let rt = Arc::new(SessionRuntime {
            info: Mutex::new(info.clone()),
            buffer,
            transport: SessionTransport::TmuxControlPane {
                resize_tx: Mutex::new(resize_tx),
                close_notify: Arc::clone(&close_notify),
            },
            input_tx: Mutex::new(rt_input_tx),
            input_queued_bytes: Arc::clone(&input_queued_bytes),
            inflight_bytes,
            ack_notify,
            attached_flag,
            attach_seq: AtomicU64::new(0),
            owner_window: Mutex::new(owner_window),
            shutdown,
            logs: Mutex::new(VecDeque::new()),
            osc_tracker: Mutex::new(osc_tracker),
            prompt_input_dirty,
            osc_post_tx,
            status_notify: Arc::new(Notify::new()),
            recorder: Mutex::new(None),
            shell_persistence: self.shell_persistence.clone(),
            store,
            metrics: Arc::clone(&metrics),
            trzsz_detector: Mutex::new(TrzszDetector::new()),
            trzsz_active: Mutex::new(None),
            trzsz_hub: Arc::clone(&self.trzsz_hub),
        });

        self.sessions
            .lock()
            .unwrap()
            .insert(session_id.clone(), Arc::clone(&rt));

        emit_state_event(
            &self.events_tx,
            &rt,
            SessionState::Running,
            Some(ConnectionStage::Connected),
            None,
            None,
            None,
        );

        let (output_tx, raw_rx) = mpsc::channel::<Vec<u8>>(128);
        let pump_rt = Arc::clone(&rt);
        let pump_shell_tx = self.shell_events_tx.clone();
        tokio::spawn(run_raw_rx_coalesced_pump(raw_rx, pump_rt, pump_shell_tx));

        // Forward session writes while maintaining accurate input_queued_bytes & metrics accounting
        let q_bytes = Arc::clone(&input_queued_bytes);
        let m_bytes = Arc::clone(&metrics);
        let close_in = Arc::clone(&close_notify);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = close_in.notified() => break,
                    maybe_data = rt_input_rx.recv() => {
                        let Some(data) = maybe_data else { break };
                        let len = data.len();
                        q_bytes.fetch_sub(len, Ordering::AcqRel);
                        m_bytes.bytes_in.fetch_add(len as u64, Ordering::Relaxed);
                        if pane_input_tx.send(data).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        Ok((
            info,
            TmuxControlPaneHandle {
                session_id,
                output_tx,
                input_rx: pane_input_rx,
                resize_rx,
                close_notify,
            },
        ))
    }

    /// Transition a `tmux -CC` virtual pane session cleanly to `Exited` when remote tmux closes it.
    pub fn mark_tmux_control_pane_exited(&self, session_id: &str, detail: Option<String>) {
        let Ok(rt) = self.get_runtime(session_id) else {
            return;
        };
        {
            let mut info = rt.info.lock().unwrap();
            if info.state == SessionState::Closed || info.state == SessionState::Exited {
                return;
            }
            if let Some(ref mut binding) = info.tmux_binding {
                binding.post_exit_state = crate::tmux::TmuxPostExitState::DetachedAlive;
                binding.post_exit_detail = detail.clone();
            }
        }
        if let SessionTransport::TmuxControlPane { close_notify, .. } = &rt.transport {
            close_notify.notify_waiters();
        }
        let (dead_tx, _) = mpsc::unbounded_channel();
        *rt.input_tx.lock().unwrap() = dead_tx;
        emit_state_event(
            &self.events_tx,
            &rt,
            SessionState::Exited,
            Some(ConnectionStage::Disconnected),
            Some(0),
            detail,
            None,
        );
    }
}

impl SessionManager {
    /// Safely send `cd -- '<escaped>'\n` to a terminal session (v0.6.1 P1-03).
    /// Enforces:
    /// 1. No empty path, no NUL / CR / LF / ESC / C0 / C1 control characters;
    /// 2. `AutomatedGui` host-protection & tmux check (`StrictReadonly`, un-unlocked `Guarded`, tmux);
    /// 3. Session must be `Running`, not in alternate screen, and strictly at an idle shell prompt
    ///    (`ShellIntegrationStatus::Active`, fresh prompt, no running command, no uncommitted input).
    pub fn send_terminal_cd(&self, session_id: &str, target_dir: &str) -> FlipResult<()> {
        if target_dir.is_empty() {
            return Err(FlipError::InvalidArgument(
                "target directory cannot be empty".into(),
            ));
        }
        if target_dir
            .chars()
            .any(|c| c == '\0' || c == '\r' || c == '\n' || c == '\x1b' || c.is_control())
        {
            return Err(FlipError::InvalidArgument(
                "target directory contains forbidden control characters".into(),
            ));
        }

        // Enforce host protection (StrictReadonly & un-unlocked Guarded) + tmux guard
        self.check_input_protection(session_id, SessionInputActor::AutomatedGui)?;

        let rt = self.get_runtime(session_id)?;
        let (state, is_tmux) = {
            let info = rt.info.lock().unwrap();
            (info.state, info.tmux_binding.is_some())
        };
        if state != SessionState::Running {
            return Err(FlipError::InvalidArgument(
                "cannot cd: terminal session is not running".into(),
            ));
        }
        if is_tmux {
            return Err(FlipError::PolicyDenied {
                code: "TMUX_SESSION_AUTOMATED_INPUT_DENIED".into(),
                stage: "tmux".into(),
                message: "cannot cd automatically inside a tmux-attached session".into(),
            });
        }
        if rt.buffer.is_in_alt_screen() {
            return Err(FlipError::PolicyDenied {
                code: "TERMINAL_CD_NOT_IDLE".into(),
                stage: "terminal".into(),
                message: "cannot cd while an alternate-screen application is active".into(),
            });
        }
        if !lock_osc_tracker(&rt).is_at_idle_prompt() {
            return Err(FlipError::PolicyDenied {
                code: "TERMINAL_CD_NOT_IDLE".into(),
                stage: "terminal".into(),
                message: "cannot cd unless the shell is idle at an empty prompt with active shell integration".into(),
            });
        }

        let cmd = format!("cd -- {}\n", posix_single_quote(target_dir));
        self.send_input_with_actor(
            session_id,
            cmd.into_bytes(),
            SessionInputActor::AutomatedGui,
        )
    }

    /// Strict idle-prompt check for `Auto` mode PTY fallback (v0.4.0 P1-2):
    /// requires a live, non-private session that is NOT in alternate screen (`vim`/`top`),
    /// has active Shell Integration, has observed a fresh prompt (`OSC 133;A`), has no active
    /// running command block, and has no uncommitted user keystrokes since the prompt appeared.
    pub fn is_pty_idle_for_auto_fallback(&self, session_id: &str) -> bool {
        let Ok(rt) = self.get_runtime(session_id) else {
            return false;
        };
        let (running, private_mode, is_tmux) = {
            let info = rt.info.lock().unwrap();
            (
                info.state == SessionState::Running,
                info.private_mode,
                info.tmux_binding.is_some(),
            )
        };
        if !running || private_mode || is_tmux {
            return false;
        }
        if rt.buffer.is_in_alt_screen() {
            return false;
        }
        lock_osc_tracker(&rt).is_at_idle_prompt()
    }

    /// Return a live, NON-PRIVATE, NON-TMUX plain SSH PTY session for `host_id` (v0.6.0 P1-2).
    /// Used by `InteractivePty` / PTY Marker / implicit session reuse so automated commands NEVER
    /// implicitly target a `tmux`-attached tab.
    pub fn get_non_private_plain_pty_session_for_host(
        &self,
        host_id: &str,
    ) -> Option<(String, u64, Arc<client::Handle<FlipSshHandler>>)> {
        let candidates: Vec<Arc<SessionRuntime>> = {
            let map = self.sessions.lock().unwrap();
            map.values().cloned().collect()
        };
        for rt in candidates {
            let (matches_host, sid) = {
                let info = rt.info.lock().unwrap();
                (
                    info.kind == SessionKind::Ssh
                        && info.state == SessionState::Running
                        && !info.private_mode
                        && info.tmux_binding.is_none()
                        && info.host_id.as_deref() == Some(host_id),
                    info.session_id.clone(),
                )
            };
            if matches_host
                && let SessionTransport::Ssh {
                    ssh_handle,
                    generation,
                    ..
                } = &rt.transport
                && let Some(h) = ssh_handle.lock().unwrap().clone()
                && !h.is_closed()
            {
                return Some((sid, generation.load(Ordering::Acquire), h));
            }
        }
        None
    }

    /// Gracefully detach a `tmux`-attached Flip tab by closing ONLY its SSH PTY channel, then
    /// verifying remote `tmux` session liveness on the same SSH handle before disconnecting SSH.
    /// Works regardless of custom tmux prefix bindings or read-only (`-r`) attach mode.
    pub fn detach_tmux_session(&self, session_id: &str) -> FlipResult<()> {
        let rt = self.get_runtime(session_id)?;
        if rt.info.lock().unwrap().tmux_binding.is_none() {
            return Err(FlipError::InvalidArgument(
                "detach_tmux_session only applies to remote tmux-attached sessions".into(),
            ));
        }
        match &rt.transport {
            SessionTransport::Ssh { detach_request, .. } => {
                detach_request.notify_one();
                Ok(())
            }
            _ => Err(FlipError::InvalidArgument(
                "detach_tmux_session only applies to SSH sessions".into(),
            )),
        }
    }

    /// Return a live, NON-PRIVATE SSH handle for `host_id` together with its `(session_id, ssh_generation)`.
    /// Private sessions are strictly excluded so normal cluster tasks NEVER implicitly ride on a private
    /// session's SSH transport (v0.4.0 P1-3).
    pub fn get_non_private_ssh_handle_for_host(
        &self,
        host_id: &str,
    ) -> Option<(String, u64, Arc<client::Handle<FlipSshHandler>>)> {
        let candidates: Vec<Arc<SessionRuntime>> = {
            let map = self.sessions.lock().unwrap();
            map.values().cloned().collect()
        };
        for rt in candidates {
            let (matches_host, sid) = {
                let info = rt.info.lock().unwrap();
                (
                    info.kind == SessionKind::Ssh
                        && info.state == SessionState::Running
                        && !info.private_mode
                        && info.host_id.as_deref() == Some(host_id),
                    info.session_id.clone(),
                )
            };
            if matches_host
                && let SessionTransport::Ssh {
                    ssh_handle,
                    generation,
                    ..
                } = &rt.transport
                && let Some(h) = ssh_handle.lock().unwrap().clone()
                && !h.is_closed()
            {
                return Some((sid, generation.load(Ordering::Acquire), h));
            }
        }
        None
    }

    /// Return a live, NON-PRIVATE SSH handle for `host_id` whose connect-time frozen identity hash
    /// strictly matches `expected_identity_hash` (CR P1-03).
    /// Prevents borrowing an open connection to Server A after host record `host_id` was edited to Server B.
    pub fn get_non_private_ssh_handle_for_host_with_identity(
        &self,
        host_id: &str,
        expected_identity_hash: &str,
    ) -> Option<(String, u64, Arc<client::Handle<FlipSshHandler>>)> {
        let candidates: Vec<Arc<SessionRuntime>> = {
            let map = self.sessions.lock().unwrap();
            map.values().cloned().collect()
        };
        for rt in candidates {
            let (matches_host, sid) = {
                let info = rt.info.lock().unwrap();
                (
                    info.kind == SessionKind::Ssh
                        && info.state == SessionState::Running
                        && !info.private_mode
                        && info.host_id.as_deref() == Some(host_id),
                    info.session_id.clone(),
                )
            };
            if matches_host
                && let SessionTransport::Ssh {
                    ssh_handle,
                    connected_identity_hash,
                    generation,
                    ..
                } = &rt.transport
                && connected_identity_hash.lock().unwrap().as_deref()
                    == Some(expected_identity_hash)
                && let Some(h) = ssh_handle.lock().unwrap().clone()
                && !h.is_closed()
            {
                return Some((sid, generation.load(Ordering::Acquire), h));
            }
        }
        None
    }

    /// Return any live SSH handle currently held by a `Running` SSH session for `host_id`.
    pub fn get_ssh_handle_for_host(
        &self,
        host_id: &str,
    ) -> Option<Arc<client::Handle<FlipSshHandler>>> {
        self.get_non_private_ssh_handle_for_host(host_id)
            .map(|(_, _, h)| h)
    }

    /// Force-disconnect a half-open zombie SSH session detected by active ping probing (v0.3 M1).
    /// Increments the worker generation, signals the old SSH worker to exit cleanly without
    /// mutating state, tears down stale handles with a bounded timeout, and transitions state
    /// to `Starting / Reconnecting` so the recovery orchestrator can immediately reconnect.
    pub fn force_disconnect_zombie_session(
        &self,
        session_id: &str,
        reason: &str,
    ) -> FlipResult<()> {
        let rt = self.get_runtime(session_id)?;
        let stale_handle = match &rt.transport {
            SessionTransport::Ssh {
                cancel,
                generation,
                ssh_handle,
                connected_identity_hash,
                chain_guard,
                pool_lease,
                ..
            } => {
                self.retire_ssh_prompts(session_id, generation);
                let old_cancel = {
                    let mut guard = cancel.lock().unwrap();
                    std::mem::replace(&mut *guard, Arc::new(Notify::new()))
                };
                old_cancel.notify_waiters();
                if let Some(lease) = pool_lease.lock().unwrap().take() {
                    lease.invalidate_transport();
                    lease.release_now();
                    *chain_guard.lock().unwrap() = None;
                } else if let Some(cg) = chain_guard.lock().unwrap().take() {
                    cg.teardown_now();
                }
                *connected_identity_hash.lock().unwrap() = None;
                let h = ssh_handle.lock().unwrap().take();
                if let Some(ref handle) = h {
                    self.transport_pool().evict_handle(handle);
                }
                invalidate_ssh_conn_epoch_and_aux_sftp(&rt);
                h
            }
            _ => {
                return Err(FlipError::InvalidArgument(
                    "force_disconnect_zombie_session only applies to SSH sessions".into(),
                ));
            }
        };

        if let Some(h) = stale_handle {
            tokio::spawn(async move {
                let _ = tokio::time::timeout(
                    Duration::from_millis(500),
                    h.disconnect(
                        russh::Disconnect::ByApplication,
                        "zombie ssh connection detected",
                        "en",
                    ),
                )
                .await;
            });
        }

        let entry = ConnectionLogEntry {
            ts: now_iso_utc(),
            stage: ConnectionStage::Reconnecting,
            level: "warn".into(),
            message: format!("Zombie SSH connection detected after wake/network change: {reason}"),
        };
        {
            let mut q = rt.logs.lock().unwrap();
            if q.len() >= MAX_CONNECTION_LOGS {
                q.pop_front();
            }
            q.push_back(entry.clone());
        }
        let _ = self.logs_tx.send(SessionLogEvent {
            session_id: session_id.to_string(),
            entry,
        });

        emit_state_event(
            &self.events_tx,
            &rt,
            SessionState::Starting,
            Some(ConnectionStage::Reconnecting),
            None,
            Some(reason.to_string()),
            None,
        );
        Ok(())
    }

    pub async fn collect_session_host_stats(
        &self,
        session_id: &str,
    ) -> FlipResult<RemoteHostStats> {
        let handle = self.get_ssh_handle(session_id).ok_or_else(|| {
            FlipError::InvalidArgument("session does not have an active SSH connection".into())
        })?;
        collect_ssh_host_stats(&handle).await
    }

    pub fn has_running_ssh_for_host(&self, host_id: &str) -> bool {
        self.sessions.lock().unwrap().values().any(|rt| {
            let info = rt.info.lock().unwrap();
            info.kind == SessionKind::Ssh
                && info.host_id.as_deref() == Some(host_id)
                && matches!(info.state, SessionState::Starting | SessionState::Running)
        })
    }

    pub fn respond_auth_prompt(
        &self,
        request_id: &str,
        response: AuthPromptResponse,
    ) -> FlipResult<()> {
        let entry = self.pending_prompts.lock().unwrap().remove(request_id);
        match entry {
            Some((_sid, tx)) => {
                let _ = tx.send(response);
                Ok(())
            }
            None => Err(FlipError::NotFound(format!(
                "auth prompt not found or already resolved: {request_id}"
            ))),
        }
    }

    pub fn get_connection_logs(&self, session_id: &str) -> FlipResult<Vec<ConnectionLogEntry>> {
        let rt = self.get_runtime(session_id)?;
        Ok(rt.logs.lock().unwrap().iter().cloned().collect())
    }

    // =========================================================================
    // Local PTY Session
    // =========================================================================

    pub fn create_local_session(&self, mut opts: LocalPtyOptions) -> FlipResult<SessionInfo> {
        if opts.enable_shell_integration && opts.integration_assets.is_none() {
            opts.integration_assets = self.integration_assets.lock().unwrap().clone();
        }
        let spawned = spawn_local_pty(&opts)?;
        let session_id = new_uuid_v7();
        let shell_name = Path::new(&spawned.shell_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("shell")
            .to_string();

        let initial_si_status = if !opts.enable_shell_integration {
            ShellIntegrationStatus::Disabled
        } else if opts.integration_assets.is_none() {
            ShellIntegrationStatus::Unsupported
        } else {
            match shell_name.as_str() {
                "zsh" | "bash" | "fish" => ShellIntegrationStatus::Injecting,
                "sh" | "dash" | "ash" | "ksh" | "tcsh" | "csh" => {
                    if opts.skip_runtime_shells || spawned.runtime_init_cmd.is_none() {
                        ShellIntegrationStatus::Unsupported
                    } else {
                        ShellIntegrationStatus::Injecting
                    }
                }
                _ => ShellIntegrationStatus::Unsupported,
            }
        };

        let info = SessionInfo {
            session_id: session_id.clone(),
            kind: SessionKind::Local,
            title: shell_name,
            shell: spawned.shell_path.clone(),
            cwd: opts.cwd.clone(),
            host_id: None,
            state: SessionState::Running,
            connection_stage: None,
            exit_code: None,
            error: None,
            error_payload: None,
            negotiated_kex: None,
            auto_reconnect: false,
            reconnect_attempt: 0,
            cols: opts.cols.clamp(2, 1000),
            rows: opts.rows.clamp(1, 500),
            pid: spawned.pid,
            shell_integration_status: initial_si_status,
            recording_log_id: None,
            owner_window: None,
            private_mode: opts.private_mode,
            program_status: None,
            program_status_message: None,
            program_status_updated_at_ms: None,
            tmux_binding: None,
            ssh_conn_epoch: 0,
            created_at: now_iso_utc(),
        };

        let buffer = Arc::new(SessionBuffer::new(DEFAULT_RING_CAPACITY));
        let (input_tx, mut input_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let input_queued_bytes = Arc::new(AtomicUsize::new(0));
        let inflight_bytes = Arc::new(AtomicUsize::new(0));
        let ack_notify = Arc::new(Notify::new());
        let attached_flag = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(Notify::new());
        let killer = spawned.child.clone_killer();
        let metrics = Arc::new(SessionMetrics::default());
        let store = self.store.lock().unwrap().clone();
        let mut osc_tracker = CoreOscTracker::new(session_id.clone(), None, initial_si_status);
        osc_tracker.set_private_mode(opts.private_mode);
        osc_tracker.set_custom_lenses_source(Arc::clone(&self.custom_lenses));
        let prompt_input_dirty = osc_tracker.prompt_dirty_flag();
        let osc_post_tx = spawn_osc_post_worker();

        let rt = Arc::new(SessionRuntime {
            info: Mutex::new(info.clone()),
            buffer: Arc::clone(&buffer),
            transport: SessionTransport::Local {
                master: Mutex::new(spawned.master),
                master_fd: spawned.master_fd,
                killer: Mutex::new(Some(killer)),
            },
            input_tx: Mutex::new(input_tx),
            input_queued_bytes: Arc::clone(&input_queued_bytes),
            inflight_bytes: Arc::clone(&inflight_bytes),
            ack_notify: Arc::clone(&ack_notify),
            attached_flag: Arc::clone(&attached_flag),
            attach_seq: AtomicU64::new(0),
            owner_window: Mutex::new(None),
            shutdown: Arc::clone(&shutdown),
            logs: Mutex::new(VecDeque::new()),
            osc_tracker: Mutex::new(osc_tracker),
            prompt_input_dirty,
            osc_post_tx,
            status_notify: Arc::new(Notify::new()),
            recorder: Mutex::new(None),
            shell_persistence: self.shell_persistence.clone(),
            store,
            metrics: Arc::clone(&metrics),
            trzsz_detector: Mutex::new(TrzszDetector::new()),
            trzsz_active: Mutex::new(None),
            trzsz_hub: Arc::clone(&self.trzsz_hub),
        });

        self.sessions
            .lock()
            .unwrap()
            .insert(session_id.clone(), Arc::clone(&rt));

        // Auto-start recording ONLY if explicitly enabled in settings (default OFF, §6.10) and NOT private
        if !opts.private_mode
            && let Some(ref st) = self.store.lock().unwrap().clone()
            && let Ok(cfg) = st.get_settings()
            && cfg.recording.enabled
        {
            let _ = self.start_recording(&session_id, None, None);
        }

        let events_tx = self.events_tx.clone();
        emit_state_event(
            &events_tx,
            &rt,
            SessionState::Running,
            None,
            None,
            None,
            None,
        );

        // Runtime injection for sh/tcsh after prompt settles (§6.5)
        if let Some(init_cmd) = spawned.runtime_init_cmd {
            let init_rt = Arc::clone(&rt);
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(180)) => {
                        let bytes = init_cmd.into_bytes();
                        let len = bytes.len();
                        init_rt.input_queued_bytes.fetch_add(len, Ordering::AcqRel);
                        if init_rt.input_tx.lock().unwrap().send(bytes).is_err() {
                            init_rt.input_queued_bytes.fetch_sub(len, Ordering::AcqRel);
                        }
                    }
                    _ = init_rt.shutdown.notified() => {}
                }
            });
        }

        // 1. Writer task: chunked 64 KiB writes from the 1 MiB bounded input queue.
        let mut pty_writer = spawned.writer;
        let writer_queued = Arc::clone(&input_queued_bytes);
        let writer_metrics = Arc::clone(&metrics);
        let writer_handle = tokio::task::spawn_blocking(move || {
            while let Some(data) = input_rx.blocking_recv() {
                let len = data.len();
                let mut offset = 0;
                while offset < len {
                    let end = (offset + INPUT_WRITE_CHUNK_BYTES).min(len);
                    if pty_writer.write_all(&data[offset..end]).is_err() {
                        writer_queued.fetch_sub(len, Ordering::AcqRel);
                        return;
                    }
                    offset = end;
                }
                let _ = pty_writer.flush();
                writer_queued.fetch_sub(len, Ordering::AcqRel);
                writer_metrics
                    .bytes_in
                    .fetch_add(len as u64, Ordering::Relaxed);
            }
        });

        // 2. OS PTY blocking reader -> bounded staging channel.
        let (raw_tx, raw_rx) = mpsc::channel::<Vec<u8>>(16);
        let mut pty_reader = spawned.reader;
        let reader_io_handle = tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match pty_reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if raw_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        // 3. Async output batcher + OSC tracker + ack-driven backpressure pump (8ms coalescing).
        let pump_rt = Arc::clone(&rt);
        let pump_shell_tx = self.shell_events_tx.clone();
        let pump_handle = tokio::spawn(run_raw_rx_coalesced_pump(raw_rx, pump_rt, pump_shell_tx));

        // 4. Child exit waiter + panic-isolating supervisor.
        let mut child = spawned.child;
        let exit_handle = tokio::task::spawn_blocking(move || match child.wait() {
            Ok(status) => Some(status.exit_code() as i32),
            Err(_) => None,
        });

        let sup_rt = Arc::clone(&rt);
        let sup_events = self.events_tx.clone();
        let sup_data_dir = self.data_dir.lock().unwrap().clone();
        tokio::spawn(async move {
            let (io_res, pump_res, exit_res) =
                tokio::join!(reader_io_handle, pump_handle, exit_handle);
            // Close input_tx once the PTY child & reader finish so `writer_handle`
            // unblocks immediately on natural exit (not only on `close_session`).
            {
                let (dead_tx, _) = mpsc::unbounded_channel();
                *sup_rt.input_tx.lock().unwrap() = dead_tx;
            }
            let writer_res = writer_handle.await;

            let panic_msg = [&io_res, &pump_res, &writer_res]
                .into_iter()
                .find_map(|r| {
                    r.as_ref()
                        .err()
                        .map(|e| format!("session task failed: {e}"))
                })
                .or_else(|| {
                    exit_res
                        .as_ref()
                        .err()
                        .map(|e| format!("session exit monitor failed: {e}"))
                });

            if sup_rt.info.lock().unwrap().state == SessionState::Closed {
                return;
            }

            if let Some(err_str) = panic_msg {
                finalize_session_recorder(&sup_rt, None, sup_data_dir.as_ref(), None);
                tracing::error!(session_id = %sup_rt.info.lock().unwrap().session_id, error = %err_str, "isolated session task failure");
                let payload = FlipError::Pty(err_str.clone()).to_payload();
                emit_state_event(
                    &sup_events,
                    &sup_rt,
                    SessionState::Failed,
                    None,
                    None,
                    Some(err_str),
                    Some(payload),
                );
            } else {
                let code = exit_res.ok().flatten();
                finalize_session_recorder(&sup_rt, None, sup_data_dir.as_ref(), code);
                emit_state_event(
                    &sup_events,
                    &sup_rt,
                    SessionState::Exited,
                    None,
                    code,
                    None,
                    None,
                );
            }
        });

        Ok(rt.info.lock().unwrap().clone())
    }

    /// Spawn a Mosh UDP roaming shell session using a saved Host's configuration.
    pub fn create_mosh_session(&self, req: MoshConnectRequest) -> FlipResult<SessionInfo> {
        let store = self
            .store
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| FlipError::Storage("SessionManager store not attached".into()))?;
        let spec = build_mosh_launch_spec(&store, &req)?;
        self.create_command_pty_session(
            SessionKind::Mosh,
            spec.title,
            &spec.program,
            &spec.args,
            &spec.env,
            None,
            Some(req.host_id),
            req.cols,
            req.rows,
            req.private_mode,
        )
    }

    /// Spawn a local Docker or Kubernetes exec PTY session.
    pub fn create_container_session(&self, req: ContainerExecRequest) -> FlipResult<SessionInfo> {
        let (program, args, title) = build_container_exec_command(&req)?;
        self.create_command_pty_session(
            SessionKind::Container,
            title,
            &program,
            &args,
            &[],
            None,
            None,
            req.cols,
            req.rows,
            req.private_mode,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_command_pty_session(
        &self,
        kind: SessionKind,
        title: String,
        program: &str,
        args: &[String],
        env: &[(String, String)],
        cwd: Option<&str>,
        host_id: Option<String>,
        cols: u16,
        rows: u16,
        private_mode: bool,
    ) -> FlipResult<SessionInfo> {
        let spawned = spawn_command_pty(program, args, env, cwd, cols, rows)?;
        let session_id = new_uuid_v7();
        let info = SessionInfo {
            session_id: session_id.clone(),
            kind,
            title,
            shell: spawned.shell_path.clone(),
            cwd: cwd.map(|s| s.to_string()),
            host_id: host_id.clone(),
            state: SessionState::Running,
            connection_stage: None,
            exit_code: None,
            error: None,
            error_payload: None,
            negotiated_kex: None,
            auto_reconnect: false,
            reconnect_attempt: 0,
            cols: cols.clamp(2, 1000),
            rows: rows.clamp(1, 500),
            pid: spawned.pid,
            shell_integration_status: ShellIntegrationStatus::Unsupported,
            recording_log_id: None,
            owner_window: None,
            private_mode,
            program_status: None,
            program_status_message: None,
            program_status_updated_at_ms: None,
            tmux_binding: None,
            ssh_conn_epoch: 0,
            created_at: now_iso_utc(),
        };

        let buffer = Arc::new(SessionBuffer::new(DEFAULT_RING_CAPACITY));
        let (input_tx, mut input_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let input_queued_bytes = Arc::new(AtomicUsize::new(0));
        let inflight_bytes = Arc::new(AtomicUsize::new(0));
        let ack_notify = Arc::new(Notify::new());
        let attached_flag = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(Notify::new());
        let killer = spawned.child.clone_killer();
        let metrics = Arc::new(SessionMetrics::default());
        let store = self.store.lock().unwrap().clone();
        let mut osc_tracker = CoreOscTracker::new(
            session_id.clone(),
            host_id,
            ShellIntegrationStatus::Unsupported,
        );
        osc_tracker.set_private_mode(private_mode);
        osc_tracker.set_custom_lenses_source(Arc::clone(&self.custom_lenses));
        let prompt_input_dirty = osc_tracker.prompt_dirty_flag();
        let osc_post_tx = spawn_osc_post_worker();

        let rt = Arc::new(SessionRuntime {
            info: Mutex::new(info.clone()),
            buffer,
            transport: SessionTransport::Local {
                master: Mutex::new(spawned.master),
                master_fd: spawned.master_fd,
                killer: Mutex::new(Some(killer)),
            },
            input_tx: Mutex::new(input_tx),
            input_queued_bytes: Arc::clone(&input_queued_bytes),
            inflight_bytes,
            ack_notify,
            attached_flag,
            attach_seq: AtomicU64::new(0),
            owner_window: Mutex::new(None),
            shutdown,
            logs: Mutex::new(VecDeque::new()),
            osc_tracker: Mutex::new(osc_tracker),
            prompt_input_dirty,
            osc_post_tx,
            status_notify: Arc::new(Notify::new()),
            recorder: Mutex::new(None),
            shell_persistence: self.shell_persistence.clone(),
            store,
            metrics: Arc::clone(&metrics),
            trzsz_detector: Mutex::new(TrzszDetector::new()),
            trzsz_active: Mutex::new(None),
            trzsz_hub: Arc::clone(&self.trzsz_hub),
        });

        self.sessions
            .lock()
            .unwrap()
            .insert(session_id.clone(), Arc::clone(&rt));

        if !private_mode
            && let Some(ref st) = self.store.lock().unwrap().clone()
            && let Ok(cfg) = st.get_settings()
            && cfg.recording.enabled
        {
            let _ = self.start_recording(&session_id, None, None);
        }

        let events_tx = self.events_tx.clone();
        emit_state_event(
            &events_tx,
            &rt,
            SessionState::Running,
            None,
            None,
            None,
            None,
        );

        let mut pty_writer = spawned.writer;
        let writer_queued = Arc::clone(&input_queued_bytes);
        let writer_metrics = Arc::clone(&metrics);
        let writer_handle = tokio::task::spawn_blocking(move || {
            while let Some(data) = input_rx.blocking_recv() {
                let len = data.len();
                let mut offset = 0;
                while offset < len {
                    let end = (offset + INPUT_WRITE_CHUNK_BYTES).min(len);
                    if pty_writer.write_all(&data[offset..end]).is_err() {
                        writer_queued.fetch_sub(len, Ordering::AcqRel);
                        return;
                    }
                    offset = end;
                }
                let _ = pty_writer.flush();
                writer_queued.fetch_sub(len, Ordering::AcqRel);
                writer_metrics
                    .bytes_in
                    .fetch_add(len as u64, Ordering::Relaxed);
            }
        });

        let (raw_tx, raw_rx) = mpsc::channel::<Vec<u8>>(16);
        let mut pty_reader = spawned.reader;
        let reader_io_handle = tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match pty_reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if raw_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        let pump_rt = Arc::clone(&rt);
        let pump_shell_tx = self.shell_events_tx.clone();
        let pump_handle = tokio::spawn(run_raw_rx_coalesced_pump(raw_rx, pump_rt, pump_shell_tx));

        let mut child = spawned.child;
        let exit_handle = tokio::task::spawn_blocking(move || match child.wait() {
            Ok(status) => Some(status.exit_code() as i32),
            Err(_) => None,
        });

        let sup_rt = Arc::clone(&rt);
        let sup_events = self.events_tx.clone();
        let sup_data_dir = self.data_dir.lock().unwrap().clone();
        tokio::spawn(async move {
            let (_io_res, _pump_res, exit_res) =
                tokio::join!(reader_io_handle, pump_handle, exit_handle);
            {
                let (dead_tx, _) = mpsc::unbounded_channel();
                *sup_rt.input_tx.lock().unwrap() = dead_tx;
            }
            let _writer_res = writer_handle.await;
            if sup_rt.info.lock().unwrap().state == SessionState::Closed {
                return;
            }
            let code = exit_res.ok().flatten();
            finalize_session_recorder(&sup_rt, None, sup_data_dir.as_ref(), code);
            emit_state_event(
                &sup_events,
                &sup_rt,
                SessionState::Exited,
                None,
                code,
                None,
                None,
            );
        });

        Ok(rt.info.lock().unwrap().clone())
    }

    /// Open a POSIX serial console session (`/dev/cu.*`) integrated into SessionManager.
    #[cfg(unix)]
    pub fn create_serial_session(&self, req: SerialConnectRequest) -> FlipResult<SessionInfo> {
        use std::os::fd::AsRawFd;

        let (mut ser_reader, mut ser_writer) = open_serial_port(&req)?;
        let session_id = new_uuid_v7();
        let dev_name = Path::new(&req.port_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&req.port_path);
        let info = SessionInfo {
            session_id: session_id.clone(),
            kind: SessionKind::Serial,
            title: format!("{dev_name} ({})", req.baud_rate),
            shell: format!("{} @ {}", req.port_path, req.baud_rate),
            cwd: None,
            host_id: None,
            state: SessionState::Running,
            connection_stage: None,
            exit_code: None,
            error: None,
            error_payload: None,
            negotiated_kex: None,
            auto_reconnect: false,
            reconnect_attempt: 0,
            cols: req.cols.clamp(2, 1000),
            rows: req.rows.clamp(1, 500),
            pid: None,
            shell_integration_status: ShellIntegrationStatus::Unsupported,
            recording_log_id: None,
            owner_window: None,
            private_mode: req.private_mode,
            program_status: None,
            program_status_message: None,
            program_status_updated_at_ms: None,
            tmux_binding: None,
            ssh_conn_epoch: 0,
            created_at: now_iso_utc(),
        };

        let buffer = Arc::new(SessionBuffer::new(DEFAULT_RING_CAPACITY));
        let (input_tx, mut input_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let input_queued_bytes = Arc::new(AtomicUsize::new(0));
        let inflight_bytes = Arc::new(AtomicUsize::new(0));
        let ack_notify = Arc::new(Notify::new());
        let attached_flag = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(Notify::new());
        let stop_flag = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(SessionMetrics::default());
        let store = self.store.lock().unwrap().clone();
        let mut osc_tracker = CoreOscTracker::new(
            session_id.clone(),
            None,
            ShellIntegrationStatus::Unsupported,
        );
        osc_tracker.set_private_mode(req.private_mode);
        osc_tracker.set_custom_lenses_source(Arc::clone(&self.custom_lenses));
        let prompt_input_dirty = osc_tracker.prompt_dirty_flag();
        let osc_post_tx = spawn_osc_post_worker();

        let rt = Arc::new(SessionRuntime {
            info: Mutex::new(info.clone()),
            buffer,
            transport: SessionTransport::Serial {
                stop_flag: Arc::clone(&stop_flag),
            },
            input_tx: Mutex::new(input_tx),
            input_queued_bytes: Arc::clone(&input_queued_bytes),
            inflight_bytes,
            ack_notify,
            attached_flag,
            attach_seq: AtomicU64::new(0),
            owner_window: Mutex::new(None),
            shutdown,
            logs: Mutex::new(VecDeque::new()),
            osc_tracker: Mutex::new(osc_tracker),
            prompt_input_dirty,
            osc_post_tx,
            status_notify: Arc::new(Notify::new()),
            recorder: Mutex::new(None),
            shell_persistence: self.shell_persistence.clone(),
            store,
            metrics: Arc::clone(&metrics),
            trzsz_detector: Mutex::new(TrzszDetector::new()),
            trzsz_active: Mutex::new(None),
            trzsz_hub: Arc::clone(&self.trzsz_hub),
        });

        self.sessions
            .lock()
            .unwrap()
            .insert(session_id.clone(), Arc::clone(&rt));

        if !req.private_mode
            && let Some(ref st) = self.store.lock().unwrap().clone()
            && let Ok(cfg) = st.get_settings()
            && cfg.recording.enabled
        {
            let _ = self.start_recording(&session_id, None, None);
        }

        let events_tx = self.events_tx.clone();
        emit_state_event(
            &events_tx,
            &rt,
            SessionState::Running,
            None,
            None,
            None,
            None,
        );

        let writer_queued = Arc::clone(&input_queued_bytes);
        let writer_metrics = Arc::clone(&metrics);
        let writer_stop = Arc::clone(&stop_flag);
        let writer_handle = tokio::task::spawn_blocking(move || {
            while let Some(data) = input_rx.blocking_recv() {
                if writer_stop.load(Ordering::Acquire) {
                    writer_queued.fetch_sub(data.len(), Ordering::AcqRel);
                    break;
                }
                let len = data.len();
                if ser_writer.write_all(&data).is_err() {
                    writer_queued.fetch_sub(len, Ordering::AcqRel);
                    break;
                }
                let _ = ser_writer.flush();
                writer_queued.fetch_sub(len, Ordering::AcqRel);
                writer_metrics
                    .bytes_in
                    .fetch_add(len as u64, Ordering::Relaxed);
            }
        });

        let (raw_tx, raw_rx) = mpsc::channel::<Vec<u8>>(16);
        let reader_stop = Arc::clone(&stop_flag);
        let reader_io_handle = tokio::task::spawn_blocking(move || {
            let fd = ser_reader.as_raw_fd();
            let mut buf = vec![0u8; 4096];
            while !reader_stop.load(Ordering::Acquire) {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if rc == 0 {
                    continue;
                }
                if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
                    && (pfd.revents & libc::POLLIN) == 0
                {
                    break;
                }
                match ser_reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if raw_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        let pump_rt = Arc::clone(&rt);
        let pump_shell_tx = self.shell_events_tx.clone();
        let pump_handle = tokio::spawn(run_raw_rx_coalesced_pump(raw_rx, pump_rt, pump_shell_tx));

        let sup_rt = Arc::clone(&rt);
        let sup_events = self.events_tx.clone();
        let sup_data_dir = self.data_dir.lock().unwrap().clone();
        tokio::spawn(async move {
            let (_io_res, _pump_res) = tokio::join!(reader_io_handle, pump_handle);
            {
                let (dead_tx, _) = mpsc::unbounded_channel();
                *sup_rt.input_tx.lock().unwrap() = dead_tx;
            }
            let _ = writer_handle.await;
            if sup_rt.info.lock().unwrap().state == SessionState::Closed {
                return;
            }
            finalize_session_recorder(&sup_rt, None, sup_data_dir.as_ref(), Some(0));
            emit_state_event(
                &sup_events,
                &sup_rt,
                SessionState::Exited,
                None,
                Some(0),
                None,
                None,
            );
        });

        Ok(rt.info.lock().unwrap().clone())
    }

    // =========================================================================
    // Unified Session Control (Local + SSH)
    // =========================================================================

    pub fn list_sessions(&self) -> Vec<SessionInfo> {
        let guard = self.sessions.lock().unwrap();
        let mut list: Vec<SessionInfo> = guard
            .values()
            .map(|rt| rt.info.lock().unwrap().clone())
            .collect();
        list.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        list
    }

    pub fn get_session(&self, session_id: &str) -> FlipResult<SessionInfo> {
        let rt = self.get_runtime(session_id)?;
        let info = rt.info.lock().unwrap().clone();
        Ok(info)
    }

    pub fn session_output_offset(&self, session_id: &str) -> FlipResult<u64> {
        let rt = self.get_runtime(session_id)?;
        Ok(rt.buffer.total_bytes_written())
    }

    pub fn read_output_since(
        &self,
        session_id: &str,
        offset: u64,
    ) -> FlipResult<(Vec<u8>, u64, bool)> {
        let rt = self.get_runtime(session_id)?;
        Ok(rt.buffer.peek_since_offset(offset))
    }

    /// Read recent terminal output text bounded by BOTH `max_lines` and `max_bytes` (§6.16A).
    pub fn read_terminal_tail(
        &self,
        session_id: &str,
        max_lines: usize,
        max_bytes: usize,
    ) -> FlipResult<(String, bool)> {
        let rt = self.get_runtime(session_id)?;
        let (bytes, _total, mut truncated) = rt.buffer.peek_recent_bytes(max_bytes.max(1));
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if max_lines > 0 {
            let lines: Vec<&str> = text.lines().collect();
            if lines.len() > max_lines {
                truncated = true;
                let kept = lines[lines.len() - max_lines..].join("\n");
                return Ok((kept, truncated));
            }
        }
        Ok((text, truncated))
    }

    /// Read recent terminal output text bounded by BOTH `max_lines` and `max_bytes`,
    /// returning `(text, next_offset, truncated)` atomically from a single buffer lock.
    pub fn read_terminal_tail_with_offset(
        &self,
        session_id: &str,
        max_lines: usize,
        max_bytes: usize,
    ) -> FlipResult<(String, u64, bool)> {
        let rt = self.get_runtime(session_id)?;
        let (bytes, total, mut truncated) = rt.buffer.peek_recent_bytes(max_bytes.max(1));
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if max_lines > 0 {
            let lines: Vec<&str> = text.lines().collect();
            if lines.len() > max_lines {
                truncated = true;
                let kept = lines[lines.len() - max_lines..].join("\n");
                return Ok((kept, total, truncated));
            }
        }
        Ok((text, total, truncated))
    }

    /// Read incremental terminal output written since `since_offset`, bounded by `max_lines` and `max_bytes`.
    /// Returns `(text, next_offset, gap_truncated, size_truncated)`.
    pub fn read_terminal_since(
        &self,
        session_id: &str,
        since_offset: u64,
        max_lines: usize,
        max_bytes: usize,
    ) -> FlipResult<(String, u64, bool, bool)> {
        let rt = self.get_runtime(session_id)?;
        let (bytes, total, gap_truncated) = rt.buffer.peek_since_offset(since_offset);
        let cap = max_bytes.max(1);
        let (sliced, mut size_truncated) = if bytes.len() > cap {
            (&bytes[bytes.len() - cap..], true)
        } else {
            (&bytes[..], false)
        };
        let text = String::from_utf8_lossy(sliced).into_owned();
        if max_lines > 0 {
            let lines: Vec<&str> = text.lines().collect();
            if lines.len() > max_lines {
                size_truncated = true;
                let kept = lines[lines.len() - max_lines..].join("\n");
                return Ok((kept, total, gap_truncated, size_truncated));
            }
        }
        Ok((text, total, gap_truncated, size_truncated))
    }

    /// Event-driven read-only wait for a terminal session condition (`prompt`, `idle`, `exit`,
    /// `status_change`, or `pattern`) without polling or injecting characters (v0.5.1 M3).
    pub async fn wait_for_session(
        &self,
        session_id: &str,
        condition: WaitForSessionCondition,
        idle_ms: u64,
        deadline: Instant,
        max_tail_bytes: usize,
    ) -> FlipResult<WaitForSessionOutcome> {
        self.wait_for_session_with_options(
            session_id,
            condition,
            idle_ms,
            deadline,
            max_tail_bytes,
            WaitForSessionOptions::default(),
        )
        .await
    }

    /// Extended event-driven wait supporting incremental `since_offset` and regex `pattern` expect.
    pub async fn wait_for_session_with_options(
        &self,
        session_id: &str,
        condition: WaitForSessionCondition,
        idle_ms: u64,
        deadline: Instant,
        max_tail_bytes: usize,
        options: WaitForSessionOptions,
    ) -> FlipResult<WaitForSessionOutcome> {
        let rt = self.get_runtime(session_id)?;
        if rt.info.lock().unwrap().private_mode {
            return Err(FlipError::SessionNotFound(format!(
                "session '{session_id}' not found"
            )));
        }
        let compiled_pattern = match options
            .pattern
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(pat) => {
                let re = regex::RegexBuilder::new(pat)
                    .size_limit(128 * 1024)
                    .dfa_size_limit(256 * 1024)
                    .build()
                    .map_err(|e| {
                        FlipError::InvalidArgument(format!("invalid expect regex pattern: {e}"))
                    })?;
                Some(re)
            }
            None => {
                if condition == WaitForSessionCondition::Pattern {
                    return Err(FlipError::InvalidArgument(
                        "pattern is required when until='pattern'".into(),
                    ));
                }
                None
            }
        };

        let started = Instant::now();
        let idle_dur = Duration::from_millis(idle_ms.clamp(100, 60_000));
        let tail_cap = max_tail_bytes.clamp(256, 65_536);
        let base_offset = options
            .since_offset
            .unwrap_or_else(|| rt.buffer.total_bytes_written());

        let (initial_finished_seq, initial_prog_seq) = {
            let tracker = lock_osc_tracker(&rt);
            (
                tracker.last_finished_block_seq(),
                tracker.program_status_seq(),
            )
        };

        let status_notify = Arc::clone(&rt.status_notify);
        let output_notify = rt.buffer.output_notify();
        let shutdown = Arc::clone(&rt.shutdown);

        let mut satisfied = false;
        let mut timed_out = false;
        let mut matched_pattern = false;
        let mut matched_line: Option<String> = None;
        let reason: String;
        const PATTERN_SCAN_CAP: usize = 128 * 1024;

        loop {
            // Register notification listeners BEFORE inspecting state to avoid missed wakeups.
            let status_fut = status_notify.notified();
            let output_fut = output_notify.notified();
            let shutdown_fut = shutdown.notified();
            tokio::pin!(status_fut, output_fut, shutdown_fut);
            status_fut.as_mut().enable();
            output_fut.as_mut().enable();
            shutdown_fut.as_mut().enable();

            let (state, is_private) = {
                let info = rt.info.lock().unwrap();
                (info.state, info.private_mode)
            };
            if is_private {
                return Err(FlipError::SessionNotFound(format!(
                    "session '{session_id}' not found"
                )));
            }
            let ended = matches!(
                state,
                SessionState::Exited | SessionState::Failed | SessionState::Closed
            );

            // Check optional regex pattern first (covers both until='pattern' and hybrid waits).
            if let Some(ref re) = compiled_pattern {
                let (delta_bytes, _, _) = rt.buffer.peek_since_offset(base_offset);
                if !delta_bytes.is_empty() {
                    let scan = if delta_bytes.len() > PATTERN_SCAN_CAP {
                        &delta_bytes[delta_bytes.len() - PATTERN_SCAN_CAP..]
                    } else {
                        &delta_bytes[..]
                    };
                    let raw = String::from_utf8_lossy(scan);
                    let cleaned = crate::mcp::strip_ansi_and_osc(&raw);
                    if let Some(m) = re.find(&cleaned) {
                        let line_start =
                            cleaned[..m.start()].rfind('\n').map(|i| i + 1).unwrap_or(0);
                        let line_end = cleaned[m.end()..]
                            .find('\n')
                            .map(|i| m.end() + i)
                            .unwrap_or(cleaned.len());
                        let line_redacted =
                            crate::redact::redact_text(cleaned[line_start..line_end].trim(), &[])
                                .redacted_text;
                        let capped: String = line_redacted.chars().take(256).collect();
                        matched_pattern = true;
                        matched_line = Some(capped);
                        satisfied = true;
                        reason = "pattern_matched".into();
                        break;
                    }
                }
            }

            if ended {
                satisfied = condition == WaitForSessionCondition::Exit;
                reason = "session_ended".into();
                break;
            }

            let mut wake_at = deadline;
            match condition {
                WaitForSessionCondition::Pattern => {
                    // Handled above before session-end check; keep waiting until match/exit/timeout.
                }
                WaitForSessionCondition::Prompt => {
                    let tracker = lock_osc_tracker(&rt);
                    if tracker.is_at_idle_prompt() {
                        satisfied = true;
                        reason = "at_idle_prompt".into();
                        break;
                    }
                    if !matches!(
                        tracker.status,
                        ShellIntegrationStatus::Active | ShellIntegrationStatus::Injecting
                    ) {
                        satisfied = false;
                        reason = "shell_integration_inactive".into();
                        break;
                    }
                }
                WaitForSessionCondition::Idle => {
                    let last_out = rt.buffer.last_output_at();
                    let target_idle_at = last_out + idle_dur;
                    if Instant::now() >= target_idle_at {
                        satisfied = true;
                        reason = "output_idle".into();
                        break;
                    }
                    if target_idle_at < wake_at {
                        wake_at = target_idle_at;
                    }
                }
                WaitForSessionCondition::Exit => {
                    let tracker = lock_osc_tracker(&rt);
                    if tracker.last_finished_block_seq() > initial_finished_seq {
                        satisfied = true;
                        reason = "command_finished".into();
                        break;
                    }
                }
                WaitForSessionCondition::StatusChange => {
                    let tracker = lock_osc_tracker(&rt);
                    if tracker.last_finished_block_seq() > initial_finished_seq {
                        satisfied = true;
                        reason = "command_finished".into();
                        break;
                    }
                    let (cur_st, _, _) = tracker.program_status();
                    if tracker.program_status_seq() != initial_prog_seq
                        && matches!(
                            cur_st,
                            Some(
                                ProgramStatusKind::Waiting
                                    | ProgramStatusKind::Done
                                    | ProgramStatusKind::Failed
                            )
                        )
                    {
                        satisfied = true;
                        reason = "program_status_changed".into();
                        break;
                    }
                }
            }

            if Instant::now() >= deadline {
                timed_out = true;
                reason = "timeout".into();
                break;
            }

            tokio::select! {
                _ = &mut status_fut => {}
                _ = &mut output_fut => {}
                _ = &mut shutdown_fut => {
                    satisfied = condition == WaitForSessionCondition::Exit;
                    reason = "session_ended".into();
                    break;
                }
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake_at)) => {}
            }
        }

        let (session_state, is_private) = {
            let info = rt.info.lock().unwrap();
            (info.state, info.private_mode)
        };
        if is_private {
            return Err(FlipError::SessionNotFound(format!(
                "session '{session_id}' not found"
            )));
        }
        let (shell_integration_active, at_idle_prompt, program_status, program_status_message) = {
            let tracker = lock_osc_tracker(&rt);
            let (st, msg, _) = tracker.program_status();
            (
                tracker.is_active(),
                tracker.is_at_idle_prompt(),
                st,
                if is_private { None } else { msg },
            )
        };

        let return_delta =
            options.since_offset.is_some() || condition == WaitForSessionCondition::Pattern;
        let (raw_bytes, next_offset, buf_trunc, delta_truncated) = if return_delta {
            let (delta, total, gap) = rt.buffer.peek_since_offset(base_offset);
            let max_raw = tail_cap + 4096;
            if delta.len() > max_raw {
                (delta[delta.len() - max_raw..].to_vec(), total, true, gap)
            } else {
                (delta, total, gap, gap)
            }
        } else {
            let (recent, total, trunc) = rt.buffer.peek_recent_bytes(tail_cap + 4096);
            (recent, total, trunc, false)
        };

        let raw_text = String::from_utf8_lossy(&raw_bytes);
        let stripped = if options.strip_ansi {
            crate::mcp::strip_ansi_and_osc(&raw_text)
        } else {
            raw_text.into_owned()
        };
        let redacted = crate::redact::redact_text(&stripped, &[]).redacted_text;
        let (tail_output, local_trunc) = if redacted.len() > tail_cap {
            let mut start = redacted.len() - tail_cap;
            while start < redacted.len() && !redacted.is_char_boundary(start) {
                start += 1;
            }
            // Avoid slicing mid-marker inside `[REDACTED:...]`
            if let Some(open_b) = redacted[..start].rfind("[REDACTED:")
                && redacted[open_b..start].find(']').is_none()
                && let Some(close_rel) = redacted[start..].find(']')
            {
                start = start + close_rel + 1;
            }
            (redacted[start..].to_string(), true)
        } else {
            (redacted, false)
        };

        // Check actual recent terminal tail so secret prompts are flagged even when delta is tiny.
        let (prompt_bytes, _, _) = rt.buffer.peek_recent_bytes(512);
        let prompt_clean = crate::mcp::strip_ansi_and_osc(&String::from_utf8_lossy(&prompt_bytes));
        let needs_human_input = detect_secret_input_prompt(&prompt_clean);

        Ok(WaitForSessionOutcome {
            session_id: session_id.to_string(),
            satisfied,
            timed_out,
            reason,
            session_state,
            shell_integration_active,
            at_idle_prompt,
            program_status,
            program_status_message,
            elapsed_ms: started.elapsed().as_millis() as u64,
            tail_output,
            tail_truncated: buf_trunc || local_trunc,
            next_offset,
            delta_truncated,
            matched_pattern,
            matched_line,
            needs_human_input,
        })
    }

    pub fn attach_session(&self, session_id: &str) -> FlipResult<AttachHandle> {
        self.attach_session_for_window(session_id, None)
    }

    pub fn attach_session_for_window(
        &self,
        session_id: &str,
        window_label: Option<&str>,
    ) -> FlipResult<AttachHandle> {
        let rt = self.get_runtime(session_id)?;
        let attach_token = rt.attach_seq.fetch_add(1, Ordering::AcqRel) + 1;
        if let Some(lbl) = window_label {
            self.assign_session_owner_atomic(&rt, session_id, lbl);
        }
        let (snapshot, receiver) = rt.buffer.attach();
        rt.inflight_bytes.store(0, Ordering::Release);
        rt.attached_flag.store(true, Ordering::Release);
        rt.ack_notify.notify_waiters();

        if snapshot.meta.needs_sigwinch {
            let (cols, rows) = {
                let info = rt.info.lock().unwrap();
                (info.cols, info.rows)
            };
            let _ = self.resize_session(session_id, cols, rows);
        }

        let info = rt.info.lock().unwrap().clone();
        Ok(AttachHandle {
            info,
            snapshot,
            receiver,
            attach_token,
        })
    }

    /// Assign initial `owner_window` right when a Tauri window creates a session so there is no
    /// transient `owner_window == None` race before `session_attach` runs.
    pub fn set_initial_session_owner(
        &self,
        session_id: &str,
        window_label: &str,
    ) -> FlipResult<SessionInfo> {
        let rt = self.get_runtime(session_id)?;
        let _layouts = self.live_window_layouts.lock().unwrap();
        let mut owner = rt.owner_window.lock().unwrap();
        if owner.is_none() {
            *owner = Some(window_label.to_string());
            let mut info = rt.info.lock().unwrap();
            info.owner_window = Some(window_label.to_string());
            return Ok(info.clone());
        }
        Ok(rt.info.lock().unwrap().clone())
    }

    fn assign_session_owner_atomic(
        &self,
        rt: &Arc<SessionRuntime>,
        session_id: &str,
        new_window_label: &str,
    ) {
        // Strict lock order: live_window_layouts -> rt.owner_window -> rt.info
        let mut layouts = self.live_window_layouts.lock().unwrap();
        let prev_owner = {
            let mut owner = rt.owner_window.lock().unwrap();
            let prev = owner.clone();
            if prev.as_deref() != Some(new_window_label) {
                *owner = Some(new_window_label.to_string());
                rt.info.lock().unwrap().owner_window = Some(new_window_label.to_string());
            }
            prev
        };

        // Determine source window that may hold `session_id` in its live layout snapshot.
        // Sessions created before explicit attachment (e.g. MCP-opened) live in `"main"`.
        let source_label = prev_owner.as_deref().unwrap_or("main");
        if source_label != new_window_label
            && let Some(entry) = layouts.get_mut(source_label)
            && !entry.closed
        {
            let mut removed_any = false;
            if !entry.layout_json.is_empty()
                && let Ok(doc) = serde_json::from_str::<LiveWindowLayoutDoc>(&entry.layout_json)
            {
                let (sanitized, pruned) = sanitize_live_layout_doc(doc, |sid| sid != session_id);
                if !pruned.is_empty() {
                    removed_any = true;
                    entry.layout_json = if sanitized.tabs.is_empty() {
                        String::new()
                    } else {
                        serde_json::to_string(&sanitized).unwrap_or_default()
                    };
                }
            }
            // Atomically bump source window seq whenever a session leaves it (or was pruned from its snapshot)
            // so any in-flight stale debounced save from the source window is rejected.
            if removed_any || prev_owner.is_some() {
                entry.seq = entry.seq.saturating_add(1);
            }
        }
    }

    pub fn transfer_session_owner(
        &self,
        session_id: &str,
        new_window_label: &str,
    ) -> FlipResult<()> {
        let rt = self.get_runtime(session_id)?;
        self.assign_session_owner_atomic(&rt, session_id, new_window_label);
        Ok(())
    }

    fn session_belongs_to_window(&self, session_id: &str, window_label: &str) -> bool {
        let rt = {
            let guard = self.sessions.lock().unwrap();
            guard.get(session_id).cloned()
        };
        let Some(rt) = rt else {
            return false;
        };
        let owner = rt.owner_window.lock().unwrap();
        match owner.as_deref() {
            Some(lbl) => lbl == window_label,
            None => window_label == "main",
        }
    }

    /// Save the live split-tree snapshot for `window_label` (RAM-only, isolated per window).
    /// - Rejects writes after `mark_window_closed(window_label)`.
    /// - Enforces strictly increasing `seq > current.seq` (rejects stale or equal `seq`).
    /// - Validates every `sessionId` ownership against `window_label` and prunes cross-window or missing nodes.
    pub fn save_live_window_layout(
        &self,
        window_label: &str,
        seq: u64,
        layout_json: &str,
    ) -> FlipResult<LiveWindowLayoutSaveResult> {
        let lbl = window_label.trim();
        if lbl.is_empty() {
            return Err(FlipError::InvalidArgument(
                "window_label cannot be empty".into(),
            ));
        }
        if layout_json.len() > MAX_LIVE_LAYOUT_JSON_BYTES {
            return Err(FlipError::InvalidArgument(format!(
                "live layout snapshot exceeds {MAX_LIVE_LAYOUT_JSON_BYTES} bytes"
            )));
        }
        let doc: LiveWindowLayoutDoc = serde_json::from_str(layout_json)
            .map_err(|e| FlipError::InvalidArgument(format!("invalid live layout JSON: {e}")))?;
        if doc.version != 1 {
            return Err(FlipError::InvalidArgument(format!(
                "unsupported live layout version: {}",
                doc.version
            )));
        }

        // Strict lock order: live_window_layouts -> sessions -> rt.owner_window
        let mut layouts = self.live_window_layouts.lock().unwrap();
        let entry = layouts
            .entry(lbl.to_string())
            .or_insert_with(|| LiveWindowLayoutEntry {
                seq: 0,
                layout_json: String::new(),
                closed: false,
            });

        if entry.closed {
            return Ok(LiveWindowLayoutSaveResult {
                accepted: false,
                seq: entry.seq,
                closed: true,
                pruned_session_ids: Vec::new(),
            });
        }
        if seq <= entry.seq {
            return Ok(LiveWindowLayoutSaveResult {
                accepted: false,
                seq: entry.seq,
                closed: false,
                pruned_session_ids: Vec::new(),
            });
        }

        let (sanitized, pruned) =
            sanitize_live_layout_doc(doc, |sid| self.session_belongs_to_window(sid, lbl));
        entry.seq = seq;
        entry.layout_json = if sanitized.tabs.is_empty() {
            String::new()
        } else {
            serde_json::to_string(&sanitized)
                .map_err(|e| FlipError::Storage(format!("serialize live layout failed: {e}")))?
        };

        Ok(LiveWindowLayoutSaveResult {
            accepted: true,
            seq: entry.seq,
            closed: false,
            pruned_session_ids: pruned,
        })
    }

    /// Retrieve the latest live split-tree snapshot and authoritative `seq` for `window_label`.
    /// Cross-window or closed sessions are pruned on read as well.
    pub fn get_live_window_layout(&self, window_label: &str) -> LiveWindowLayoutSnapshot {
        let lbl = window_label.trim();
        let mut layouts = self.live_window_layouts.lock().unwrap();
        let Some(entry) = layouts.get_mut(lbl) else {
            return LiveWindowLayoutSnapshot {
                window_label: lbl.to_string(),
                seq: 0,
                layout_json: None,
            };
        };
        if entry.closed || entry.layout_json.is_empty() {
            return LiveWindowLayoutSnapshot {
                window_label: lbl.to_string(),
                seq: entry.seq,
                layout_json: None,
            };
        }
        let cleaned = match serde_json::from_str::<LiveWindowLayoutDoc>(&entry.layout_json) {
            Ok(doc) => {
                let (sanitized, _) =
                    sanitize_live_layout_doc(doc, |sid| self.session_belongs_to_window(sid, lbl));
                if sanitized.tabs.is_empty() {
                    None
                } else {
                    serde_json::to_string(&sanitized).ok()
                }
            }
            Err(_) => None,
        };
        LiveWindowLayoutSnapshot {
            window_label: lbl.to_string(),
            seq: entry.seq,
            layout_json: cleaned,
        }
    }

    /// Mark a destroyed window closed so any late debounced layout writes are rejected
    /// and its in-memory layout snapshot is wiped immediately.
    pub fn mark_window_closed(&self, window_label: &str) {
        let lbl = window_label.trim();
        if lbl.is_empty() {
            return;
        }
        let mut layouts = self.live_window_layouts.lock().unwrap();
        let entry = layouts
            .entry(lbl.to_string())
            .or_insert_with(|| LiveWindowLayoutEntry {
                seq: 0,
                layout_json: String::new(),
                closed: true,
            });
        entry.seq = entry.seq.saturating_add(1);
        entry.layout_json.clear();
        entry.closed = true;
    }

    pub fn close_sessions_for_window(&self, window_label: &str) -> usize {
        let owned_ids: Vec<String> = {
            let guard = self.sessions.lock().unwrap();
            guard
                .iter()
                .filter_map(|(sid, rt)| {
                    let owner = rt.owner_window.lock().unwrap();
                    if owner.as_deref() == Some(window_label) {
                        Some(sid.clone())
                    } else {
                        None
                    }
                })
                .collect()
        };
        let mut closed = 0;
        for sid in owned_ids {
            if self.close_session(&sid).is_ok() {
                closed += 1;
            }
        }
        closed
    }

    pub fn detach_session(&self, session_id: &str) -> FlipResult<()> {
        self.detach_session_with_token(session_id, None)
    }

    pub fn detach_session_with_token(
        &self,
        session_id: &str,
        token: Option<u64>,
    ) -> FlipResult<()> {
        let rt = self.get_runtime(session_id)?;
        if let Some(expected) = token
            && rt.attach_seq.load(Ordering::Acquire) != expected
        {
            // A newer attachment (e.g. a secondary window taking over this session) already
            // replaced this stream; ignore stale detach from the previous window.
            return Ok(());
        }
        rt.attached_flag.store(false, Ordering::Release);
        rt.buffer.detach();
        rt.inflight_bytes.store(0, Ordering::Release);
        rt.ack_notify.notify_waiters();
        Ok(())
    }

    pub fn ack_output(&self, session_id: &str, ack_bytes: usize) -> FlipResult<()> {
        let rt = self.get_runtime(session_id)?;
        let prev = rt
            .inflight_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(ack_bytes))
            })
            .unwrap_or(0);
        if prev.saturating_sub(ack_bytes) <= BACKPRESSURE_LOW_WATER {
            rt.ack_notify.notify_waiters();
        }
        Ok(())
    }

    /// Dedicated backend entry point for automated/batch inputs (BatchCommandBar, Broadcast,
    /// Snippet execution, Command block rerun). Enforces privacy isolation (forbids mixing normal
    /// and private sessions in a single batch so normal sessions cannot leak the shared command
    /// into SQLite history) and authoritatively records batch command history in Rust.
    pub fn dispatch_automated_input(
        &self,
        session_ids: &[String],
        data: &[u8],
        origin: AutomatedInputOrigin,
        record_command_text: Option<&str>,
    ) -> FlipResult<AutomatedInputDispatchResult> {
        let mut unique_ids = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for sid in session_ids {
            let clean = sid.trim();
            if !clean.is_empty() && seen.insert(clean.to_string()) {
                unique_ids.push(clean.to_string());
            }
        }
        if unique_ids.is_empty() || data.is_empty() {
            return Ok(AutomatedInputDispatchResult::default());
        }

        let mut private_count = 0usize;
        let mut normal_count = 0usize;
        for sid in &unique_ids {
            if let Ok(rt) = self.get_runtime(sid) {
                if rt.info.lock().unwrap().private_mode {
                    private_count += 1;
                } else {
                    normal_count += 1;
                }
            }
        }
        if private_count > 0 && normal_count > 0 {
            return Err(FlipError::PolicyDenied {
                code: "MIXED_PRIVATE_BATCH_DENIED".into(),
                stage: "dispatch".into(),
                message: "Cannot mix private and normal sessions in a single automated/batch dispatch; send to them separately.".into(),
            });
        }

        // Enforce host protection mode across ALL target sessions atomically before writing any bytes
        for sid in &unique_ids {
            self.check_input_protection(sid, SessionInputActor::AutomatedGui)?;
        }

        let mut ok_session_ids = Vec::new();
        let mut failed = Vec::new();
        for sid in &unique_ids {
            match self.send_input_with_actor(sid, data.to_vec(), SessionInputActor::AutomatedGui) {
                Ok(()) => ok_session_ids.push(sid.clone()),
                Err(e) => failed.push(AutomatedInputSessionFailure {
                    session_id: sid.clone(),
                    error: e.to_string(),
                }),
            }
        }

        let mut recorded_history = false;
        let mut redacted_history = false;
        let effective_store = self.store.lock().unwrap().clone().or_else(|| {
            ok_session_ids
                .iter()
                .find_map(|sid| self.get_runtime(sid).ok().and_then(|rt| rt.store.clone()))
        });
        if origin == AutomatedInputOrigin::BatchCommand
            && !ok_session_ids.is_empty()
            && private_count == 0
            && let Some(cmd_raw) = record_command_text.map(str::trim).filter(|s| !s.is_empty())
            && let Some(store) = effective_store
        {
            // Snapshot highest-risk environment across all dispatched targets
            let mut max_remote_env: Option<HostEnvironment> = None;
            let mut all_local = true;
            for sid in &ok_session_ids {
                if let Ok(rt) = self.get_runtime(sid) {
                    let (kind, host_id, title) = {
                        let info = rt.info.lock().unwrap();
                        (info.kind, info.host_id.clone(), info.title.clone())
                    };
                    if kind == SessionKind::Local && host_id.is_none() {
                        continue;
                    }
                    all_local = false;
                    let (env, _) = resolve_session_governance_from(
                        Some(&store),
                        kind,
                        host_id.as_deref(),
                        &title,
                    );
                    max_remote_env = Some(match max_remote_env {
                        Some(cur) => cur.max(env),
                        None => env,
                    });
                }
            }
            let env_snap = if all_local {
                "local"
            } else {
                max_remote_env.unwrap_or(HostEnvironment::Unknown).as_str()
            };
            if let Ok((rec_id, had_secrets)) = store.record_batch_command(cmd_raw, Some(env_snap)) {
                recorded_history = rec_id.is_some();
                redacted_history = had_secrets;
            }
        }

        Ok(AutomatedInputDispatchResult {
            ok_session_ids,
            failed,
            recorded_history,
            redacted_history,
        })
    }

    pub fn send_input(&self, session_id: &str, data: Vec<u8>) -> FlipResult<()> {
        self.send_input_with_actor(session_id, data, SessionInputActor::HumanGui)
    }

    pub fn send_input_with_actor(
        &self,
        session_id: &str,
        data: Vec<u8>,
        actor: SessionInputActor,
    ) -> FlipResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.check_input_protection(session_id, actor)?;
        let rt = self.get_runtime(session_id)?;
        // Intercept keyboard input while a trzsz transfer owns the stream; Ctrl+C cancels cleanly.
        if let Some(active) = rt.trzsz_active.lock().unwrap().as_ref() {
            if data.contains(&0x03) {
                active.cancel.store(true, Ordering::Relaxed);
                active.cancel_notify.notify_waiters();
            }
            return Ok(());
        }
        rt.prompt_input_dirty.store(true, Ordering::Release);
        let len = data.len();
        let reserved =
            rt.input_queued_bytes
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    if cur.saturating_add(len) > MAX_INPUT_QUEUE_BYTES {
                        None
                    } else {
                        Some(cur + len)
                    }
                });
        if reserved.is_err() {
            return Err(FlipError::InputQueueFull(format!(
                "session {session_id} input queue exceeded {MAX_INPUT_QUEUE_BYTES} bytes"
            )));
        }

        // Record user input ONLY if recording + record_input enabled, suppressing password prompts (§6.10)
        {
            if let Some(rec) = rt.recorder.lock().unwrap().as_ref() {
                let (local_pw, is_ssh) = match &rt.transport {
                    SessionTransport::Local { master_fd, .. } => {
                        (master_fd.is_some_and(is_password_prompt_fd), false)
                    }
                    SessionTransport::Serial { .. } => (false, false),
                    SessionTransport::Ssh { .. } | SessionTransport::TmuxControlPane { .. } => {
                        (false, true)
                    }
                };
                rec.try_record_input(&data, local_pw, is_ssh);
            }
        }

        let send_ok = rt.input_tx.lock().unwrap().send(data).is_ok();
        if !send_ok {
            rt.input_queued_bytes.fetch_sub(len, Ordering::AcqRel);
            return Err(FlipError::Pty(format!(
                "session {session_id} input channel closed"
            )));
        }
        Ok(())
    }

    pub fn resize_session(&self, session_id: &str, cols: u16, rows: u16) -> FlipResult<()> {
        let rt = self.get_runtime(session_id)?;
        let c = cols.clamp(2, 1000);
        let r = rows.clamp(1, 500);
        match &rt.transport {
            SessionTransport::Local { master, .. } => {
                master
                    .lock()
                    .unwrap()
                    .resize(PtySize {
                        rows: r,
                        cols: c,
                        pixel_width: 0,
                        pixel_height: 0,
                    })
                    .map_err(|e| FlipError::Pty(format!("resize failed: {e}")))?;
            }
            SessionTransport::Ssh { resize_tx, .. }
            | SessionTransport::TmuxControlPane { resize_tx, .. } => {
                let _ = resize_tx.lock().unwrap().send((c, r));
            }
            SessionTransport::Serial { .. } => {}
        }
        {
            let mut info = rt.info.lock().unwrap();
            info.cols = c;
            info.rows = r;
        }
        if let Some(rec) = rt.recorder.lock().unwrap().as_ref() {
            rec.try_record_resize(c, r);
        }
        Ok(())
    }

    pub fn is_password_prompt(&self, session_id: &str) -> FlipResult<bool> {
        let rt = self.get_runtime(session_id)?;
        match &rt.transport {
            SessionTransport::Local { master_fd, .. } => {
                Ok(master_fd.is_some_and(is_password_prompt_fd))
            }
            SessionTransport::Serial { .. }
            | SessionTransport::Ssh { .. }
            | SessionTransport::TmuxControlPane { .. } => Ok(false),
        }
    }

    pub fn close_session(&self, session_id: &str) -> FlipResult<()> {
        self.temp_unlocks.lock().unwrap().remove(session_id);
        self.protection_cache.lock().unwrap().remove(session_id);
        let rt = self
            .sessions
            .lock()
            .unwrap()
            .remove(session_id)
            .ok_or_else(|| FlipError::SessionNotFound(session_id.to_string()))?;

        if let SessionTransport::Ssh { generation, .. } = &rt.transport {
            self.retire_ssh_prompts(session_id, generation);
        }

        // Finish active recording cleanly before closing session + enforce retention quota
        let fallback_store = self.store.lock().unwrap().clone();
        let data_dir = self.data_dir.lock().unwrap().clone();
        finalize_session_recorder(&rt, fallback_store.as_ref(), data_dir.as_ref(), None);

        if rt.info.lock().unwrap().private_mode {
            lock_osc_tracker(&rt).clear_blocks();
            rt.logs.lock().unwrap().clear();
        }

        invalidate_ssh_conn_epoch_and_aux_sftp(&rt);
        emit_state_event(
            &self.events_tx,
            &rt,
            SessionState::Closed,
            Some(ConnectionStage::Disconnected),
            None,
            None,
            None,
        );
        rt.attached_flag.store(false, Ordering::Release);
        rt.buffer.detach();
        // Drop the live input_tx so blocking PTY/Serial writer threads wake up immediately (no Arc cycle / FD leak!)
        let (dead_tx, _) = mpsc::unbounded_channel();
        *rt.input_tx.lock().unwrap() = dead_tx;
        rt.shutdown.notify_waiters();
        rt.ack_notify.notify_waiters();

        match &rt.transport {
            SessionTransport::Local { killer, .. } => {
                if let Some(mut k) = killer.lock().unwrap().take() {
                    let _ = k.kill();
                }
            }
            SessionTransport::Serial { stop_flag } => {
                stop_flag.store(true, Ordering::Release);
            }
            SessionTransport::TmuxControlPane { close_notify, .. } => {
                close_notify.notify_waiters();
            }
            SessionTransport::Ssh {
                cancel,
                ssh_handle,
                chain_guard,
                pool_lease,
                ..
            } => {
                *ssh_handle.lock().unwrap() = None;
                if let Some(lease) = pool_lease.lock().unwrap().take() {
                    *chain_guard.lock().unwrap() = None;
                    lease.release_now();
                } else if let Some(cg) = chain_guard.lock().unwrap().take() {
                    cg.teardown_now();
                }
                cancel.lock().unwrap().notify_waiters();
            }
        }
        Ok(())
    }

    pub fn close_private_sessions(&self) -> usize {
        let private_ids: Vec<String> = {
            let guard = self.sessions.lock().unwrap();
            guard
                .iter()
                .filter_map(|(sid, rt)| {
                    if rt.info.lock().unwrap().private_mode {
                        Some(sid.clone())
                    } else {
                        None
                    }
                })
                .collect()
        };
        let mut closed = 0;
        for sid in private_ids {
            if self.close_session(&sid).is_ok() {
                closed += 1;
            }
        }
        closed
    }

    pub fn close_all(&self) {
        let ids: Vec<String> = self.sessions.lock().unwrap().keys().cloned().collect();
        for id in ids {
            let _ = self.close_session(&id);
        }
    }

    /// Terminal shutdown only. Normal tab closes may finalize in the background.
    pub async fn shutdown(&self) -> FlipResult<()> {
        *self.shell_persistence.closed.write().await = true;
        self.recording_workers.send_replace(true);
        self.close_all();
        let (history, ()) = tokio::join!(
            self.flush_shell_persistence(),
            self.recording_workers.closed(),
        );
        history
    }

    fn get_runtime(&self, session_id: &str) -> FlipResult<Arc<SessionRuntime>> {
        self.sessions
            .lock()
            .unwrap()
            .get(session_id)
            .cloned()
            .ok_or_else(|| FlipError::SessionNotFound(session_id.to_string()))
    }
}

async fn wait_for_backpressure(rt: &SessionRuntime) -> bool {
    while rt.attached_flag.load(Ordering::Acquire)
        && rt.inflight_bytes.load(Ordering::Acquire) >= BACKPRESSURE_HIGH_WATER
    {
        rt.metrics
            .backpressure_pauses
            .fetch_add(1, Ordering::Relaxed);
        tokio::select! {
            _ = rt.ack_notify.notified() => {}
            _ = rt.shutdown.notified() => return true,
        }
        if !rt.attached_flag.load(Ordering::Acquire)
            || rt.inflight_bytes.load(Ordering::Acquire) <= BACKPRESSURE_LOW_WATER
        {
            break;
        }
    }
    false
}

fn emit_shell_event(
    tx: &broadcast::Sender<SessionShellEvent>,
    rt: &SessionRuntime,
    event: ShellEvent,
) {
    let session_id = rt.info.lock().unwrap().session_id.clone();
    let event_seq = rt.buffer.next_event_seq();
    let _ = tx.send(SessionShellEvent {
        session_id,
        event_seq,
        event,
    });
}

fn finalize_session_recorder(
    rt: &SessionRuntime,
    fallback_store: Option<&Arc<Store>>,
    data_dir: Option<&PathBuf>,
    exit_code: Option<i32>,
) {
    let maybe_rec = rt.recorder.lock().unwrap().take();
    rt.info.lock().unwrap().recording_log_id = None;
    if let Some(rec) = maybe_rec {
        let retention = rt
            .store
            .as_ref()
            .or(fallback_store)
            .cloned()
            .zip(data_dir.cloned());
        rec.finish_background(exit_code, retention);
    }
}

fn osc_notifications_allowed(rt: &SessionRuntime) -> bool {
    rt.store
        .as_ref()
        .and_then(|s| s.get_settings().ok())
        .map(|cfg| cfg.terminal.osc_notifications_enabled)
        .unwrap_or(true)
}

fn lock_osc_tracker(rt: &SessionRuntime) -> std::sync::MutexGuard<'_, CoreOscTracker> {
    rt.osc_tracker.lock().unwrap_or_else(|poisoned| {
        tracing::error!("recovered poisoned osc_tracker mutex");
        poisoned.into_inner()
    })
}

async fn run_raw_rx_coalesced_pump(
    mut raw_rx: mpsc::Receiver<Vec<u8>>,
    pump_rt: Arc<SessionRuntime>,
    pump_shell_tx: broadcast::Sender<SessionShellEvent>,
) {
    let mut last_flush = Instant::now() - Duration::from_secs(1);
    let mut batch = Vec::with_capacity(MAX_FRAME_BYTES);

    while let Some(first) = raw_rx.recv().await {
        batch.clear();
        batch.extend_from_slice(&first);

        while batch.len() < MAX_FRAME_BYTES {
            match raw_rx.try_recv() {
                Ok(more) => batch.extend_from_slice(&more),
                Err(_) => break,
            }
        }

        if batch.len() < MAX_FRAME_BYTES
            && last_flush.elapsed() < Duration::from_millis(FRAME_FLUSH_INTERVAL_MS)
        {
            let deadline = tokio::time::Instant::now()
                + Duration::from_millis(FRAME_FLUSH_INTERVAL_MS)
                    .saturating_sub(last_flush.elapsed());
            while batch.len() < MAX_FRAME_BYTES {
                match tokio::time::timeout_at(deadline, raw_rx.recv()).await {
                    Ok(Some(more)) => batch.extend_from_slice(&more),
                    _ => break,
                }
            }
        }

        if wait_for_backpressure(&pump_rt).await {
            return;
        }
        push_batched_output(&pump_rt, &pump_shell_tx, &batch).await;
        last_flush = Instant::now();
    }
}

fn feed_osc_tracker_deferred(
    rt: &SessionRuntime,
    slice: &[u8],
) -> (Vec<DeferredOscItem>, bool, bool) {
    let mut tracker = lock_osc_tracker(rt);
    let was_idle = tracker.is_at_idle_prompt();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tracker.feed_deferred(slice)
    })) {
        Ok((items, starts)) => {
            let now_idle = tracker.is_at_idle_prompt();
            (items, starts, was_idle != now_idle)
        }
        Err(_) => {
            tracing::error!(
                bytes = slice.len(),
                "isolated panic inside CoreOscTracker::feed_deferred; keeping session PTY stream alive"
            );
            let now_idle = tracker.is_at_idle_prompt();
            (Vec::new(), false, was_idle != now_idle)
        }
    }
}

async fn dispatch_shell_event(
    rt: &SessionRuntime,
    shell_events_tx: &broadcast::Sender<SessionShellEvent>,
    ev: ShellEvent,
    record_marker: bool,
) {
    let mut should_notify = false;
    match &ev {
        ShellEvent::CwdChanged { cwd } => {
            rt.info.lock().unwrap().cwd = Some(cwd.clone());
            if record_marker {
                let maybe_rec = rt.recorder.lock().unwrap().clone();
                if let Some(rec) = maybe_rec {
                    rec.update_cwd(cwd.clone(), Some(&rt.shutdown)).await;
                }
            }
        }
        ShellEvent::IntegrationStatus { status, .. } => {
            rt.info.lock().unwrap().shell_integration_status = *status;
            should_notify = true;
        }
        ShellEvent::CommandFinished { block } => {
            let (is_private, kind, host_id, title) = {
                let info = rt.info.lock().unwrap();
                (
                    info.private_mode,
                    info.kind,
                    info.host_id.clone(),
                    info.title.clone(),
                )
            };
            if !is_private && let Some(ref store) = rt.store {
                rt.shell_persistence
                    .enqueue_command_finished(
                        Arc::clone(store),
                        kind,
                        host_id,
                        title,
                        block.clone(),
                    )
                    .await;
            }
            if record_marker {
                let maybe_rec = rt.recorder.lock().unwrap().clone();
                if let Some(rec) = maybe_rec {
                    rec.record_command_marker(block.clone(), Some(&rt.shutdown))
                        .await;
                }
            }
            should_notify = true;
        }
        ShellEvent::CommandStarted { .. } => {
            should_notify = true;
        }
        ShellEvent::ProgramStatus {
            status,
            message,
            updated_at_ms,
        } => {
            let mut info = rt.info.lock().unwrap();
            info.program_status = Some(*status);
            info.program_status_message = if info.private_mode {
                None
            } else {
                message.clone()
            };
            info.program_status_updated_at_ms = Some(*updated_at_ms);
            should_notify = true;
        }
        ShellEvent::Notification { .. } => {
            if !osc_notifications_allowed(rt) {
                return;
            }
        }
    }
    emit_shell_event(shell_events_tx, rt, ev);
    if should_notify {
        rt.status_notify.notify_waiters();
    }
}

async fn ingest_osc_only(
    rt: &Arc<SessionRuntime>,
    shell_events_tx: &broadcast::Sender<SessionShellEvent>,
    slice: &[u8],
) {
    let closed = rt.shell_persistence.closed.read().await;
    if *closed {
        return;
    }
    let (items, _starts_block, idle_changed) = feed_osc_tracker_deferred(rt, slice);
    for item in items {
        let _ = rt.osc_post_tx.send(OscPostJob::Item {
            rt: Arc::clone(rt),
            shell_events_tx: shell_events_tx.clone(),
            item,
            record_marker: false,
        });
    }
    if idle_changed {
        rt.status_notify.notify_waiters();
    }
}

fn start_trzsz_transfer_task(
    rt: Arc<SessionRuntime>,
    trigger: TrzszTrigger,
    initial_trailing: Vec<u8>,
) {
    // v0.6.0 CR P1-06: trzsz writes protocol/cancel frames directly to `input_tx`, bypassing
    // tmux read-only and anti-injection protections; strictly disabled on tmux-attached sessions.
    if rt.info.lock().unwrap().tmux_binding.is_some() {
        return;
    }
    let session_id = rt.info.lock().unwrap().session_id.clone();
    let request_id = new_uuid_v7();
    let (rx_tx, rx_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    if !initial_trailing.is_empty() {
        let _ = rx_tx.send(initial_trailing);
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_notify = Arc::new(Notify::new());

    {
        let mut guard = rt.trzsz_active.lock().unwrap();
        if guard.is_some() {
            return;
        }
        *guard = Some(ActiveTrzsz {
            rx_tx,
            cancel: Arc::clone(&cancel),
            cancel_notify: Arc::clone(&cancel_notify),
        });
    }

    let (resp_tx, resp_rx) = oneshot::channel::<Option<Vec<PathBuf>>>();
    rt.trzsz_hub
        .pending_requests
        .lock()
        .unwrap()
        .insert(request_id.clone(), (session_id.clone(), resp_tx));

    let _ = rt.trzsz_hub.progress_tx.send(TrzszProgressEvent {
        session_id: session_id.clone(),
        request_id: request_id.clone(),
        mode: trigger.mode,
        state: "picking".into(),
        file_index: 0,
        total_files: 0,
        file_name: String::new(),
        bytes_done: 0,
        bytes_total: 0,
        message: None,
    });
    let _ = rt.trzsz_hub.requests_tx.send(TrzszTransferRequest {
        request_id: request_id.clone(),
        session_id: session_id.clone(),
        mode: trigger.mode,
        unique_id: trigger.unique_id.clone(),
    });

    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            struct TrzszActiveGuard {
                rt: Arc<SessionRuntime>,
                request_id: String,
            }
            impl Drop for TrzszActiveGuard {
                fn drop(&mut self) {
                    *self.rt.trzsz_active.lock().unwrap() = None;
                    self.rt
                        .trzsz_hub
                        .pending_requests
                        .lock()
                        .unwrap()
                        .remove(&self.request_id);
                }
            }
            let _guard = TrzszActiveGuard {
                rt: Arc::clone(&rt),
                request_id: request_id.clone(),
            };

            let picked: Option<Vec<PathBuf>> = tokio::select! {
                res = tokio::time::timeout(Duration::from_secs(600), resp_rx) => {
                    match res {
                        Ok(Ok(paths)) => paths,
                        _ => None,
                    }
                }
                _ = cancel_notify.notified() => None,
                _ = rt.shutdown.notified() => None,
            };

            let write_rt = Arc::clone(&rt);
            let prog_hub = Arc::clone(&rt.trzsz_hub);
            let mut client = TrzszClient::new(
                session_id.clone(),
                request_id.clone(),
                trigger.mode,
                rx_rx,
                Arc::clone(&cancel),
                trigger.remote_is_windows,
                move |bytes| {
                    let len = bytes.len();
                    write_rt.input_queued_bytes.fetch_add(len, Ordering::AcqRel);
                    if write_rt.input_tx.lock().unwrap().send(bytes).is_err() {
                        write_rt.input_queued_bytes.fetch_sub(len, Ordering::AcqRel);
                        return Err(FlipError::Pty(
                            "session input channel closed during trzsz".into(),
                        ));
                    }
                    Ok(())
                },
                move |ev| {
                    let _ = prog_hub.progress_tx.send(ev);
                },
            );

            let Some(paths) = picked.filter(|p| !p.is_empty()) else {
                let _ = client.send_cancel(trigger.remote_is_windows).await;
                return;
            };

            let result = match trigger.mode {
                TrzszMode::Download => {
                    client
                        .run_download(&paths[0], trigger.remote_is_windows)
                        .await
                }
                TrzszMode::Upload | TrzszMode::UploadDir => {
                    client.run_upload(&paths, trigger.remote_is_windows).await
                }
            };
            if let Err(err) = result {
                client.send_client_error(&err.to_string()).await;
            }
        });
    } else {
        *rt.trzsz_active.lock().unwrap() = None;
        rt.trzsz_hub
            .pending_requests
            .lock()
            .unwrap()
            .remove(&request_id);
    }
}

/// What [`SshOutputCoalescer::admit`] decided to do with an incoming SSH data packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoalesceDecision {
    /// Nothing pending and the stream was idle for a full frame interval: deliver this packet
    /// right away (keystroke echo must never wait for a batch window).
    Immediate,
    /// Packet was appended to the pending batch; a flush deadline is armed.
    Buffered,
    /// Packet was appended and the batch reached `MAX_FRAME_BYTES`: flush now.
    FlushNow,
}

/// Coalesces bursts of SSH channel packets into frames, mirroring the local PTY batcher
/// (`FRAME_FLUSH_INTERVAL_MS` window). Without this, every ~32 KiB (or smaller) SSH packet becomes
/// its own ring-buffer chunk + IPC message + `term.write`, which makes heavy output (`cat`, `top`,
/// builds) noticeably choppier than the local shell. Interactive echo is unaffected: the first
/// packet after an idle interval is always delivered immediately.
struct SshOutputCoalescer {
    pending: Vec<u8>,
    flush_at: Option<tokio::time::Instant>,
    last_flush: Option<tokio::time::Instant>,
}

impl SshOutputCoalescer {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
            flush_at: None,
            last_flush: None,
        }
    }

    fn interval() -> Duration {
        Duration::from_millis(FRAME_FLUSH_INTERVAL_MS)
    }

    /// Deadline at which buffered bytes must be flushed (feed into the select loop timer).
    fn deadline(&self) -> Option<tokio::time::Instant> {
        self.flush_at
    }

    /// Pure batching decision (unit-tested); does not perform any I/O.
    fn admit(&mut self, bytes: &[u8], now: tokio::time::Instant) -> CoalesceDecision {
        let idle = self
            .last_flush
            .is_none_or(|t| now.saturating_duration_since(t) >= Self::interval());
        if self.pending.is_empty() && idle {
            return CoalesceDecision::Immediate;
        }
        self.pending.extend_from_slice(bytes);
        if self.pending.len() >= MAX_FRAME_BYTES {
            return CoalesceDecision::FlushNow;
        }
        if self.flush_at.is_none() {
            let base = self.last_flush.unwrap_or(now);
            self.flush_at = Some((base + Self::interval()).max(now));
        }
        CoalesceDecision::Buffered
    }

    fn mark_flushed(&mut self) {
        self.flush_at = None;
        self.last_flush = Some(tokio::time::Instant::now());
    }

    /// Batched delivery path for regular channel data.
    async fn push(
        &mut self,
        rt: &Arc<SessionRuntime>,
        shell_events_tx: &broadcast::Sender<SessionShellEvent>,
        bytes: &[u8],
    ) {
        if bytes.is_empty() {
            return;
        }
        match self.admit(bytes, tokio::time::Instant::now()) {
            CoalesceDecision::Immediate => {
                push_batched_output(rt, shell_events_tx, bytes).await;
                self.mark_flushed();
            }
            CoalesceDecision::Buffered => {}
            CoalesceDecision::FlushNow => self.flush(rt, shell_events_tx).await,
        }
    }

    /// Unbatched delivery (bootstrap/probe phases): flush anything pending first to keep order.
    async fn push_now(
        &mut self,
        rt: &Arc<SessionRuntime>,
        shell_events_tx: &broadcast::Sender<SessionShellEvent>,
        bytes: &[u8],
    ) {
        self.flush(rt, shell_events_tx).await;
        if bytes.is_empty() {
            return;
        }
        push_batched_output(rt, shell_events_tx, bytes).await;
        self.mark_flushed();
    }

    async fn flush(
        &mut self,
        rt: &Arc<SessionRuntime>,
        shell_events_tx: &broadcast::Sender<SessionShellEvent>,
    ) {
        self.flush_at = None;
        if self.pending.is_empty() {
            return;
        }
        push_batched_output(rt, shell_events_tx, &self.pending).await;
        self.pending.clear();
        if self.pending.capacity() > MAX_FRAME_BYTES * 2 {
            self.pending.shrink_to(MAX_FRAME_BYTES);
        }
        self.mark_flushed();
    }

    async fn flush_if_due(
        &mut self,
        rt: &Arc<SessionRuntime>,
        shell_events_tx: &broadcast::Sender<SessionShellEvent>,
        now: tokio::time::Instant,
    ) {
        if self.flush_at.is_some_and(|t| now >= t) {
            self.flush(rt, shell_events_tx).await;
        }
    }
}

async fn push_batched_output(
    rt: &Arc<SessionRuntime>,
    shell_events_tx: &broadcast::Sender<SessionShellEvent>,
    batch: &[u8],
) {
    let closed = rt.shell_persistence.closed.read().await;
    if *closed {
        return;
    }
    // v0.6.0 CR P1-06: disable automatic trzsz trigger detection & framing on all tmux-attached
    // sessions so neither normal attach nor `-r` read-only observer ever injects trzsz bytes.
    let is_tmux = rt.info.lock().unwrap().tmux_binding.is_some();
    if !is_tmux {
        // Route bytes directly to active trzsz transfer without polluting xterm scrollback.
        if let Some(active) = rt.trzsz_active.lock().unwrap().as_ref() {
            let _ = active.rx_tx.send(batch.to_vec());
            return;
        }

        // Detect `::TRZSZ:TRANSFER:` trigger line and hand off to async trzsz worker.
        let maybe_trigger = rt.trzsz_detector.lock().unwrap().feed(batch);
        if let Some((trigger, trailing)) = maybe_trigger {
            start_trzsz_transfer_task(Arc::clone(rt), trigger, trailing);
            return;
        }
    }

    let mut offset = 0;
    while offset < batch.len() {
        let end = (offset + MAX_FRAME_BYTES).min(batch.len());
        let slice = &batch[offset..end];
        let (items, starts_block, idle_changed) = feed_osc_tracker_deferred(rt, slice);
        let data_bytes = Bytes::copy_from_slice(slice);
        let (_seq, delivered) = rt.buffer.push_output_bytes(data_bytes, starts_block);
        if delivered {
            rt.inflight_bytes.fetch_add(slice.len(), Ordering::AcqRel);
        }
        rt.metrics
            .bytes_out
            .fetch_add(slice.len() as u64, Ordering::Relaxed);

        let is_ssh = matches!(rt.transport, SessionTransport::Ssh { .. });
        let rec_handle = rt.recorder.lock().unwrap().clone();
        if let Some(ref rec) = rec_handle {
            rec.record_output(slice.to_vec(), is_ssh, Some(&rt.shutdown))
                .await;
        }

        for item in items {
            let _ = rt.osc_post_tx.send(OscPostJob::Item {
                rt: Arc::clone(rt),
                shell_events_tx: shell_events_tx.clone(),
                item,
                record_marker: true,
            });
        }
        if idle_changed {
            rt.status_notify.notify_waiters();
        }

        offset = end;
    }
}

fn resolve_session_governance_from(
    store: Option<&Store>,
    kind: SessionKind,
    host_id: Option<&str>,
    title: &str,
) -> (HostEnvironment, HostProtectionMode) {
    if let (Some(st), Some(hid)) = (store, host_id)
        && let Ok(gov) = st.resolve_host_governance(hid)
    {
        return (gov.environment, gov.protection_mode);
    }
    if kind == SessionKind::Local && host_id.is_none() {
        return (HostEnvironment::Dev, HostProtectionMode::Standard);
    }
    (
        suggest_environment_from_text(title).unwrap_or(HostEnvironment::Unknown),
        HostProtectionMode::Standard,
    )
}

fn resolve_session_env_snapshot(
    store: Option<&Store>,
    kind: SessionKind,
    host_id: Option<&str>,
    title: &str,
) -> String {
    if kind == SessionKind::Local && host_id.is_none() {
        return "local".into();
    }
    let (env, _) = resolve_session_governance_from(store, kind, host_id, title);
    env.as_str().to_string()
}

fn bind_new_ssh_conn_epoch(rt: &SessionRuntime) -> u64 {
    rotate_ssh_conn_epoch_and_clear_aux_sftp(rt)
}

fn invalidate_ssh_conn_epoch_and_aux_sftp(rt: &SessionRuntime) -> u64 {
    rotate_ssh_conn_epoch_and_clear_aux_sftp(rt)
}

fn rotate_ssh_conn_epoch_and_clear_aux_sftp(rt: &SessionRuntime) -> u64 {
    let SessionTransport::Ssh {
        ssh_conn_epoch,
        aux_sftp,
        aux_sftp_raw_slot,
        aux_sftp_unsupported_epoch,
        ..
    } = &rt.transport
    else {
        return 0;
    };
    let next_epoch = ssh_conn_epoch.fetch_add(1, Ordering::AcqRel) + 1;
    rt.info.lock().unwrap().ssh_conn_epoch = next_epoch;
    aux_sftp_unsupported_epoch.store(0, Ordering::Release);
    if let Some((_, raw)) = aux_sftp_raw_slot.lock().unwrap().take() {
        let _ = raw.close_session();
    }
    if let Ok(mut guard) = aux_sftp.try_lock() {
        if let Some(old) = guard.take() {
            old.close();
        }
    } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let slot = Arc::clone(aux_sftp);
        handle.spawn(async move {
            let mut guard = slot.lock().await;
            if guard.as_ref().is_some_and(|a| a.epoch < next_epoch)
                && let Some(old) = guard.take()
            {
                old.close();
            }
        });
    }
    next_epoch
}

fn expand_local_path(raw: &str, cwd: Option<&str>) -> PathBuf {
    if raw.is_empty() {
        return cwd
            .filter(|c| !c.is_empty())
            .map(PathBuf::from)
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("/"));
    }
    if raw == "~" {
        return dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("/"))
            .join(rest);
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(base) = cwd.filter(|c| !c.is_empty()) {
        Path::new(base).join(p)
    } else {
        p.to_path_buf()
    }
}

fn join_remote_path(base: &str, child: &str) -> String {
    if base.is_empty() || base == "." {
        child.to_string()
    } else if base == "/" {
        format!("/{child}")
    } else {
        format!("{}/{}", base.trim_end_matches('/'), child)
    }
}

fn expand_remote_path(raw: &str, cwd: Option<&str>, home_dir: Option<&str>) -> String {
    if raw.is_empty() {
        return cwd
            .filter(|c| !c.is_empty())
            .or(home_dir)
            .unwrap_or(".")
            .to_string();
    }
    if raw == "~" {
        return home_dir.unwrap_or(".").to_string();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = home_dir.filter(|h| !h.is_empty()) {
            return join_remote_path(home, rest);
        }
        return if rest.is_empty() {
            ".".to_string()
        } else {
            rest.to_string()
        };
    }
    if raw.starts_with('/') {
        return raw.to_string();
    }
    if let Some(base) = cwd.filter(|c| !c.is_empty()) {
        join_remote_path(base, raw)
    } else {
        raw.to_string()
    }
}

fn local_meta_mode(meta: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0o644
    }
}

fn local_meta_is_executable(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

pub fn posix_single_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Read a local UTF-8 text file for strictly read-only preview (v0.6.1 M2).
/// Enforces canonicalization, regular-file check, byte size limit (default 2 MiB), and NUL binary rejection.
pub fn read_local_text_preview_file(
    raw_path: &str,
    max_bytes: usize,
) -> FlipResult<SessionTextPreview> {
    let limit = max_bytes.clamp(1024, 2 * 1024 * 1024);
    let expanded = expand_local_path(raw_path, None);
    let resolved = std::fs::canonicalize(&expanded).map_err(|e| {
        FlipError::Io(std::io::Error::new(
            e.kind(),
            format!("cannot resolve local file '{}': {e}", expanded.display()),
        ))
    })?;
    let meta = std::fs::metadata(&resolved)?;
    if !meta.is_file() {
        return Err(FlipError::InvalidArgument(
            "Target local path is not a regular file".into(),
        ));
    }
    let size = meta.len();
    if size > limit as u64 {
        return Err(FlipError::InvalidArgument(format!(
            "Local file is too large for built-in preview ({:.2} MiB > {:.1} MiB limit).",
            size as f64 / (1024.0 * 1024.0),
            limit as f64 / (1024.0 * 1024.0)
        )));
    }
    let f = std::fs::File::open(&resolved)?;
    let mut bytes = Vec::with_capacity((size as usize).min(limit));
    f.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(FlipError::InvalidArgument(
            "Local file exceeded built-in preview byte limit".into(),
        ));
    }
    if bytes.contains(&0) {
        return Err(FlipError::InvalidArgument(
            "Binary file detected (contains NUL bytes); built-in preview only supports text files."
                .into(),
        ));
    }
    let size_bytes = bytes.len();
    let (content, lossy_utf8) = match String::from_utf8(bytes) {
        Ok(s) => (s, false),
        Err(e) => (String::from_utf8_lossy(e.as_bytes()).into_owned(), true),
    };
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    Ok(SessionTextPreview {
        path: raw_path.to_string(),
        resolved_path: resolved.to_string_lossy().into_owned(),
        content,
        original_size: size,
        size_bytes,
        permissions: local_meta_mode(&meta),
        mtime,
        lossy_utf8,
        read_only: true,
    })
}

pub fn classify_media_extension(path: &str) -> Option<MediaPreviewKind> {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())?
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "ico" | "svg" | "avif" | "heic"
        | "heif" | "tif" | "tiff" => Some(MediaPreviewKind::Image),
        "pdf" => Some(MediaPreviewKind::Pdf),
        _ => None,
    }
}

fn is_svg_extension(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("svg"))
}

fn sniff_media_magic(
    path: &str,
    fallback_path: Option<&str>,
    bytes: &[u8],
) -> Option<(MediaPreviewKind, &'static str)> {
    if bytes.is_empty() {
        return None;
    }
    // PNG: 89 50 4E 47 0D 0A 1A 0A
    if bytes.len() >= 8 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some((MediaPreviewKind::Image, "image/png"));
    }
    // JPEG: FF D8 FF
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some((MediaPreviewKind::Image, "image/jpeg"));
    }
    // GIF: GIF87a / GIF89a
    if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        return Some((MediaPreviewKind::Image, "image/gif"));
    }
    // WebP: RIFF....WEBP
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some((MediaPreviewKind::Image, "image/webp"));
    }
    // BMP: BM
    if bytes.len() >= 2 && &bytes[0..2] == b"BM" {
        return Some((MediaPreviewKind::Image, "image/bmp"));
    }
    // ICO / CUR: 00 00 01 00 or 00 00 02 00
    if bytes.len() >= 4
        && bytes[0] == 0x00
        && bytes[1] == 0x00
        && (bytes[2] == 0x01 || bytes[2] == 0x02)
        && bytes[3] == 0x00
    {
        return Some((MediaPreviewKind::Image, "image/x-icon"));
    }
    // TIFF: II*\0 or MM\0*
    if bytes.len() >= 4 && ((&bytes[0..4] == b"II*\x00") || (&bytes[0..4] == b"MM\x00*")) {
        return Some((MediaPreviewKind::Image, "image/tiff"));
    }
    // ISO BMFF (AVIF / HEIC / HEIF): `....ftyp<brand>`
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        let major = &bytes[8..12];
        if matches!(major, b"avif" | b"avis") {
            return Some((MediaPreviewKind::Image, "image/avif"));
        }
        if matches!(
            major,
            b"heic"
                | b"heix"
                | b"hevc"
                | b"hevx"
                | b"heim"
                | b"heis"
                | b"hevm"
                | b"hevs"
                | b"mif1"
                | b"msf1"
                | b"heif"
        ) {
            return Some((MediaPreviewKind::Image, "image/heic"));
        }
        // Check compatible brands inside the ftyp box header (first 64 bytes)
        let box_end = bytes.len().min(64);
        for chunk in bytes[12..box_end].as_chunks::<4>().0 {
            if matches!(chunk, b"avif" | b"avis") {
                return Some((MediaPreviewKind::Image, "image/avif"));
            }
            if matches!(chunk, b"heic" | b"heix" | b"hevc" | b"hevx" | b"heif") {
                return Some((MediaPreviewKind::Image, "image/heic"));
            }
        }
    }
    // PDF: `%PDF-` within the first 1024 bytes (PDF 1.7 spec §7.5.2)
    let pdf_scan_end = bytes.len().min(1024);
    if bytes[..pdf_scan_end].windows(5).any(|w| w == b"%PDF-") {
        return Some((MediaPreviewKind::Pdf, "application/pdf"));
    }
    // SVG: only when filename explicitly has `.svg` extension, valid UTF-8 prefix, no NUL bytes, contains `<svg`
    let has_svg_ext = is_svg_extension(path) || fallback_path.is_some_and(is_svg_extension);
    if has_svg_ext && !bytes.contains(&0) {
        let head_len = bytes.len().min(8192);
        let head_str = String::from_utf8_lossy(&bytes[..head_len]);
        let trimmed = head_str.trim_start_matches('\u{FEFF}').trim_start();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("<svg") {
            return Some((MediaPreviewKind::Image, "image/svg+xml"));
        }
    }
    None
}

fn detect_and_validate_media(
    path: &str,
    fallback_path: Option<&str>,
    bytes: &[u8],
    expected_kind: MediaPreviewKind,
) -> FlipResult<(MediaPreviewKind, &'static str)> {
    let Some((sniffed_kind, mime)) = sniff_media_magic(path, fallback_path, bytes) else {
        let label = match expected_kind {
            MediaPreviewKind::Image => "image",
            MediaPreviewKind::Pdf => "PDF document",
        };
        return Err(FlipError::InvalidArgument(format!(
            "File content is not a valid {label} (unrecognized header)."
        )));
    };
    if sniffed_kind != expected_kind {
        return Err(FlipError::InvalidArgument(
            "File content does not match its extension type.".into(),
        ));
    }
    Ok((sniffed_kind, mime))
}

fn format_media_limit_label(limit: usize) -> String {
    if limit >= 1024 * 1024 {
        format!("{:.0} MiB", limit as f64 / (1024.0 * 1024.0))
    } else if limit >= 1024 {
        format!("{:.0} KiB", limit as f64 / 1024.0)
    } else {
        format!("{limit} B")
    }
}

fn format_media_limit_exceeded(size: u64, limit: usize) -> String {
    let limit_label = format_media_limit_label(limit);
    let size_label = if size >= 1024 * 1024 {
        format!("{:.2} MiB", size as f64 / (1024.0 * 1024.0))
    } else if size >= 1024 {
        format!("{:.1} KiB", size as f64 / 1024.0)
    } else {
        format!("{size} B")
    };
    format!("File exceeds the {limit_label} preview limit ({size_label}).")
}

fn format_media_limit_only(limit: usize) -> String {
    format!(
        "File exceeded the {} preview limit.",
        format_media_limit_label(limit)
    )
}

/// Read a local image or PDF file for strictly read-only built-in preview (up to 50 MiB).
/// Enforces canonicalization, regular-file check, hard 50 MiB cap, and magic-byte validation.
pub fn read_local_media_preview_file(
    raw_path: &str,
    max_bytes: usize,
) -> FlipResult<SessionMediaPreviewPayload> {
    let limit = max_bytes.clamp(1024, MAX_MEDIA_PREVIEW_BYTES);
    let expanded = expand_local_path(raw_path, None);
    let resolved = std::fs::canonicalize(&expanded).map_err(|e| {
        FlipError::Io(std::io::Error::new(
            e.kind(),
            format!("cannot resolve local file '{}': {e}", expanded.display()),
        ))
    })?;
    let resolved_str = resolved.to_string_lossy().into_owned();
    let expected_kind = classify_media_extension(&resolved_str)
        .or_else(|| classify_media_extension(raw_path))
        .ok_or_else(|| {
            FlipError::InvalidArgument(
                "Unsupported file type for media preview (only images and PDF are supported)."
                    .into(),
            )
        })?;
    let meta = std::fs::metadata(&resolved)?;
    if !meta.is_file() {
        return Err(FlipError::InvalidArgument(
            "Target local path is not a regular file".into(),
        ));
    }
    let size = meta.len();
    if size == 0 {
        return Err(FlipError::InvalidArgument(
            "Local file is empty and cannot be previewed as an image or PDF.".into(),
        ));
    }
    if size > limit as u64 {
        return Err(FlipError::InvalidArgument(format_media_limit_exceeded(
            size, limit,
        )));
    }
    let f = std::fs::File::open(&resolved)?;
    let mut bytes = Vec::with_capacity((size as usize).min(limit));
    f.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.is_empty() {
        return Err(FlipError::InvalidArgument(
            "Local file is empty and cannot be previewed as an image or PDF.".into(),
        ));
    }
    if bytes.len() > limit {
        return Err(FlipError::InvalidArgument(format_media_limit_only(limit)));
    }
    let (media_kind, mime_type) =
        detect_and_validate_media(&resolved_str, Some(raw_path), &bytes, expected_kind)?;
    let file_name = if classify_media_extension(&resolved_str).is_some() {
        resolved.file_name().and_then(|s| s.to_str())
    } else {
        Path::new(raw_path).file_name().and_then(|s| s.to_str())
    }
    .or_else(|| resolved.file_name().and_then(|s| s.to_str()))
    .unwrap_or("preview")
    .to_string();
    let size_bytes = bytes.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    Ok(SessionMediaPreviewPayload {
        path: raw_path.to_string(),
        resolved_path: resolved_str,
        file_name,
        media_kind,
        mime_type: mime_type.to_string(),
        original_size: size,
        size_bytes,
        permissions: local_meta_mode(&meta),
        mtime,
        bytes,
    })
}

const DANGEROUS_LOCAL_OPEN_EXTENSIONS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "ksh",
    "csh",
    "fish",
    "command",
    "tool",
    "app",
    "pkg",
    "mpkg",
    "dmg",
    "workflow",
    "scpt",
    "applescript",
    "action",
    "terminal",
    "exe",
    "bat",
    "cmd",
    "com",
    "msi",
    "ps1",
    "vbs",
    "jar",
    "run",
    "bin",
    "desktop",
    "inetloc",
    "webloc",
];

/// Validate a local file before opening with the OS default application (v0.6.1 M2).
/// Canonicalizes symlinks first, then blocks directories/bundles, Unix executable bits (`mode & 0o111`),
/// and dangerous script/installer/app extensions so clicking a symlink or log line can never execute code.
pub fn validate_local_file_open_safe(raw_path: &str) -> FlipResult<PathBuf> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(FlipError::InvalidArgument(
            "local path cannot be empty".into(),
        ));
    }
    let expanded = expand_local_path(trimmed, None);
    let resolved = std::fs::canonicalize(&expanded).map_err(|e| {
        FlipError::Io(std::io::Error::new(
            e.kind(),
            format!("cannot resolve local file '{}': {e}", expanded.display()),
        ))
    })?;
    let meta = std::fs::metadata(&resolved)?;
    if !meta.is_file() {
        return Err(FlipError::PolicyDenied {
            code: "LOCAL_OPEN_UNSAFE_TARGET".into(),
            stage: "local_open".into(),
            message: format!(
                "Refused to open '{}' with default app: resolved target is not a regular file (use Reveal in Finder instead).",
                resolved.display()
            ),
        });
    }
    if local_meta_is_executable(&meta) {
        return Err(FlipError::PolicyDenied {
            code: "LOCAL_OPEN_EXECUTABLE_BLOCKED".into(),
            stage: "local_open".into(),
            message: format!(
                "Refused to open executable file '{}' with system default application.",
                resolved.display()
            ),
        });
    }
    // Check both resolved filename and any bundle ancestor (e.g., inside `.app` / `.workflow`)
    for comp in resolved.components() {
        let name = comp.as_os_str().to_string_lossy();
        if let Some((_, ext)) = name.rsplit_once('.') {
            let lower = ext.to_ascii_lowercase();
            if DANGEROUS_LOCAL_OPEN_EXTENSIONS.contains(&lower.as_str()) {
                return Err(FlipError::PolicyDenied {
                    code: "LOCAL_OPEN_EXECUTABLE_BLOCKED".into(),
                    stage: "local_open".into(),
                    message: format!(
                        "Refused to open potentially executable/script file '{}' (.{}).",
                        resolved.display(),
                        lower
                    ),
                });
            }
        }
    }
    Ok(resolved)
}

fn emit_state_event(
    tx: &broadcast::Sender<SessionEvent>,
    rt: &SessionRuntime,
    state: SessionState,
    connection_stage: Option<ConnectionStage>,
    exit_code: Option<i32>,
    error: Option<String>,
    error_payload: Option<FlipErrorPayload>,
) {
    let (session_id, host_id, negotiated_kex, reconnect_attempt, tmux_binding, ssh_conn_epoch) = {
        let mut info = rt.info.lock().unwrap();
        info.state = state;
        if connection_stage.is_some() {
            info.connection_stage = connection_stage;
        }
        if exit_code.is_some() {
            info.exit_code = exit_code;
        }
        if error.is_some() {
            info.error = error.clone();
        }
        if error_payload.is_some() {
            info.error_payload = error_payload.clone();
        }
        (
            info.session_id.clone(),
            info.host_id.clone(),
            info.negotiated_kex.clone(),
            info.reconnect_attempt,
            info.tmux_binding.clone(),
            info.ssh_conn_epoch,
        )
    };
    let event_seq = rt.buffer.next_event_seq();
    let _ = tx.send(SessionEvent {
        session_id,
        host_id,
        event_seq,
        state,
        connection_stage,
        exit_code,
        error,
        error_payload,
        negotiated_kex,
        reconnect_attempt,
        tmux_binding,
        ssh_conn_epoch,
    });
    rt.status_notify.notify_waiters();
}
