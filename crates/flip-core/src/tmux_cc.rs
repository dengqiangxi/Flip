//! Remote `tmux -CC` Native Control Mode runtime manager.
//!
//! Bridges a remote `tmux -CC` SSH exec channel directly into native Flip `SessionManager`
//! virtual panes (`SessionTransport::TmuxControlPane`), preserving Flip's native scrollback,
//! search (`⌘F`), OSC 7/133 command blocks, link/media preview, and native SplitView/Tab layouts.
//!
//! Security invariants:
//! - Enforces `ensure_host_allows_tmux_attach` (strictly refuses `StrictReadonly` hosts).
//! - Uses `send-keys -H -t %<id> <hex...>` for all user input (zero shell/tmux command injection).
//! - Respects `read_only` flag by dropping outbound user keystrokes and mutating control commands.
//! - Cleanly tears down virtual pane sessions and any on-demand SSH handle / jump chain on detach.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flip_primitives::tmux::{TMUX_FIELD_SEP, TmuxAttachConfig, TmuxSessionBinding};
use flip_primitives::tmux_control::{
    TmuxControlEvent, TmuxControlLineParser, TmuxLayoutNode, build_control_mode_exec_command,
    encode_capture_pane, encode_kill_pane, encode_kill_window, encode_new_window,
    encode_refresh_client_size, encode_rename_window, encode_resize_pane, encode_send_keys_hex,
    encode_split_window, parse_tmux_layout,
};
use russh::ChannelMsg;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, broadcast, mpsc};

use crate::cluster::exec::dial_non_interactive_ssh_handle;
use crate::error::{FlipError, FlipResult};
use crate::session::{SessionKind, SessionManager, SessionState, TmuxControlPaneHandle};
use crate::ssh::client::{FlipSshHandler, JumpChainGuard};
use crate::store::identity::ConnectionIdentitySnapshot;
use crate::store::{Store, new_uuid_v7};
use crate::tmux::ensure_host_allows_tmux_attach;

const LIST_WINDOWS_FMT: &str = concat!(
    "list-windows -F \"",
    "#{window_id}",
    "::FLIP_SEP::",
    "#{window_name}",
    "::FLIP_SEP::",
    "#{window_active}",
    "::FLIP_SEP::",
    "#{window_layout}",
    "::FLIP_SEP::",
    "#{pane_id}",
    "\"\n"
);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxCcAttachRequest {
    pub host_id: String,
    #[serde(default)]
    pub source_session_id: Option<String>,
    pub attach: TmuxAttachConfig,
    #[serde(default = "default_cc_cols")]
    pub cols: u16,
    #[serde(default = "default_cc_rows")]
    pub rows: u16,
    #[serde(default)]
    pub owner_window: Option<String>,
    #[serde(default)]
    pub private_mode: bool,
    #[serde(default)]
    pub accept_new_host_keys: bool,
}

fn default_cc_cols() -> u16 {
    140
}
fn default_cc_rows() -> u16 {
    40
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxCcWindowState {
    pub window_id: String,
    pub name: String,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_pane_id: Option<String>,
    pub layout: TmuxLayoutNode,
    /// Map from tmux `%<pane_id>` -> Flip virtual `session_id` in `SessionManager`.
    pub pane_sessions: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxCcSessionState {
    pub cc_id: String,
    pub host_id: String,
    pub host_label: String,
    pub tmux_session_id: String,
    pub tmux_session_name: String,
    pub read_only: bool,
    pub private_mode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_window: Option<String>,
    pub connected: bool,
    pub windows: Vec<TmuxCcWindowState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxCcEvent {
    /// `"state"` | `"exit"`
    pub kind: String,
    pub state: TmuxCcSessionState,
}

#[derive(Debug, Clone)]
pub(crate) enum PendingCcResponse {
    Ignore,
    ListWindows,
    CapturePane { pane_id: String },
}

#[derive(Debug, Clone)]
pub(crate) struct OutboundCcCommand {
    pub(crate) line: String,
    pub(crate) expectation: PendingCcResponse,
}

impl OutboundCcCommand {
    pub(crate) fn ignore(line: String) -> Self {
        Self {
            line,
            expectation: PendingCcResponse::Ignore,
        }
    }
}

struct LivePaneBridge {
    session_id: String,
    output_tx: mpsc::Sender<Vec<u8>>,
    hydrated: bool,
}

/// Pure, testable state machine bridging `tmux -CC` control events <-> `SessionManager` panes.
pub(crate) struct TmuxControlStateMachine {
    state: TmuxCcSessionState,
    socket_name: Option<String>,
    tmux_version: Option<String>,
    windows_by_id: BTreeMap<String, TmuxCcWindowState>,
    panes: HashMap<String, LivePaneBridge>,
    pending_cmds: VecDeque<PendingCcResponse>,
    sessions: Arc<SessionManager>,
    cmd_tx: mpsc::UnboundedSender<OutboundCcCommand>,
}

impl TmuxControlStateMachine {
    pub(crate) fn new(
        state: TmuxCcSessionState,
        socket_name: Option<String>,
        tmux_version: Option<String>,
        sessions: Arc<SessionManager>,
        cmd_tx: mpsc::UnboundedSender<OutboundCcCommand>,
    ) -> Self {
        Self {
            state,
            socket_name,
            tmux_version,
            windows_by_id: BTreeMap::new(),
            panes: HashMap::new(),
            pending_cmds: VecDeque::new(),
            sessions,
            cmd_tx,
        }
    }

    pub(crate) fn enqueue_command(&mut self, line: String, expectation: PendingCcResponse) {
        let _ = self.cmd_tx.send(OutboundCcCommand { line, expectation });
    }

    /// Record the expectation of an outbound command at the exact moment it is written to the
    /// SSH channel so `pending_cmds` stays strictly aligned with tmux's FIFO stdin execution.
    pub(crate) fn record_sent_command(&mut self, expectation: PendingCcResponse) {
        self.pending_cmds.push_back(expectation);
    }

    pub(crate) fn snapshot(&self) -> TmuxCcSessionState {
        let mut s = self.state.clone();
        s.windows = self.windows_by_id.values().cloned().collect();
        s
    }

    fn ensure_pane_session(&mut self, window_id: &str, window_name: &str, pane_id: &str) -> String {
        if let Some(existing) = self.panes.get(pane_id) {
            return existing.session_id.clone();
        }
        let title = format!("{} · {} ({})", self.state.host_label, window_name, pane_id);
        let binding = TmuxSessionBinding {
            session_name: self.state.tmux_session_name.clone(),
            session_id: Some(self.state.tmux_session_id.clone()),
            socket_name: self.socket_name.clone(),
            read_only: self.state.read_only,
            identity: None,
            post_exit_state: flip_primitives::tmux::TmuxPostExitState::Active,
            post_exit_detail: None,
            tmux_version: self.tmux_version.clone(),
            control_mode: true,
            control_client_id: Some(self.state.cc_id.clone()),
            control_pane_id: Some(pane_id.to_string()),
            control_window_id: Some(window_id.to_string()),
        };

        let Ok((info, handle)) = self.sessions.open_tmux_control_pane_session(
            self.state.host_id.clone(),
            title,
            binding,
            120,
            34,
            self.state.owner_window.clone(),
            self.state.private_mode,
        ) else {
            return String::new();
        };

        let TmuxControlPaneHandle {
            session_id,
            output_tx,
            mut input_rx,
            mut resize_rx,
            close_notify,
        } = handle;

        let cmd_tx_in = self.cmd_tx.clone();
        let pane_in = pane_id.to_string();
        let read_only = self.state.read_only;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = close_notify.notified() => break,
                    maybe_bytes = input_rx.recv() => {
                        let Some(bytes) = maybe_bytes else { break };
                        if read_only || bytes.is_empty() {
                            continue;
                        }
                        if let Ok(cmds) = encode_send_keys_hex(&pane_in, &bytes) {
                            for c in cmds {
                                if cmd_tx_in.send(OutboundCcCommand::ignore(c)).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    maybe_size = resize_rx.recv() => {
                        let Some((cols, rows)) = maybe_size else { continue };
                        if read_only {
                            continue;
                        }
                        if let Ok(rcmd) = encode_resize_pane(&pane_in, cols, rows) {
                            let _ = cmd_tx_in.send(OutboundCcCommand::ignore(rcmd));
                        }
                    }
                }
            }
        });

        self.panes.insert(
            pane_id.to_string(),
            LivePaneBridge {
                session_id: session_id.clone(),
                output_tx,
                hydrated: false,
            },
        );
        if let Ok(cap_cmd) = encode_capture_pane(pane_id) {
            self.enqueue_command(
                cap_cmd,
                PendingCcResponse::CapturePane {
                    pane_id: pane_id.to_string(),
                },
            );
        }
        let _ = info;
        session_id
    }

    fn sync_window_panes(
        &mut self,
        window_id: &str,
        name: &str,
        layout: &TmuxLayoutNode,
    ) -> HashMap<String, String> {
        let mut pane_ids = Vec::new();
        layout.collect_pane_ids(&mut pane_ids);
        let mut map = HashMap::new();
        for pid in pane_ids {
            let sid = self.ensure_pane_session(window_id, name, &pid);
            if !sid.is_empty() {
                map.insert(pid, sid);
            }
        }
        map
    }

    fn prune_orphan_panes(&mut self) {
        let mut live_panes = HashSet::new();
        for win in self.windows_by_id.values() {
            for pid in win.pane_sessions.keys() {
                live_panes.insert(pid.clone());
            }
        }
        let removed: Vec<String> = self
            .panes
            .keys()
            .filter(|pid| !live_panes.contains(*pid))
            .cloned()
            .collect();
        for pid in removed {
            if let Some(bridge) = self.panes.remove(&pid) {
                self.sessions.mark_tmux_control_pane_exited(
                    &bridge.session_id,
                    Some("tmux pane closed".into()),
                );
            }
        }
    }

    /// Process one parsed `TmuxControlEvent`. Returns `true` when window/layout state changed.
    pub(crate) fn handle_event(&mut self, ev: TmuxControlEvent) -> bool {
        match ev {
            TmuxControlEvent::Output { pane_id, data } => {
                if let Some(bridge) = self.panes.get(&pane_id) {
                    let _ = bridge.output_tx.try_send(data);
                }
                false
            }
            TmuxControlEvent::CommandResponse {
                from_client_stdin,
                is_error,
                lines,
                ..
            } => {
                // Ignore startup attach-session / keybinding command blocks (`flags == 0`) so
                // they never consume expectations queued for our stdin commands (`flags == 1`).
                if !from_client_stdin {
                    return false;
                }
                let expectation = self
                    .pending_cmds
                    .pop_front()
                    .unwrap_or(PendingCcResponse::Ignore);
                if is_error {
                    return false;
                }
                match expectation {
                    PendingCcResponse::Ignore => false,
                    PendingCcResponse::CapturePane { pane_id } => {
                        if let Some(bridge) = self.panes.get_mut(&pane_id)
                            && !bridge.hydrated
                        {
                            bridge.hydrated = true;
                            // Trim trailing blank lines from capture-pane before hydrating screen
                            let mut trimmed = lines;
                            while trimmed.last().is_some_and(|l| l.is_empty()) {
                                trimmed.pop();
                            }
                            if !trimmed.is_empty() {
                                let joined = format!("{}\r\n", trimmed.join("\r\n"));
                                let _ = bridge.output_tx.try_send(joined.into_bytes());
                            }
                        }
                        false
                    }
                    PendingCcResponse::ListWindows => {
                        let mut next_windows = BTreeMap::new();
                        for line in lines {
                            let parts: Vec<&str> = line.split(TMUX_FIELD_SEP).collect();
                            if parts.len() < 4 {
                                continue;
                            }
                            let wid = parts[0].trim().to_string();
                            let wname = parts[1].to_string();
                            let active = parts[2].trim() == "1";
                            let layout_str = parts[3].trim();
                            let active_pane = parts
                                .get(4)
                                .map(|s| s.trim())
                                .filter(|s| s.starts_with('%'))
                                .map(str::to_string);
                            if wid.is_empty() {
                                continue;
                            }
                            let Ok(layout) = parse_tmux_layout(layout_str) else {
                                continue;
                            };
                            let pane_sessions = self.sync_window_panes(&wid, &wname, &layout);
                            next_windows.insert(
                                wid.clone(),
                                TmuxCcWindowState {
                                    window_id: wid,
                                    name: wname,
                                    active,
                                    active_pane_id: active_pane,
                                    layout,
                                    pane_sessions,
                                },
                            );
                        }
                        if !next_windows.is_empty() {
                            self.windows_by_id = next_windows;
                            self.prune_orphan_panes();
                            true
                        } else {
                            false
                        }
                    }
                }
            }
            TmuxControlEvent::WindowAdd { .. } => {
                self.enqueue_command(LIST_WINDOWS_FMT.to_string(), PendingCcResponse::ListWindows);
                false
            }
            TmuxControlEvent::WindowClose { window_id } => {
                let changed = self.windows_by_id.remove(&window_id).is_some();
                if changed {
                    self.prune_orphan_panes();
                }
                changed
            }
            TmuxControlEvent::WindowRenamed { window_id, name } => {
                if let Some(win) = self.windows_by_id.get_mut(&window_id) {
                    win.name = name;
                    true
                } else {
                    false
                }
            }
            TmuxControlEvent::LayoutChange { window_id, layout } => {
                let Ok(parsed) = parse_tmux_layout(&layout) else {
                    return false;
                };
                let existing_name = self
                    .windows_by_id
                    .get(&window_id)
                    .map(|w| w.name.clone())
                    .unwrap_or_else(|| window_id.clone());
                let active = self
                    .windows_by_id
                    .get(&window_id)
                    .map(|w| w.active)
                    .unwrap_or(true);
                let active_pane_id = self
                    .windows_by_id
                    .get(&window_id)
                    .and_then(|w| w.active_pane_id.clone());
                let pane_sessions = self.sync_window_panes(&window_id, &existing_name, &parsed);
                self.windows_by_id.insert(
                    window_id.clone(),
                    TmuxCcWindowState {
                        window_id,
                        name: existing_name,
                        active,
                        active_pane_id,
                        layout: parsed,
                        pane_sessions,
                    },
                );
                self.prune_orphan_panes();
                true
            }
            TmuxControlEvent::SessionChanged {
                session_id,
                session_name,
            } => {
                self.state.tmux_session_id = session_id;
                self.state.tmux_session_name = session_name;
                self.enqueue_command(LIST_WINDOWS_FMT.to_string(), PendingCcResponse::ListWindows);
                true
            }
            TmuxControlEvent::WindowPaneChanged { window_id, pane_id } => {
                if let Some(win) = self.windows_by_id.get_mut(&window_id) {
                    win.active_pane_id = Some(pane_id);
                    true
                } else {
                    false
                }
            }
            TmuxControlEvent::Exit { reason } => {
                self.state.connected = false;
                self.state.exit_reason = reason.or_else(|| Some("detached".into()));
                self.teardown_all_panes();
                true
            }
        }
    }

    pub(crate) fn teardown_all_panes(&mut self) {
        let reason = self
            .state
            .exit_reason
            .clone()
            .unwrap_or_else(|| "tmux -CC detached".into());
        for (_, bridge) in self.panes.drain() {
            self.sessions
                .mark_tmux_control_pane_exited(&bridge.session_id, Some(reason.clone()));
        }
        self.windows_by_id.clear();
    }
}

struct RunningCcClient {
    state: Arc<Mutex<TmuxCcSessionState>>,
    read_only: bool,
    private_mode: bool,
    owner_window: Option<String>,
    cmd_tx: mpsc::UnboundedSender<OutboundCcCommand>,
    stop_notify: Arc<Notify>,
}

pub struct TmuxControlManager {
    clients: Arc<Mutex<HashMap<String, RunningCcClient>>>,
    events_tx: broadcast::Sender<TmuxCcEvent>,
}

impl Default for TmuxControlManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TmuxControlManager {
    pub fn new() -> Self {
        let (events_tx, _) = broadcast::channel(128);
        Self {
            clients: Arc::new(Mutex::new(HashMap::new())),
            events_tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<TmuxCcEvent> {
        self.events_tx.subscribe()
    }

    pub fn list(&self) -> Vec<TmuxCcSessionState> {
        self.clients
            .lock()
            .unwrap()
            .values()
            .map(|c| c.state.lock().unwrap().clone())
            .collect()
    }

    /// Return active `-CC` clients visible to `window_label`, excluding any private clients or
    /// window-owned clients belonging to other windows.
    pub fn list_for_window(&self, window_label: &str) -> Vec<TmuxCcSessionState> {
        self.clients
            .lock()
            .unwrap()
            .values()
            .filter(|c| match c.owner_window.as_deref() {
                Some(owner) => owner == window_label,
                None => !c.private_mode,
            })
            .map(|c| c.state.lock().unwrap().clone())
            .collect()
    }

    /// Enforce cross-window private isolation before allowing any control command on `cc_id`.
    pub fn check_window_access(&self, cc_id: &str, window_label: &str) -> FlipResult<()> {
        let guard = self.clients.lock().unwrap();
        if let Some(client) = guard.get(cc_id)
            && client.private_mode
            && client.owner_window.as_deref() != Some(window_label)
        {
            return Err(FlipError::PolicyDenied {
                code: "CROSS_WINDOW_PRIVATE_DENIED".into(),
                stage: "tmux_cc".into(),
                message: "Cannot access a private tmux -CC session owned by another window.".into(),
            });
        }
        Ok(())
    }

    /// Attach to a remote tmux session in native `-CC` Control Mode.
    pub async fn attach(
        &self,
        store: Arc<Store>,
        sessions: Arc<SessionManager>,
        req: TmuxCcAttachRequest,
    ) -> FlipResult<TmuxCcSessionState> {
        ensure_host_allows_tmux_attach(&store, &req.host_id)?;
        let host = store.get_host(&req.host_id)?;
        let expected_conn_hash =
            ConnectionIdentitySnapshot::for_host(&store, &req.host_id)?.identity_hash;
        let exec_cmd = build_control_mode_exec_command(&req.attach)?;

        // Prefer reusing an existing SSH handle whose frozen connect-time identity hash matches
        // `expected_conn_hash` (CR P1-03); fail closed on invalid/drifted explicit `source_session_id`.
        let mut owned_handle: Option<Arc<russh::client::Handle<FlipSshHandler>>> = None;
        let mut owned_chain_guard: Option<Arc<JumpChainGuard>> = None;
        let ssh_handle = if let Some(ref sid) = req.source_session_id {
            let Ok(info) = sessions.get_session(sid) else {
                return Err(FlipError::PolicyDenied {
                    code: "TMUX_SOURCE_SESSION_UNAVAILABLE".into(),
                    stage: "tmux_cc".into(),
                    message: "Source SSH session is no longer available. Reconnect before starting tmux -CC.".into(),
                });
            };
            if info.kind != SessionKind::Ssh
                || info.state != SessionState::Running
                || info.host_id.as_deref() != Some(req.host_id.as_str())
            {
                return Err(FlipError::PolicyDenied {
                    code: "TMUX_SOURCE_SESSION_UNAVAILABLE".into(),
                    stage: "tmux_cc".into(),
                    message: "Source SSH session is no longer running for this host. Reconnect before starting tmux -CC.".into(),
                });
            }
            let Some(h) = sessions.get_ssh_handle(sid).filter(|h| !h.is_closed()) else {
                return Err(FlipError::PolicyDenied {
                    code: "TMUX_SOURCE_SESSION_UNAVAILABLE".into(),
                    stage: "tmux_cc".into(),
                    message: "Source SSH transport is closed. Reconnect before starting tmux -CC."
                        .into(),
                });
            };
            if sessions.get_ssh_connected_identity_hash(sid).as_deref()
                != Some(expected_conn_hash.as_str())
            {
                return Err(FlipError::PolicyDenied {
                    code: "TMUX_CONNECTION_IDENTITY_DRIFT".into(),
                    stage: "tmux_cc".into(),
                    message: "Host SSH connection settings changed after this terminal was opened. Reconnect to the updated host before starting tmux -CC.".into(),
                });
            }
            h
        } else if !req.private_mode
            && let Some((_sid, _gen, h)) = sessions
                .get_non_private_ssh_handle_for_host_with_identity(
                    &req.host_id,
                    &expected_conn_hash,
                )
            && !h.is_closed()
        {
            h
        } else {
            let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
            let authed = dial_non_interactive_ssh_handle(
                Arc::clone(&store),
                &req.host_id,
                "tmux-cc",
                std::time::Instant::now() + Duration::from_secs(12),
                cancel_rx,
                req.accept_new_host_keys,
            )
            .await
            .map_err(|e| {
                let msg = match e {
                    crate::cluster::exec::DialSshError::Cancelled => "cancelled".into(),
                    crate::cluster::exec::DialSshError::TimedOut(m)
                    | crate::cluster::exec::DialSshError::NeedsManualAuth(m)
                    | crate::cluster::exec::DialSshError::Failed(m) => m,
                };
                FlipError::SshProtocol {
                    stage: "tmux_cc_dial".into(),
                    message: format!("failed to connect SSH for tmux -CC: {msg}"),
                }
            })?;
            let h = Arc::new(authed.handle);
            owned_handle = Some(Arc::clone(&h));
            owned_chain_guard = authed.chain_guard;
            h
        };

        let mut channel =
            ssh_handle
                .channel_open_session()
                .await
                .map_err(|e| FlipError::SshProtocol {
                    stage: "tmux_cc_channel".into(),
                    message: format!("failed to open SSH channel for tmux -CC: {e}"),
                })?;
        channel
            .exec(true, exec_cmd.as_bytes())
            .await
            .map_err(|e| FlipError::SshProtocol {
                stage: "tmux_cc_exec".into(),
                message: format!("failed to start tmux -CC exec: {e}"),
            })?;

        let cc_id = format!("tmux-cc-{}", new_uuid_v7());
        let initial_state = TmuxCcSessionState {
            cc_id: cc_id.clone(),
            host_id: req.host_id.clone(),
            host_label: host.label.clone(),
            tmux_session_id: req
                .attach
                .session_id
                .clone()
                .unwrap_or_else(|| req.attach.session_name.clone()),
            tmux_session_name: req.attach.session_name.clone(),
            read_only: req.attach.read_only,
            private_mode: req.private_mode,
            owner_window: req.owner_window.clone(),
            connected: true,
            windows: Vec::new(),
            exit_reason: None,
        };

        let state_arc = Arc::new(Mutex::new(initial_state.clone()));
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<OutboundCcCommand>();
        let stop_notify = Arc::new(Notify::new());

        {
            self.clients.lock().unwrap().insert(
                cc_id.clone(),
                RunningCcClient {
                    state: Arc::clone(&state_arc),
                    read_only: req.attach.read_only,
                    private_mode: req.private_mode,
                    owner_window: req.owner_window.clone(),
                    cmd_tx: cmd_tx.clone(),
                    stop_notify: Arc::clone(&stop_notify),
                },
            );
        }

        let mut sm = TmuxControlStateMachine::new(
            initial_state.clone(),
            req.attach.socket_name.clone(),
            req.attach
                .tmux_version
                .map(|(ma, mi)| format!("tmux {ma}.{mi}")),
            Arc::clone(&sessions),
            cmd_tx.clone(),
        );

        // Bootstrap client viewport dimensions & initial window/pane layout tree
        let _ = cmd_tx.send(OutboundCcCommand::ignore(encode_refresh_client_size(
            req.cols, req.rows,
        )));
        sm.enqueue_command(LIST_WINDOWS_FMT.to_string(), PendingCcResponse::ListWindows);

        let clients_map = Arc::clone(&self.clients);
        let events_tx = self.events_tx.clone();
        let state_loop = Arc::clone(&state_arc);
        let cc_id_loop = cc_id.clone();

        tokio::spawn(async move {
            let mut parser = TmuxControlLineParser::new();
            let mut exit_emitted = false;
            let mut manual_detach_reason: Option<String> = None;
            loop {
                tokio::select! {
                    _ = stop_notify.notified() => {
                        let _ = channel.data(b"detach-client\n".as_slice()).await;
                        let _ = channel.eof().await;
                        let _ = channel.close().await;
                        manual_detach_reason = Some("detached by user".into());
                        break;
                    }
                    Some(outbound) = cmd_rx.recv() => {
                        sm.record_sent_command(outbound.expectation);
                        if channel.data(outbound.line.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    msg = channel.wait() => {
                        match msg {
                            Some(ChannelMsg::Data { data }) => {
                                let events = parser.feed(data.as_ref());
                                let mut dirty = false;
                                let mut saw_exit = false;
                                for ev in events {
                                    let is_exit = matches!(ev, TmuxControlEvent::Exit { .. });
                                    if sm.handle_event(ev) {
                                        dirty = true;
                                    }
                                    if is_exit {
                                        saw_exit = true;
                                    }
                                }
                                if dirty {
                                    let snap = sm.snapshot();
                                    *state_loop.lock().unwrap() = snap.clone();
                                    let _ = events_tx.send(TmuxCcEvent {
                                        kind: if saw_exit { "exit".into() } else { "state".into() },
                                        state: snap,
                                    });
                                    if saw_exit {
                                        exit_emitted = true;
                                    }
                                }
                                if saw_exit {
                                    break;
                                }
                            }
                            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }

            if !exit_emitted {
                sm.handle_event(TmuxControlEvent::Exit {
                    reason: manual_detach_reason.or_else(|| Some("tmux -CC stream closed".into())),
                });
                let snap = sm.snapshot();
                *state_loop.lock().unwrap() = snap.clone();
                let _ = events_tx.send(TmuxCcEvent {
                    kind: "exit".into(),
                    state: snap,
                });
            }

            clients_map.lock().unwrap().remove(&cc_id_loop);
            if let Some(h) = owned_handle {
                let _ = tokio::time::timeout(
                    Duration::from_millis(500),
                    h.disconnect(russh::Disconnect::ByApplication, "tmux-cc detach", "en"),
                )
                .await;
            }
            if let Some(cg) = owned_chain_guard {
                cg.teardown_now();
            }
        });

        // Give tmux -CC up to 1.5s to return its initial list-windows snapshot so caller receives live windows right away
        for _ in 0..30 {
            let cur = state_arc.lock().unwrap().clone();
            if !cur.windows.is_empty() || !cur.connected {
                return Ok(cur);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(state_arc.lock().unwrap().clone())
    }

    fn send_mutating_cmd(&self, cc_id: &str, cmd: String) -> FlipResult<()> {
        let guard = self.clients.lock().unwrap();
        let client = guard
            .get(cc_id)
            .ok_or_else(|| FlipError::NotFound(format!("tmux -CC client not found: {cc_id}")))?;
        if client.read_only {
            return Err(FlipError::PolicyDenied {
                code: "TMUX_CC_READ_ONLY".into(),
                stage: "tmux_cc".into(),
                message: "Cannot modify panes or windows in a read-only tmux -CC session".into(),
            });
        }
        client
            .cmd_tx
            .send(OutboundCcCommand::ignore(cmd))
            .map_err(|_| FlipError::Storage("tmux -CC control channel closed".into()))
    }

    pub fn new_window(&self, cc_id: &str, window_name: Option<&str>) -> FlipResult<()> {
        let cmd = encode_new_window(window_name)?;
        self.send_mutating_cmd(cc_id, cmd)
    }

    pub fn split_pane(&self, cc_id: &str, pane_id: &str, horizontal: bool) -> FlipResult<()> {
        let cmd = encode_split_window(pane_id, horizontal)?;
        self.send_mutating_cmd(cc_id, cmd)
    }

    pub fn kill_pane(&self, cc_id: &str, pane_id: &str) -> FlipResult<()> {
        let cmd = encode_kill_pane(pane_id)?;
        self.send_mutating_cmd(cc_id, cmd)
    }

    pub fn kill_window(&self, cc_id: &str, window_id: &str) -> FlipResult<()> {
        let cmd = encode_kill_window(window_id)?;
        self.send_mutating_cmd(cc_id, cmd)
    }

    pub fn rename_window(&self, cc_id: &str, window_id: &str, new_name: &str) -> FlipResult<()> {
        let cmd = encode_rename_window(window_id, new_name)?;
        self.send_mutating_cmd(cc_id, cmd)
    }

    pub fn refresh_size(&self, cc_id: &str, cols: u16, rows: u16) -> FlipResult<()> {
        let guard = self.clients.lock().unwrap();
        let client = guard
            .get(cc_id)
            .ok_or_else(|| FlipError::NotFound(format!("tmux -CC client not found: {cc_id}")))?;
        client
            .cmd_tx
            .send(OutboundCcCommand::ignore(encode_refresh_client_size(
                cols, rows,
            )))
            .map_err(|_| FlipError::Storage("tmux -CC control channel closed".into()))
    }

    pub fn detach(&self, cc_id: &str) -> bool {
        if let Some(client) = self.clients.lock().unwrap().remove(cc_id) {
            client.stop_notify.notify_waiters();
            true
        } else {
            false
        }
    }

    pub fn detach_all(&self) {
        let all: Vec<RunningCcClient> = {
            let mut guard = self.clients.lock().unwrap();
            guard.drain().map(|(_, c)| c).collect()
        };
        for c in all {
            c.stop_notify.notify_waiters();
        }
    }
}

impl Drop for TmuxControlManager {
    fn drop(&mut self) {
        self.detach_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::SessionState;

    #[tokio::test]
    async fn tmux_cc_state_machine_bridges_panes_output_input_splits_and_close() {
        let sessions = Arc::new(SessionManager::new());
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<OutboundCcCommand>();
        let initial = TmuxCcSessionState {
            cc_id: "cc-test-1".into(),
            host_id: "host-1".into(),
            host_label: "prod-web".into(),
            tmux_session_id: "$0".into(),
            tmux_session_name: "ops".into(),
            read_only: false,
            private_mode: false,
            owner_window: Some("main".into()),
            connected: true,
            windows: Vec::new(),
            exit_reason: None,
        };
        let mut sm = TmuxControlStateMachine::new(
            initial,
            None,
            Some("tmux 3.4".into()),
            Arc::clone(&sessions),
            cmd_tx.clone(),
        );

        // 0. Simulate refresh-client + list-windows flushed to wire, plus an initial startup
        // attach-session response (`from_client_stdin: false`) that must NOT consume our FIFO.
        let _ = cmd_tx.send(OutboundCcCommand::ignore(encode_refresh_client_size(
            120, 34,
        )));
        sm.enqueue_command(LIST_WINDOWS_FMT.to_string(), PendingCcResponse::ListWindows);
        let out0 = cmd_rx.recv().await.unwrap();
        sm.record_sent_command(out0.expectation);
        let out1 = cmd_rx.recv().await.unwrap();
        sm.record_sent_command(out1.expectation);

        // Startup non-stdin block (`flags == 0`) is ignored without touching FIFO
        assert!(!sm.handle_event(TmuxControlEvent::CommandResponse {
            cmd_number: 0,
            from_client_stdin: false,
            is_error: false,
            lines: vec![],
        }));
        // Response to refresh-client (`Ignore`)
        assert!(!sm.handle_event(TmuxControlEvent::CommandResponse {
            cmd_number: 1,
            from_client_stdin: true,
            is_error: false,
            lines: vec![],
        }));

        // 1. Initial list-windows response hydrates window @1 with pane %0
        let changed = sm.handle_event(TmuxControlEvent::CommandResponse {
            cmd_number: 2,
            from_client_stdin: true,
            is_error: false,
            lines: vec![
                "@1::FLIP_SEP::shell::FLIP_SEP::1::FLIP_SEP::bb62,120x34,0,0,0::FLIP_SEP::%0"
                    .into(),
            ],
        });
        assert!(changed);
        let snap1 = sm.snapshot();
        assert_eq!(snap1.windows.len(), 1);
        let sid0 = snap1.windows[0].pane_sessions.get("%0").unwrap().clone();
        // Should have enqueued capture-pane for %0
        let cap = cmd_rx.recv().await.unwrap();
        assert!(cap.line.contains("capture-pane"));
        sm.record_sent_command(cap.expectation);

        // 2. Live %output flows directly into Flip's SessionManager virtual pane buffer
        sm.handle_event(TmuxControlEvent::Output {
            pane_id: "%0".into(),
            data: b"hello from tmux-cc\r\n".to_vec(),
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        let (tail_text, _trunc) = sessions.read_terminal_tail(&sid0, 100, 4096).unwrap();
        assert!(tail_text.contains("hello from tmux-cc"));

        // 3. User typing into Flip TerminalPane emits `send-keys -H -t %0 ...`
        sessions.send_input(&sid0, b"id\r".to_vec()).unwrap();
        let sent_cmd = tokio::time::timeout(Duration::from_secs(2), cmd_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sent_cmd.line, "send-keys -H -t %0 69 64 0d\n");
        sm.record_sent_command(sent_cmd.expectation);

        // 4. Remote %layout-change splits @1 horizontally adding pane %1
        let split_changed = sm.handle_event(TmuxControlEvent::LayoutChange {
            window_id: "@1".into(),
            layout: "bb62,120x34,0,0{60x34,0,0,0,59x34,61,0,1}".into(),
        });
        assert!(split_changed);
        let snap2 = sm.snapshot();
        assert_eq!(snap2.windows[0].pane_sessions.len(), 2);
        let sid1 = snap2.windows[0].pane_sessions.get("%1").unwrap().clone();

        // 5. %window-close @1 cleanly exits both virtual Flip pane sessions
        assert!(sm.handle_event(TmuxControlEvent::WindowClose {
            window_id: "@1".into()
        }));
        assert_eq!(
            sessions.get_session(&sid0).unwrap().state,
            SessionState::Exited
        );
        assert_eq!(
            sessions.get_session(&sid1).unwrap().state,
            SessionState::Exited
        );
    }

    #[tokio::test]
    async fn tmux_cc_read_only_drops_user_input_and_resize() {
        let sessions = Arc::new(SessionManager::new());
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<OutboundCcCommand>();
        let initial = TmuxCcSessionState {
            cc_id: "cc-ro-1".into(),
            host_id: "host-1".into(),
            host_label: "prod-ro".into(),
            tmux_session_id: "$1".into(),
            tmux_session_name: "audit".into(),
            read_only: true,
            private_mode: false,
            owner_window: Some("main".into()),
            connected: true,
            windows: Vec::new(),
            exit_reason: None,
        };
        let mut sm = TmuxControlStateMachine::new(
            initial,
            None,
            Some("tmux 3.4".into()),
            Arc::clone(&sessions),
            cmd_tx,
        );
        sm.record_sent_command(PendingCcResponse::ListWindows);
        assert!(sm.handle_event(TmuxControlEvent::CommandResponse {
            cmd_number: 1,
            from_client_stdin: true,
            is_error: false,
            lines: vec![
                "@1::FLIP_SEP::logs::FLIP_SEP::1::FLIP_SEP::bb62,120x34,0,0,0::FLIP_SEP::%0".into()
            ],
        }));
        // Drain capture-pane command
        let cap = cmd_rx.recv().await.unwrap();
        assert!(cap.line.contains("capture-pane"));

        let sid0 = sm.snapshot().windows[0]
            .pane_sessions
            .get("%0")
            .unwrap()
            .clone();
        let err = sessions
            .send_input(&sid0, b"rm -rf /\r".to_vec())
            .expect_err("SessionManager must deny input on read-only tmux -CC pane");
        assert!(
            matches!(err, FlipError::PolicyDenied { ref code, .. } if code == "TMUX_READONLY_ATTACH_DENIED"),
            "unexpected error: {err:?}"
        );
        // Give async task a moment — MUST NOT emit send-keys
        let res = tokio::time::timeout(Duration::from_millis(80), cmd_rx.recv()).await;
        assert!(
            res.is_err(),
            "read-only tmux -CC must never forward user input"
        );
    }

    #[test]
    fn tmux_cc_window_isolation_enforces_private_owner() {
        let mgr = TmuxControlManager::new();
        let (tx1, _rx1) = mpsc::unbounded_channel::<OutboundCcCommand>();
        let (tx2, _rx2) = mpsc::unbounded_channel::<OutboundCcCommand>();
        let priv_state = TmuxCcSessionState {
            cc_id: "cc-priv".into(),
            host_id: "h1".into(),
            host_label: "secret-prod".into(),
            tmux_session_id: "$0".into(),
            tmux_session_name: "priv".into(),
            read_only: false,
            private_mode: true,
            owner_window: Some("win-2".into()),
            connected: true,
            windows: Vec::new(),
            exit_reason: None,
        };
        let pub_state = TmuxCcSessionState {
            cc_id: "cc-pub".into(),
            host_id: "h2".into(),
            host_label: "dev".into(),
            tmux_session_id: "$1".into(),
            tmux_session_name: "dev".into(),
            read_only: false,
            private_mode: false,
            owner_window: Some("main".into()),
            connected: true,
            windows: Vec::new(),
            exit_reason: None,
        };
        {
            let mut guard = mgr.clients.lock().unwrap();
            guard.insert(
                "cc-priv".into(),
                RunningCcClient {
                    state: Arc::new(Mutex::new(priv_state)),
                    read_only: false,
                    private_mode: true,
                    owner_window: Some("win-2".into()),
                    cmd_tx: tx1,
                    stop_notify: Arc::new(Notify::new()),
                },
            );
            guard.insert(
                "cc-pub".into(),
                RunningCcClient {
                    state: Arc::new(Mutex::new(pub_state)),
                    read_only: false,
                    private_mode: false,
                    owner_window: Some("main".into()),
                    cmd_tx: tx2,
                    stop_notify: Arc::new(Notify::new()),
                },
            );
        }

        let main_list = mgr.list_for_window("main");
        assert_eq!(main_list.len(), 1);
        assert_eq!(main_list[0].cc_id, "cc-pub");

        let win2_list = mgr.list_for_window("win-2");
        assert_eq!(win2_list.len(), 1);
        assert_eq!(win2_list[0].cc_id, "cc-priv");

        assert!(mgr.check_window_access("cc-priv", "win-2").is_ok());
        let err = mgr
            .check_window_access("cc-priv", "main")
            .expect_err("other window must not access private tmux -CC client");
        assert!(
            matches!(err, FlipError::PolicyDenied { ref code, .. } if code == "CROSS_WINDOW_PRIVATE_DENIED"),
            "unexpected error: {err:?}"
        );
    }
}
