use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flip_core::cluster::runner::{ClusterManager, ClusterRunRequest};
use flip_core::cluster::{
    ClusterActor, ClusterExecMode, ClusterHostStatus, ClusterOperationKind, ClusterStrategy,
    FrozenTargetSet,
};
use flip_core::keychain::InMemoryKeychain;
use flip_core::mcp::control::{McpControlRpcRequest, McpRuntime};
use flip_core::mcp::policy::{McpVisibilityContext, is_session_visible_to_client};
use flip_core::mcp::store::{McpClientPolicy, McpClientRecord};
use flip_core::mcp::{ALL_MCP_SCOPES, McpCallerIdentity};
use flip_core::paths::FlipPaths;
use flip_core::pf::PortForwardManager;
use flip_core::pty::LocalPtyOptions;
use flip_core::recovery::{RecoveryOrchestrator, RecoveryTrigger};
use flip_core::session::{AutomatedInputOrigin, SessionInputActor, SessionManager, SessionState};
use flip_core::sftp::SftpManager;
use flip_core::ssh::types::SshConnectRequest;
use flip_core::store::entities::{
    GroupInput, HostEnvironment, HostInput, HostProtectionMode, SshConfigData, TmuxAutoAttachMode,
    TmuxHostConfig,
};
use flip_core::store::{Store, new_uuid_v7};
use flip_core::tmux::{
    TmuxAttachConfig, TmuxAttachIntent, TmuxCreateSessionRequest, TmuxDetachClientRequest,
    TmuxDiscoverRequest, TmuxIdentityStrength, TmuxKillSessionRequest, TmuxOpStatus,
    TmuxPostExitState, TmuxRenameSessionRequest, create_tmux_session, detach_tmux_client,
    discover_host_tmux, kill_tmux_session, rename_tmux_session,
};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use tokio::net::TcpListener;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let short = &new_uuid_v7()[..8];
        let p = PathBuf::from(format!("/tmp/fl-{prefix}-{short}"));
        let _ = std::fs::create_dir_all(&p);
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct MockTmuxState {
    installed: bool,
    version_line: String,
    server_running: bool,
    server_pid: Option<u64>,
    server_start_time: Option<i64>,
    session_id: String,
    session_name: String,
    session_created: Option<i64>,
    /// If true, SSH server declines `agent_forwarding_request` with ChannelMsg::Failure.
    decline_agent_forward: bool,
    /// If true, SSH server NEVER replies to `agent_forwarding_request` (forces timeout, CR P2-01).
    hang_agent_forward_reply: bool,
    /// If true, SSH server rejects ALL exec requests (menu bastion).
    reject_exec: bool,
    /// If true, mutating exec drops transport after Success without ExitStatus/Close.
    drop_after_exec_success: bool,
    /// If true, on attach exec, server emits EOF BEFORE ExitStatus(0) + Close after startup window.
    auto_eof_then_exit_on_attach: bool,
    /// If true, simulating `destroy-unattached on`: closing/exiting attach removes session.
    destroy_unattached: bool,
    /// If true, drop the FIRST attach abruptly (`Disconnect`) after startup window to trigger auto-reconnect.
    drop_first_attach_unexpectedly: bool,
    /// If Some(code), attach exec prints an error and exits immediately (20ms) inside startup window (CR P2-01).
    immediate_attach_exit_code: Option<u32>,
    /// If true, attach exec outputs a real `::TRZSZ:TRANSFER:` trigger frame to verify zero injection (CR P1-06).
    emit_trzsz_on_attach: bool,
    /// If true, lightweight identity probes return empty (simulates post-AttachOrCreate probe failure, CR P1-05).
    suppress_identity_probes: bool,
}

impl Default for MockTmuxState {
    fn default() -> Self {
        Self {
            installed: true,
            version_line: "tmux 3.4".into(),
            server_running: true,
            server_pid: Some(4242),
            server_start_time: Some(1700000000),
            session_id: "$0".into(),
            session_name: "deploy".into(),
            session_created: Some(1700000100),
            decline_agent_forward: false,
            hang_agent_forward_reply: false,
            reject_exec: false,
            drop_after_exec_success: false,
            auto_eof_then_exit_on_attach: false,
            destroy_unattached: false,
            drop_first_attach_unexpectedly: false,
            immediate_attach_exit_code: None,
            emit_trzsz_on_attach: false,
            suppress_identity_probes: false,
        }
    }
}

#[derive(Clone)]
struct MockTmuxSshServer {
    state: Arc<Mutex<MockTmuxState>>,
    attach_count: Arc<AtomicUsize>,
    pty_received: Arc<Mutex<Vec<u8>>>,
    exec_commands: Arc<Mutex<Vec<String>>>,
    dropped_once: Arc<AtomicBool>,
}

struct MockTmuxSshHandler {
    state: Arc<Mutex<MockTmuxState>>,
    attach_count: Arc<AtomicUsize>,
    pty_received: Arc<Mutex<Vec<u8>>>,
    exec_commands: Arc<Mutex<Vec<String>>>,
    dropped_once: Arc<AtomicBool>,
}

impl server::Server for MockTmuxSshServer {
    type Handler = MockTmuxSshHandler;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self::Handler {
        MockTmuxSshHandler {
            state: Arc::clone(&self.state),
            attach_count: Arc::clone(&self.attach_count),
            pty_received: Arc::clone(&self.pty_received),
            exec_commands: Arc::clone(&self.exec_commands),
            dropped_once: Arc::clone(&self.dropped_once),
        }
    }
}

impl server::Handler for MockTmuxSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "tester" && password == "testpw" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn agent_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let (decline, hang) = {
            let st = self.state.lock().unwrap();
            (st.decline_agent_forward, st.hang_agent_forward_reply)
        };
        if hang {
            // Deliberately delay reply past the client's 5s wait timeout to verify the client
            // aborts the channel instead of letting a late reply corrupt `exec` (CR P2-01).
            tokio::time::sleep(Duration::from_secs(6)).await;
            return Ok(false);
        }
        if decline {
            let _ = session.channel_failure(channel);
            Ok(false)
        } else {
            let _ = session.channel_success(channel);
            Ok(true)
        }
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        let _ = session.data(channel, b"$ ".to_vec());
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty_received.lock().unwrap().extend_from_slice(data);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let mut st = self.state.lock().unwrap();
        if st.destroy_unattached {
            st.server_running = false;
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).to_string();
        self.exec_commands.lock().unwrap().push(cmd.clone());

        let snap = self.state.lock().unwrap().clone();
        if snap.reject_exec {
            let _ = session.channel_failure(channel);
            let _ = session.close(channel);
            return Ok(());
        }

        if !snap.installed {
            let _ = session.channel_success(channel);
            let _ = session.data(channel, b"__FLIP_TMUX_NOT_FOUND__\n".to_vec());
            let _ = session.exit_status_request(channel, 127);
            let _ = session.eof(channel);
            let _ = session.close(channel);
            return Ok(());
        }

        // 1. Version-only probe
        if cmd.contains("\"$TMUX_BIN\" -V") && !cmd.contains("__FLIP_TMUX_SESSIONS__") {
            let _ = session.channel_success(channel);
            let _ = session.data(channel, format!("{}\n", snap.version_line).into_bytes());
            let _ = session.exit_status_request(channel, 0);
            let _ = session.eof(channel);
            let _ = session.close(channel);
            return Ok(());
        }

        // 2. Full discovery snapshot
        if cmd.contains("__FLIP_TMUX_WINDOWS__") {
            let _ = session.channel_success(channel);
            let sep = "::FLIP_SEP::";
            let payload = if !snap.server_running {
                format!(
                    "__FLIP_TMUX_VERSION__\n{}\n__FLIP_TMUX_SESSIONS__\n__FLIP_TMUX_ERR__\nno server running on /tmp/tmux-1000/default\n",
                    snap.version_line
                )
            } else {
                let pid_s = snap.server_pid.map(|v| v.to_string()).unwrap_or_default();
                let start_s = snap
                    .server_start_time
                    .map(|v| v.to_string())
                    .unwrap_or_default();
                let created_s = snap
                    .session_created
                    .map(|v| v.to_string())
                    .unwrap_or_default();
                format!(
                    "__FLIP_TMUX_VERSION__\n{}\n\
                     __FLIP_TMUX_SESSIONS__\n{pid_s}{sep}{start_s}{sep}{}{sep}{}{sep}1{sep}1{sep}{created_s}{sep}1700000200{sep}\n\
                     __FLIP_TMUX_WINDOWS__\n{}{sep}@0{sep}0{sep}main{sep}1{sep}1{sep}abc\n\
                     __FLIP_TMUX_PANES__\n{}{sep}@0{sep}%0{sep}0{sep}1{sep}tail{sep}/var/log{sep}Bearer ghp_1234567890abcdefghijklmnopqrstuvwxyz123456{sep}9001{sep}120{sep}40{sep}0\n\
                     __FLIP_TMUX_CLIENTS__\n/dev/pts/3{sep}{}{sep}{}{sep}120{sep}40{sep}0{sep}1700000200\n",
                    snap.version_line,
                    snap.session_id,
                    snap.session_name,
                    snap.session_id,
                    snap.session_id,
                    snap.session_name,
                    snap.session_id,
                )
            };
            let _ = session.data(channel, payload.into_bytes());
            let _ = session.exit_status_request(channel, 0);
            let _ = session.eof(channel);
            let _ = session.close(channel);
            return Ok(());
        }

        // 3. Lightweight identity probe (by $id or name)
        if cmd.contains("__FLIP_TMUX_SESSIONS__") && cmd.contains("awk -F") {
            let _ = session.channel_success(channel);
            let sep = "::FLIP_SEP::";
            let mut out = format!(
                "__FLIP_TMUX_VERSION__\n{}\n__FLIP_TMUX_SESSIONS__\n",
                snap.version_line
            );
            if snap.server_running && !snap.suppress_identity_probes {
                let target_matches = cmd.contains(&format!("'{}'", snap.session_id))
                    || cmd.contains(&format!("'{}'", snap.session_name));
                if target_matches {
                    let pid_s = snap.server_pid.map(|v| v.to_string()).unwrap_or_default();
                    let start_s = snap
                        .server_start_time
                        .map(|v| v.to_string())
                        .unwrap_or_default();
                    let created_s = snap
                        .session_created
                        .map(|v| v.to_string())
                        .unwrap_or_default();
                    out.push_str(&format!(
                        "{pid_s}{sep}{start_s}{sep}{}{sep}{created_s}{sep}{}{sep}1\n",
                        snap.session_id, snap.session_name
                    ));
                }
            }
            let _ = session.data(channel, out.into_bytes());
            let _ = session.exit_status_request(channel, 0);
            let _ = session.eof(channel);
            let _ = session.close(channel);
            return Ok(());
        }

        // 4. Interactive attach-session / new-session -A
        if cmd.contains("attach-session") || cmd.contains("new-session -A") {
            let n = self.attach_count.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = session.channel_success(channel);
            if let Some(code) = snap.immediate_attach_exit_code {
                let _ = session.data(
                    channel,
                    format!("can't find session: {}\r\n", snap.session_name).into_bytes(),
                );
                let handle = session.handle();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let _ = handle.exit_status_request(channel, code).await;
                    let _ = handle.eof(channel).await;
                    let _ = handle.close(channel).await;
                });
                return Ok(());
            }
            let _ = session.data(
                channel,
                format!("TMUX_ATTACHED_OK:{}:{n}\r\n", snap.session_name).into_bytes(),
            );
            if snap.emit_trzsz_on_attach {
                // Valid trzsz download trigger frame (CR P1-06)
                let _ = session.data(
                    channel,
                    b"\x1b\x1b::TRZSZ:TRANSFER:D:1.1.0:123456\r\n".to_vec(),
                );
            }
            let handle = session.handle();
            if snap.drop_first_attach_unexpectedly
                && !self.dropped_once.swap(true, Ordering::SeqCst)
            {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(260)).await;
                    let _ = handle
                        .disconnect(
                            russh::Disconnect::ConnectionLost,
                            "simulated network drop".into(),
                            "en".into(),
                        )
                        .await;
                });
                return Ok(());
            }
            if snap.auto_eof_then_exit_on_attach {
                let st_arc = Arc::clone(&self.state);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(260)).await;
                    {
                        let mut st = st_arc.lock().unwrap();
                        if st.destroy_unattached {
                            st.server_running = false;
                        }
                    }
                    // RFC 4254 §5.3: send EOF BEFORE ExitStatus + Close
                    let _ = handle.eof(channel).await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.close(channel).await;
                });
            }
            return Ok(());
        }

        // 5. Mutating control commands
        if snap.drop_after_exec_success {
            let _ = session.channel_success(channel);
            let _ = session.data(channel, b"partial".to_vec());
            return Err(russh::Error::Disconnect);
        }

        if cmd.contains("new-session -d") {
            let sep = "::FLIP_SEP::";
            let mut st = self.state.lock().unwrap();
            st.server_running = true;
            let pid_s = st.server_pid.map(|v| v.to_string()).unwrap_or_default();
            let start_s = st
                .server_start_time
                .map(|v| v.to_string())
                .unwrap_or_default();
            let created_s = st
                .session_created
                .map(|v| v.to_string())
                .unwrap_or_default();
            let line = format!("{pid_s}{sep}{start_s}{sep}$1{sep}{created_s}{sep}created_sess\n");
            let _ = session.channel_success(channel);
            let _ = session.data(channel, line.into_bytes());
            let _ = session.exit_status_request(channel, 0);
            let _ = session.eof(channel);
            let _ = session.close(channel);
            return Ok(());
        }

        if cmd.contains("rename-session") {
            let _ = session.channel_success(channel);
            let _ = session.exit_status_request(channel, 0);
            let _ = session.eof(channel);
            let _ = session.close(channel);
            return Ok(());
        }

        if cmd.contains("kill-session") {
            self.state.lock().unwrap().server_running = false;
            let _ = session.channel_success(channel);
            let _ = session.exit_status_request(channel, 0);
            let _ = session.eof(channel);
            let _ = session.close(channel);
            return Ok(());
        }

        if cmd.contains("detach-client") {
            let _ = session.channel_success(channel);
            let _ = session.exit_status_request(channel, 0);
            let _ = session.eof(channel);
            let _ = session.close(channel);
            return Ok(());
        }

        let _ = session.channel_success(channel);
        let _ = session.exit_status_request(channel, 0);
        let _ = session.eof(channel);
        let _ = session.close(channel);
        Ok(())
    }
}

async fn start_mock_tmux_ssh(
    dir: &Path,
    tag: &str,
    initial: MockTmuxState,
) -> (
    u16,
    Arc<Mutex<MockTmuxState>>,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<u8>>>,
    Arc<Mutex<Vec<String>>>,
) {
    let key_path = dir.join(format!("mock_tmux_{tag}_ed25519"));
    let out = Command::new("/usr/bin/ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            key_path.to_str().unwrap(),
        ])
        .output()
        .expect("ssh-keygen");
    assert!(out.status.success());
    let key = russh::keys::load_secret_key(&key_path, None).unwrap();

    let config = Arc::new(server::Config {
        auth_rejection_time: Duration::from_millis(5),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![key],
        ..Default::default()
    });

    let state = Arc::new(Mutex::new(initial));
    let attach_count = Arc::new(AtomicUsize::new(0));
    let pty_received = Arc::new(Mutex::new(Vec::new()));
    let exec_commands = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = MockTmuxSshServer {
        state: Arc::clone(&state),
        attach_count: Arc::clone(&attach_count),
        pty_received: Arc::clone(&pty_received),
        exec_commands: Arc::clone(&exec_commands),
        dropped_once: Arc::new(AtomicBool::new(false)),
    };
    tokio::spawn(async move {
        let mut s = srv;
        let _ = s.run_on_socket(config, &listener).await;
    });
    (port, state, attach_count, pty_received, exec_commands)
}

fn setup_store(dir: &Path) -> Arc<Store> {
    let paths = FlipPaths::from_data_dir(dir.to_path_buf());
    let store = Store::open(&paths, Arc::new(InMemoryKeychain::default())).expect("open store");
    Arc::new(store)
}

fn save_host(
    store: &Store,
    label: &str,
    port: u16,
    env: HostEnvironment,
    prot: HostProtectionMode,
    agent_forwarding: bool,
    auto_reconnect: bool,
    group_id: Option<String>,
) -> flip_core::store::entities::HostRecord {
    store
        .save_host(&HostInput {
            label: label.into(),
            address: "127.0.0.1".into(),
            port,
            group_id,
            environment: Some(env),
            protection_mode: Some(prot),
            password: Some("testpw".into()),
            ssh_config: SshConfigData {
                username: Some("tester".into()),
                strict_host_key_checking: Some(false),
                agent_forwarding: Some(agent_forwarding),
                auto_reconnect: Some(auto_reconnect),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap()
}

async fn wait_for_state(
    sessions: &SessionManager,
    sid: &str,
    want: &[SessionState],
    max_ms: u64,
) -> flip_core::session::SessionInfo {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(max_ms);
    loop {
        let cur = sessions.get_session(sid).unwrap();
        if want.contains(&cur.state) {
            return cur;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {:?}, got {:?} (err={:?})",
            want,
            cur.state,
            cur.error
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn v060_discover_group_inheritance_strict_readonly_kill_identity_and_outcome_unknown() {
    let tmp = TempDirGuard::new("v060-m1");
    let store = setup_store(&tmp.0);
    let sessions = Arc::new(SessionManager::new());

    // 1. Group-level TmuxHostConfig inheritance & save-time validation
    assert!(
        store
            .save_group(&GroupInput {
                label: "bad".into(),
                ssh_config: SshConfigData {
                    tmux: Some(TmuxHostConfig {
                        default_session_name: Some("bad.dot".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ..Default::default()
            })
            .is_err(),
        "dot in default_session_name must be rejected on save"
    );

    let grp = store
        .save_group(&GroupInput {
            label: "ops-group".into(),
            ssh_config: SshConfigData {
                tmux: Some(TmuxHostConfig {
                    binary_path: Some("/usr/bin/tmux".into()),
                    socket_name: Some("ops-sock".into()),
                    auto_attach_mode: TmuxAutoAttachMode::Prompt,
                    default_session_name: Some("ops-main".into()),
                }),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();

    let (port, state, _, _, _) = start_mock_tmux_ssh(&tmp.0, "m1", MockTmuxState::default()).await;
    let std_host = save_host(
        &store,
        "std-01",
        port,
        HostEnvironment::Dev,
        HostProtectionMode::Standard,
        false,
        false,
        Some(grp.id.clone()),
    );
    let merged = store.resolve_merged_host_config(&std_host.id).unwrap();
    assert_eq!(
        merged.tmux.as_ref().and_then(|t| t.socket_name.as_deref()),
        Some("ops-sock")
    );
    assert_eq!(
        merged.field_sources.get("tmux").map(String::as_str),
        Some("group:ops-group")
    );

    // 2. On-demand discovery works & redacts secrets in pane titles
    let inv = discover_host_tmux(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxDiscoverRequest {
            host_id: std_host.id.clone(),
            source_session_id: None,
            socket_name: None,
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap();
    assert!(inv.installed);
    assert!(inv.server_running);
    assert_eq!(inv.version_major_minor, Some((3, 4)));
    assert_eq!(inv.sessions.len(), 1);
    assert_eq!(
        inv.sessions[0].identity.identity_strength,
        TmuxIdentityStrength::Strong
    );
    assert!(
        !inv.sessions[0].windows[0].panes[0]
            .title
            .contains("ghp_1234567890")
    );

    // 3. D1=B StrictReadonly: fixed discovery ALLOWED, attach (even -r) and ALL mutations DENIED
    let ro_host = save_host(
        &store,
        "prod-ro",
        port,
        HostEnvironment::Prod,
        HostProtectionMode::StrictReadonly,
        false,
        false,
        None,
    );
    let ro_inv = discover_host_tmux(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxDiscoverRequest {
            host_id: ro_host.id.clone(),
            source_session_id: None,
            socket_name: None,
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(ro_inv.sessions.len(), 1);

    let ro_attach_err = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(ro_host.id.clone()),
                tmux_attach: Some(TmuxAttachConfig {
                    session_name: "deploy".into(),
                    session_id: Some("$0".into()),
                    window_id: None,
                    socket_name: None,
                    binary_path: None,
                    read_only: true,
                    create_if_missing: false,
                    expected_identity: Some(ro_inv.sessions[0].identity.clone()),
                    tmux_version: Some((3, 4)),
                    intent: TmuxAttachIntent::ManualInitial,
                }),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(
        ro_attach_err
            .to_string()
            .contains("HOST_STRICT_READONLY_DENIED")
    );

    let ro_create_err = create_tmux_session(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxCreateSessionRequest {
            host_id: ro_host.id.clone(),
            source_session_id: None,
            name: "blocked".into(),
            window_name: None,
            start_dir: None,
            socket_name: None,
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap_err();
    assert!(
        ro_create_err
            .to_string()
            .contains("HOST_STRICT_READONLY_DENIED")
    );

    // 4. Legacy tmux 1.8 rejects `-c` start_dir on create_tmux_session
    {
        let mut st = state.lock().unwrap();
        st.version_line = "tmux 1.8".into();
        st.server_pid = None;
        st.server_start_time = None;
    }
    let legacy_err = create_tmux_session(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxCreateSessionRequest {
            host_id: std_host.id.clone(),
            source_session_id: None,
            name: "ops18".into(),
            window_name: None,
            start_dir: Some("/opt/app".into()),
            socket_name: None,
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap_err();
    assert!(
        legacy_err
            .to_string()
            .contains("TMUX_FEATURE_UNSUPPORTED_VERSION")
    );

    // 5. Restore tmux 3.4 & verify kill_tmux_session blocks wrong confirm name AND drifted server PID
    {
        let mut st = state.lock().unwrap();
        st.version_line = "tmux 3.4".into();
        st.server_pid = Some(9999); // server restarted!
        st.server_start_time = Some(1700009999);
    }
    let drift_kill = kill_tmux_session(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxKillSessionRequest {
            host_id: std_host.id.clone(),
            source_session_id: None,
            expected_identity: inv.sessions[0].identity.clone(),
            confirm_session_name: "deploy".into(),
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap_err();
    assert!(
        drift_kill
            .to_string()
            .contains("TMUX_SESSION_IDENTITY_MISMATCH")
    );

    // 6. OutcomeUnknown when transport drops mid-mutation after exec Success
    state.lock().unwrap().drop_after_exec_success = true;
    let unknown_res = detach_tmux_client(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxDetachClientRequest {
            host_id: std_host.id.clone(),
            source_session_id: None,
            client_tty: "/dev/pts/3".into(),
            socket_name: None,
            socket_frozen: false,
            expected_connection_identity_hash: None,
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(unknown_res.status, TmuxOpStatus::OutcomeUnknown);
    assert!(unknown_res.outcome_unknown);

    // 7. Rename + Kill succeed cleanly when live identity matches
    state.lock().unwrap().drop_after_exec_success = false;
    let fresh_inv = discover_host_tmux(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxDiscoverRequest {
            host_id: std_host.id.clone(),
            source_session_id: None,
            socket_name: None,
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap();
    let ren = rename_tmux_session(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxRenameSessionRequest {
            host_id: std_host.id.clone(),
            source_session_id: None,
            expected_identity: fresh_inv.sessions[0].identity.clone(),
            new_name: "deploy_v2".into(),
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(ren.status, TmuxOpStatus::Succeeded);

    let bad_confirm = kill_tmux_session(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxKillSessionRequest {
            host_id: std_host.id.clone(),
            source_session_id: None,
            expected_identity: fresh_inv.sessions[0].identity.clone(),
            confirm_session_name: "wrong-name".into(),
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap_err();
    assert!(
        bad_confirm
            .to_string()
            .contains("TMUX_KILL_CONFIRM_MISMATCH")
    );

    let ok_kill = kill_tmux_session(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxKillSessionRequest {
            host_id: std_host.id.clone(),
            source_session_id: None,
            expected_identity: fresh_inv.sessions[0].identity.clone(),
            confirm_session_name: "deploy".into(),
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(ok_kill.status, TmuxOpStatus::Succeeded);

    // 8. After kill, server_running=false reports cleanly (not an error)
    let after_inv = discover_host_tmux(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxDiscoverRequest {
            host_id: std_host.id.clone(),
            source_session_id: None,
            socket_name: None,
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap();
    assert!(after_inv.installed);
    assert!(!after_inv.server_running);
    assert!(after_inv.sessions.is_empty());

    // 9. Not installed reports installed=false cleanly
    state.lock().unwrap().installed = false;
    let no_bin_inv = discover_host_tmux(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxDiscoverRequest {
            host_id: std_host.id.clone(),
            source_session_id: None,
            socket_name: None,
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap();
    assert!(!no_bin_inv.installed);
}

#[tokio::test]
async fn v060_handshake_agent_forward_decline_bastion_zero_inject_and_eof_exit_liveness() {
    let tmp = TempDirGuard::new("v060-m2a");
    let store = setup_store(&tmp.0);
    let sessions = Arc::new(SessionManager::new());

    // 1. Agent forwarding declined with Failure must NOT confuse exec reply (P1-3) +
    //    EOF sent BEFORE ExitStatus(0) + Close preserves exit_code=0 and verifies DetachedAlive!
    let (port_ok, state_ok, _, pty_ok, _) = start_mock_tmux_ssh(
        &tmp.0,
        "af-eof",
        MockTmuxState {
            decline_agent_forward: true,
            auto_eof_then_exit_on_attach: true,
            destroy_unattached: false,
            ..Default::default()
        },
    )
    .await;
    let host_ok = save_host(
        &store,
        "af-host",
        port_ok,
        HostEnvironment::Dev,
        HostProtectionMode::Standard,
        true, // agent_forwarding=true -> declined by mock!
        true, // auto_reconnect=true -> must NOT trigger on clean detach!
        None,
    );
    let s1 = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_ok.id.clone()),
                tmux_attach: Some(TmuxAttachConfig {
                    session_name: "deploy".into(),
                    session_id: Some("$0".into()),
                    window_id: None,
                    socket_name: None,
                    binary_path: None,
                    read_only: false,
                    create_if_missing: false,
                    expected_identity: None,
                    tmux_version: Some((3, 4)),
                    intent: TmuxAttachIntent::ManualInitial,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let ended = wait_for_state(&sessions, &s1.session_id, &[SessionState::Exited], 4000).await;
    assert_eq!(
        ended.exit_code,
        Some(0),
        "EOF before ExitStatus must preserve exit_code=0"
    );
    assert_eq!(
        ended.tmux_binding.as_ref().map(|b| b.post_exit_state),
        Some(TmuxPostExitState::DetachedAlive),
        "pre-disconnect liveness probe must verify remote tmux is still alive"
    );
    assert!(
        pty_ok.lock().unwrap().is_empty(),
        "zero Shell Integration or startup snippet bytes may be injected into tmux PTY"
    );

    // 2. Same clean exit with `destroy-unattached on` must honestly report `SessionEnded` (NOT DetachedAlive!)
    state_ok.lock().unwrap().destroy_unattached = true;
    let s2 = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_ok.id.clone()),
                tmux_attach: Some(TmuxAttachConfig {
                    session_name: "deploy".into(),
                    session_id: Some("$0".into()),
                    window_id: None,
                    socket_name: None,
                    binary_path: None,
                    read_only: false,
                    create_if_missing: false,
                    expected_identity: None,
                    tmux_version: Some((3, 4)),
                    intent: TmuxAttachIntent::ManualInitial,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let ended2 = wait_for_state(&sessions, &s2.session_id, &[SessionState::Exited], 4000).await;
    assert_eq!(
        ended2.tmux_binding.as_ref().map(|b| b.post_exit_state),
        Some(TmuxPostExitState::SessionEnded)
    );

    // 3. Bastion rejects exec -> fails cleanly with TMUX_EXEC_REJECTED_BY_SERVER and 0 PTY bytes
    let (port_bastion, _, _, pty_bastion, _) = start_mock_tmux_ssh(
        &tmp.0,
        "bastion",
        MockTmuxState {
            reject_exec: true,
            ..Default::default()
        },
    )
    .await;
    let bastion_host = save_host(
        &store,
        "bastion-01",
        port_bastion,
        HostEnvironment::Prod,
        HostProtectionMode::Standard,
        false,
        false,
        None,
    );
    let sb = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(bastion_host.id.clone()),
                tmux_attach: Some(TmuxAttachConfig {
                    session_name: "deploy".into(),
                    session_id: None,
                    window_id: None,
                    socket_name: None,
                    binary_path: None,
                    read_only: false,
                    create_if_missing: false,
                    expected_identity: None,
                    tmux_version: None,
                    intent: TmuxAttachIntent::ManualInitial,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let failed_bastion =
        wait_for_state(&sessions, &sb.session_id, &[SessionState::Failed], 4000).await;
    assert_eq!(
        failed_bastion
            .error_payload
            .as_ref()
            .map(|p| p.code.as_str()),
        Some("TMUX_EXEC_REJECTED_BY_SERVER")
    );
    assert!(pty_bastion.lock().unwrap().is_empty());
}

#[tokio::test]
async fn v060_reconnect_verifies_identity_and_blocks_recreated_session_or_legacy_1_8() {
    let tmp = TempDirGuard::new("v060-m2b");
    let store = setup_store(&tmp.0);
    let sessions = Arc::new(SessionManager::new());
    sessions.set_reconnect_base_delay_ms(50);

    // Subcase A: Strong identity + unexpected drop -> auto-reconnect verifies identity and reattaches cleanly
    let (port_a, state_a, attach_count_a, pty_a, _) = start_mock_tmux_ssh(
        &tmp.0,
        "reconn-ok",
        MockTmuxState {
            drop_first_attach_unexpectedly: true,
            ..Default::default()
        },
    )
    .await;
    let host_a = save_host(
        &store,
        "app-a",
        port_a,
        HostEnvironment::Dev,
        HostProtectionMode::Standard,
        false,
        true,
        None,
    );
    let sa = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_a.id.clone()),
                tmux_attach: Some(TmuxAttachConfig {
                    session_name: "deploy".into(),
                    session_id: Some("$0".into()),
                    window_id: None,
                    socket_name: None,
                    binary_path: None,
                    read_only: false,
                    create_if_missing: false,
                    expected_identity: None,
                    tmux_version: Some((3, 4)),
                    intent: TmuxAttachIntent::ManualInitial,
                }),
                ..Default::default()
            },
        )
        .unwrap();

    // Wait until reconnect succeeds (attach_count reaches 2)
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if attach_count_a.load(Ordering::SeqCst) >= 2
            && sessions.get_session(&sa.session_id).unwrap().state == SessionState::Running
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "auto-reattach did not complete"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        pty_a.lock().unwrap().is_empty(),
        "auto-reattach must inject 0 extra bytes"
    );

    // Trigger graceful local detach via SessionManager::detach_tmux_session -> must verify DetachedAlive
    sessions.detach_tmux_session(&sa.session_id).unwrap();
    let detached = wait_for_state(&sessions, &sa.session_id, &[SessionState::Exited], 4000).await;
    assert_eq!(
        detached.tmux_binding.as_ref().map(|b| b.post_exit_state),
        Some(TmuxPostExitState::DetachedAlive)
    );

    // Subcase B: Recreated same-name session with different `session_created` -> reconnect MUST BLOCK!
    state_a.lock().unwrap().session_created = Some(1700009999);
    let _ = sessions
        .reconnect_ssh_session(Arc::clone(&store), &sa.session_id)
        .unwrap();
    let mismatch = wait_for_state(&sessions, &sa.session_id, &[SessionState::Failed], 4000).await;
    assert_eq!(
        mismatch.error_payload.as_ref().map(|p| p.code.as_str()),
        Some("TMUX_SESSION_IDENTITY_MISMATCH")
    );

    // Subcase C: Host SSH connection identity edited (e.g. host_key_alias / address drift) -> MUST BLOCK BEFORE DIAL!
    state_a.lock().unwrap().session_created = Some(1700000100);
    store
        .save_host(&HostInput {
            id: Some(host_a.id.clone()),
            label: host_a.label.clone(),
            address: "127.0.0.1".into(),
            port: port_a,
            environment: Some(HostEnvironment::Dev),
            protection_mode: Some(HostProtectionMode::Standard),
            password: Some("testpw".into()),
            ssh_config: SshConfigData {
                username: Some("tester".into()),
                host_key_alias: Some("drifted-host-alias".into()),
                strict_host_key_checking: Some(false),
                auto_reconnect: Some(true),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    let _ = sessions
        .reconnect_ssh_session(Arc::clone(&store), &sa.session_id)
        .unwrap();
    let drifted = wait_for_state(&sessions, &sa.session_id, &[SessionState::Failed], 4000).await;
    assert_eq!(
        drifted.error_payload.as_ref().map(|p| p.code.as_str()),
        Some("TMUX_CONNECTION_IDENTITY_DRIFT")
    );

    // Subcase D: Legacy tmux 1.8 (WeakLegacyTmux) unexpected drop -> disables unattended auto-reconnect
    let (port_18, _, attach_count_18, _, _) = start_mock_tmux_ssh(
        &tmp.0,
        "legacy18",
        MockTmuxState {
            version_line: "tmux 1.8".into(),
            server_pid: None,
            server_start_time: None,
            drop_first_attach_unexpectedly: true,
            ..Default::default()
        },
    )
    .await;
    let host_18 = save_host(
        &store,
        "legacy-18",
        port_18,
        HostEnvironment::Dev,
        HostProtectionMode::Standard,
        false,
        true,
        None,
    );
    let s18 = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_18.id.clone()),
                tmux_attach: Some(TmuxAttachConfig {
                    session_name: "deploy".into(),
                    session_id: Some("$0".into()),
                    window_id: None,
                    socket_name: None,
                    binary_path: None,
                    read_only: false,
                    create_if_missing: false,
                    expected_identity: None,
                    tmux_version: Some((1, 8)),
                    intent: TmuxAttachIntent::ManualInitial,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let failed_18 = wait_for_state(&sessions, &s18.session_id, &[SessionState::Failed], 4000).await;
    assert_eq!(
        failed_18.error_payload.as_ref().map(|p| p.code.as_str()),
        Some("TMUX_LEGACY_MANUAL_REATTACH_REQUIRED")
    );
    assert_eq!(attach_count_18.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn v060_anti_injection_readonly_attach_and_mcp_privacy_isolation() {
    let tmp = TempDirGuard::new("v060-m3");
    let store = setup_store(&tmp.0);
    let sessions = Arc::new(SessionManager::new());

    let (port, _, _, pty_rx, _) = start_mock_tmux_ssh(&tmp.0, "m3", MockTmuxState::default()).await;
    let host = save_host(
        &store,
        "app-m3",
        port,
        HostEnvironment::Dev,
        HostProtectionMode::Standard,
        false,
        false,
        None,
    );

    // 1. Read-Only attach (-r) on a Standard host blocks ALL actors including HumanGui
    let s_ro = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                tmux_attach: Some(TmuxAttachConfig {
                    session_name: "deploy".into(),
                    session_id: Some("$0".into()),
                    window_id: None,
                    socket_name: None,
                    binary_path: None,
                    read_only: true,
                    create_if_missing: false,
                    expected_identity: None,
                    tmux_version: Some((3, 4)),
                    intent: TmuxAttachIntent::ManualInitial,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    wait_for_state(&sessions, &s_ro.session_id, &[SessionState::Running], 4000).await;

    let human_ro_err = sessions
        .send_input(&s_ro.session_id, b"ls\n".to_vec())
        .unwrap_err();
    assert!(
        human_ro_err
            .to_string()
            .contains("TMUX_READONLY_ATTACH_DENIED")
    );
    assert!(pty_rx.lock().unwrap().is_empty());

    // 2. Writable tmux attach allows HumanGui, but blocks AutomatedGui, McpClient, Cluster InteractivePty, and auto-fallback
    let s_rw = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                private_mode: true, // Also test P1-6 private_mode isolation!
                tmux_attach: Some(TmuxAttachConfig {
                    session_name: "deploy".into(),
                    session_id: Some("$0".into()),
                    window_id: None,
                    socket_name: None,
                    binary_path: None,
                    read_only: false,
                    create_if_missing: false,
                    expected_identity: None,
                    tmux_version: Some((3, 4)),
                    intent: TmuxAttachIntent::ManualInitial,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    wait_for_state(&sessions, &s_rw.session_id, &[SessionState::Running], 4000).await;

    assert!(!sessions.is_pty_idle_for_auto_fallback(&s_rw.session_id));
    assert!(
        sessions
            .get_non_private_plain_pty_session_for_host(&host.id)
            .is_none(),
        "plain PTY lookup must exclude both private and tmux-attached sessions"
    );

    let batch_err = sessions
        .dispatch_automated_input(
            std::slice::from_ref(&s_rw.session_id),
            b"echo hi\n",
            AutomatedInputOrigin::BatchCommand,
            Some("echo hi"),
        )
        .unwrap_err();
    assert!(
        batch_err
            .to_string()
            .contains("TMUX_SESSION_AUTOMATED_INPUT_DENIED")
    );

    let mcp_err = sessions
        .send_input_with_actor(
            &s_rw.session_id,
            b"id\n".to_vec(),
            SessionInputActor::McpClient,
        )
        .unwrap_err();
    assert!(
        mcp_err
            .to_string()
            .contains("TMUX_SESSION_AUTOMATED_INPUT_DENIED")
    );

    // Cluster InteractivePty targeting explicit tmux session MUST be BlockedByPolicy
    let cluster = Arc::new(ClusterManager::new());
    let frozen = Arc::new(
        FrozenTargetSet::from_sessions(&store, &sessions, std::slice::from_ref(&s_rw.session_id))
            .unwrap(),
    );
    let out = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            frozen,
            ClusterRunRequest {
                task_id: None,
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "uptime".into(),
                exec_mode: ClusterExecMode::InteractivePty,
                allow_pty_fallback: false,
                on_demand_connect: false,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                max_concurrency: 1,
                per_host_timeout: Duration::from_secs(5),
                total_deadline: None,
                max_bytes_per_host: 8192,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    assert_eq!(
        out.report.results[0].status,
        ClusterHostStatus::BlockedByPolicy
    );

    // 3. P1-6 Privacy isolation: MCP visibility hides private tmux session completely!
    let client = McpClientRecord {
        id: "c1".into(),
        client_name: "agent".into(),
        client_fingerprint: "fp".into(),
        scopes: vec!["sessions:read".into(), "hosts:read".into()],
        policy: McpClientPolicy::default(),
        policy_corrupted: false,
        granted_at: String::new(),
        last_used_at: None,
        revoked_at: None,
    };
    let vis_ctx = McpVisibilityContext::build(&store);
    let rw_info = sessions.get_session(&s_rw.session_id).unwrap();
    assert!(rw_info.private_mode);
    assert!(rw_info.tmux_binding.is_some());
    assert!(
        !is_session_visible_to_client(&client, &rw_info, &vis_ctx),
        "private tmux session MUST be invisible to MCP list_sessions / flip://sessions"
    );

    // Discovery without matching source_session_id must NOT leak private tab in flip_attached_session_ids
    let inv = discover_host_tmux(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxDiscoverRequest {
            host_id: host.id.clone(),
            source_session_id: None,
            socket_name: None,
            on_demand_connect: false, // borrows s_ro's non-private SSH transport!
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap();
    assert!(
        inv.sessions[0]
            .flip_attached_session_ids
            .contains(&s_ro.session_id)
    );
    assert!(
        !inv.sessions[0]
            .flip_attached_session_ids
            .contains(&s_rw.session_id)
    );

    // HumanGui typing on writable tmux tab succeeds
    sessions
        .send_input(&s_rw.session_id, b"echo ok\n".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(String::from_utf8_lossy(&pty_rx.lock().unwrap()).contains("echo ok"));

    sessions.close_all();
}

#[tokio::test]
async fn v060_cr_socket_drift_and_host_address_drift_zero_wrong_target_ops() {
    let tmp = TempDirGuard::new("v060-cr-drift");
    let store = setup_store(&tmp.0);
    let sessions = Arc::new(SessionManager::new());

    let (port_a, _state_a, _, _, execs_a) = start_mock_tmux_ssh(
        &tmp.0,
        "srv-a",
        MockTmuxState {
            session_id: "$0".into(),
            session_name: "server_a_sess".into(),
            server_pid: Some(1111),
            server_start_time: Some(1700001111),
            ..Default::default()
        },
    )
    .await;
    let (port_b, _state_b, _, _, execs_b) = start_mock_tmux_ssh(
        &tmp.0,
        "srv-b",
        MockTmuxState {
            session_id: "$0".into(),
            session_name: "server_b_sess".into(),
            server_pid: Some(2222),
            server_start_time: Some(1700002222),
            ..Default::default()
        },
    )
    .await;

    let host = save_host(
        &store,
        "mutable-host",
        port_a,
        HostEnvironment::Prod,
        HostProtectionMode::Guarded,
        false,
        false,
        None, // default socket (None)
    );

    // 1. P1-02: Discover `$0` on default socket (`socket_name = None`), then edit host to `socket_name = Some("ops")`.
    let default_inv = discover_host_tmux(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxDiscoverRequest {
            host_id: host.id.clone(),
            source_session_id: None,
            socket_name: None,
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(default_inv.socket_name, None);
    assert_eq!(default_inv.sessions[0].identity.socket_name, None);

    // Mutate host tmux socket to "ops" while keeping host_id and port unchanged
    let mut updated_input = HostInput {
        id: Some(host.id.clone()),
        label: host.label.clone(),
        address: host.address.clone(),
        port: host.port,
        group_id: host.group_id.clone(),
        environment: host.environment,
        protection_mode: host.protection_mode,
        tags: host.tags.clone(),
        notes: host.notes.clone(),
        ssh_config: SshConfigData {
            tmux: Some(TmuxHostConfig {
                socket_name: Some("ops".into()),
                ..Default::default()
            }),
            ..host.ssh_config.clone()
        },
        password: Some("testpw".into()),
        clear_password: false,
        proxy_password: None,
        clear_proxy_password: false,
        ..Default::default()
    };
    store.save_host(&updated_input).unwrap();
    execs_a.lock().unwrap().clear();

    let kill_drift_err = kill_tmux_session(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxKillSessionRequest {
            host_id: host.id.clone(),
            source_session_id: None,
            expected_identity: default_inv.sessions[0].identity.clone(),
            confirm_session_name: "server_a_sess".into(),
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap_err();
    assert!(
        kill_drift_err
            .to_string()
            .contains("TMUX_SOCKET_CONFIG_DRIFT")
    );

    let rename_drift_err = rename_tmux_session(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxRenameSessionRequest {
            host_id: host.id.clone(),
            source_session_id: None,
            expected_identity: default_inv.sessions[0].identity.clone(),
            new_name: "wrong_rename".into(),
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap_err();
    assert!(
        rename_drift_err
            .to_string()
            .contains("TMUX_SOCKET_CONFIG_DRIFT")
    );

    let detach_drift_err = detach_tmux_client(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxDetachClientRequest {
            host_id: host.id.clone(),
            source_session_id: None,
            client_tty: "/dev/pts/3".into(),
            socket_name: None,
            socket_frozen: true,
            expected_connection_identity_hash: Some(default_inv.connection_identity_hash.clone()),
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap_err();
    assert!(
        detach_drift_err
            .to_string()
            .contains("TMUX_SOCKET_CONFIG_DRIFT")
    );

    assert!(
        execs_a.lock().unwrap().is_empty(),
        "ZERO remote commands may execute after tmux socket config drift"
    );

    // 2. P1-03: Open live SSH tab to Server A (port_a), then edit host port -> Server B (port_b).
    updated_input.ssh_config.tmux = None;
    store.save_host(&updated_input).unwrap();

    let tab_a = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .unwrap();
    wait_for_state(&sessions, &tab_a.session_id, &[SessionState::Running], 4000).await;

    // Now re-point the SAME host_id to Server B (`port_b`) while `tab_a` remains connected to Server A!
    updated_input.port = port_b;
    store.save_host(&updated_input).unwrap();
    execs_a.lock().unwrap().clear();
    execs_b.lock().unwrap().clear();

    // 2a. Explicit source_session_id pointing to stale Server A tab MUST fail closed (no fallback!).
    let stale_src_err = discover_host_tmux(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxDiscoverRequest {
            host_id: host.id.clone(),
            source_session_id: Some(tab_a.session_id.clone()),
            socket_name: None,
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap_err();
    assert!(
        stale_src_err
            .to_string()
            .contains("TMUX_CONNECTION_IDENTITY_DRIFT")
    );
    assert!(
        execs_a.lock().unwrap().is_empty(),
        "Server A must receive 0 execs"
    );

    // 2b. Discovery with source_session_id=None & on_demand_connect=false MUST NOT borrow stale Server A handle!
    let no_borrow_err = discover_host_tmux(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxDiscoverRequest {
            host_id: host.id.clone(),
            source_session_id: None,
            socket_name: None,
            on_demand_connect: false,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap_err();
    assert!(
        no_borrow_err
            .to_string()
            .contains("TMUX_NO_ACTIVE_SSH_SESSION")
    );
    assert!(
        execs_a.lock().unwrap().is_empty(),
        "Server A must receive 0 execs"
    );

    // 2c. Discovery with on_demand_connect=true dials NEW Server B cleanly (0 execs on Server A)!
    let inv_b = discover_host_tmux(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxDiscoverRequest {
            host_id: host.id.clone(),
            source_session_id: None,
            socket_name: None,
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(inv_b.sessions[0].name, "server_b_sess");
    assert!(
        inv_b.sessions[0].flip_attached_session_ids.is_empty(),
        "stale Server A tab must not be correlated onto Server B"
    );
    assert!(
        execs_a.lock().unwrap().is_empty(),
        "Server A must still receive 0 execs"
    );
    assert!(
        !execs_b.lock().unwrap().is_empty(),
        "Server B must receive discovery exec"
    );

    // 2d. Killing with old Server A identity fails with TMUX_CONNECTION_IDENTITY_DRIFT and 0 kills anywhere!
    execs_b.lock().unwrap().clear();
    let kill_old_host_err = kill_tmux_session(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxKillSessionRequest {
            host_id: host.id.clone(),
            source_session_id: None,
            expected_identity: default_inv.sessions[0].identity.clone(),
            confirm_session_name: "server_a_sess".into(),
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap_err();
    assert!(
        kill_old_host_err
            .to_string()
            .contains("TMUX_CONNECTION_IDENTITY_DRIFT")
    );
    assert!(execs_a.lock().unwrap().is_empty());
    assert!(execs_b.lock().unwrap().is_empty());

    sessions.close_all();
}

#[tokio::test]
async fn v060_cr_mcp_privacy_blocks_read_and_inflight_wait_by_known_session_id() {
    let tmp = TempDirGuard::new("v060-cr-mcp-priv");
    let store = setup_store(&tmp.0);
    let mut cfg = store.get_settings().unwrap();
    cfg.mcp.server_enabled = true;
    cfg.mcp.approval_policy = "auto".into();
    cfg.mcp.approval_timeout_secs = 10;
    store.save_settings(&cfg).unwrap();

    let sessions = Arc::new(SessionManager::new());
    let sftp = Arc::new(SftpManager::new());
    let pf = Arc::new(PortForwardManager::new());
    let mcp = McpRuntime::new(
        Arc::clone(&store),
        tmp.0.clone(),
        Arc::clone(&sessions),
        Arc::clone(&sftp),
        Arc::clone(&pf),
    );

    let fp = "cr-privacy-agent-fp";
    let caller = McpCallerIdentity {
        client_name: "PrivAuditAgent".into(),
        client_version: "1.0.0".into(),
        transport: "stdio".into(),
        executable_path: Some("/usr/local/bin/priv-agent".into()),
        ancestor_chain: vec!["priv-agent".into()],
        origin: None,
        fingerprint: fp.into(),
    };
    let all_scopes: Vec<String> = ALL_MCP_SCOPES.iter().map(|s| (*s).to_string()).collect();
    store
        .upsert_mcp_client("PrivAuditAgent", fp, &all_scopes)
        .unwrap();

    // 1. Spawn a public local shell; MCP client learns its sessionId and reads output while public.
    let info = sessions
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            private_mode: false,
            ..Default::default()
        })
        .unwrap();
    let sid = info.session_id.clone();
    sessions
        .send_input(&sid, b"echo PUBLIC_VISIBLE_OK\n".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let pub_read = mcp
        .handle_rpc(McpControlRpcRequest {
            method: "tools/call".into(),
            caller: caller.clone(),
            params: serde_json::json!({
                "name": "read_terminal_output",
                "arguments": { "sessionId": sid }
            }),
        })
        .await;
    assert!(
        pub_read.ok,
        "public session should be readable before privacy toggle"
    );

    // 2. Start an in-flight `wait_for_session` while public, then toggle privacy ON mid-wait!
    let sessions_toggle = Arc::clone(&sessions);
    let sid_toggle = sid.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = sessions_toggle.send_input(&sid_toggle, b"echo PRIVATE_SECRET_VALUE\n".to_vec());
        let _ = sessions_toggle.set_session_private_mode(&sid_toggle, true, false);
    });

    let wait_started = tokio::time::Instant::now();
    let wait_res = mcp
        .handle_rpc(McpControlRpcRequest {
            method: "tools/call".into(),
            caller: caller.clone(),
            params: serde_json::json!({
                "name": "wait_for_session",
                "arguments": {
                    "sessionId": sid,
                    "until": "exit",
                    "timeoutSecs": 10
                }
            }),
        })
        .await;
    assert!(
        wait_started.elapsed() < Duration::from_secs(3),
        "in-flight wait_for_session must wake immediately when privacy mode is enabled"
    );
    assert!(
        !wait_res.ok,
        "in-flight wait_for_session must fail closed when session turns private"
    );
    assert_eq!(wait_res.error_code.as_deref(), Some("NOT_FOUND"));
    assert!(
        wait_res.result.is_none(),
        "zero output bytes may be returned after privacy toggle"
    );

    // 3. Subsequent `read_terminal_output` & `wait_for_session` by known sessionId MUST return NOT_FOUND
    for (tool, args) in [
        (
            "read_terminal_output",
            serde_json::json!({ "sessionId": sid }),
        ),
        (
            "wait_for_session",
            serde_json::json!({ "sessionId": sid, "until": "idle", "idleMs": 1000, "timeoutSecs": 2 }),
        ),
        ("get_host_stats", serde_json::json!({ "sessionId": sid })),
    ] {
        let res = mcp
            .handle_rpc(McpControlRpcRequest {
                method: "tools/call".into(),
                caller: caller.clone(),
                params: serde_json::json!({
                    "name": tool,
                    "arguments": args
                }),
            })
            .await;
        assert!(
            !res.ok,
            "{tool} must fail on private session by known sessionId"
        );
        assert_eq!(
            res.error_code.as_deref(),
            Some("NOT_FOUND"),
            "{tool} must present private session as NOT_FOUND"
        );
    }

    sessions.close_all();
}

#[tokio::test]
async fn v060_cr_manual_legacy_attach_and_unfrozen_attach_or_create_recovery_block() {
    let tmp = TempDirGuard::new("v060-cr-intent");
    let store = setup_store(&tmp.0);
    let sessions = Arc::new(SessionManager::new());
    let sftp = Arc::new(SftpManager::new());
    let pf = Arc::new(PortForwardManager::new());
    sessions.set_reconnect_base_delay_ms(50);

    // Part A: Legacy tmux 1.8 manual attach from GUI (with WeakLegacyTmux expected_identity) SUCCEEDS,
    // while WorkspaceRestore / AutoReconnect / RecoveryOrchestrator are strictly blocked!
    let (port_18, _state_18, attach_18, _, _) = start_mock_tmux_ssh(
        &tmp.0,
        "legacy18-gui",
        MockTmuxState {
            version_line: "tmux 1.8".into(),
            server_pid: None,
            server_start_time: None,
            drop_first_attach_unexpectedly: true,
            ..Default::default()
        },
    )
    .await;
    let host_18 = save_host(
        &store,
        "legacy-gui-18",
        port_18,
        HostEnvironment::Dev,
        HostProtectionMode::Standard,
        false,
        true,
        None,
    );
    let inv_18 = discover_host_tmux(
        Arc::clone(&store),
        Arc::clone(&sessions),
        TmuxDiscoverRequest {
            host_id: host_18.id.clone(),
            source_session_id: None,
            socket_name: None,
            on_demand_connect: true,
            accept_new_host_keys: false,
        },
    )
    .await
    .unwrap();
    let weak_id = inv_18.sessions[0].identity.clone();
    assert_eq!(
        weak_id.identity_strength,
        TmuxIdentityStrength::WeakLegacyTmux
    );

    // A1. WorkspaceRestore with WeakLegacyTmux fails BEFORE dialing!
    let ws_err = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_18.id.clone()),
                tmux_attach: Some(TmuxAttachConfig {
                    session_name: "deploy".into(),
                    session_id: Some("$0".into()),
                    window_id: None,
                    socket_name: None,
                    binary_path: None,
                    read_only: false,
                    create_if_missing: false,
                    expected_identity: Some(weak_id.clone()),
                    tmux_version: Some((1, 8)),
                    intent: TmuxAttachIntent::WorkspaceRestore,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let ws_failed =
        wait_for_state(&sessions, &ws_err.session_id, &[SessionState::Failed], 4000).await;
    assert_eq!(
        ws_failed.error_payload.as_ref().map(|p| p.code.as_str()),
        Some("TMUX_LEGACY_MANUAL_REATTACH_REQUIRED")
    );
    assert_eq!(attach_18.load(Ordering::SeqCst), 0);

    // A2. ManualInitial with exact GUI `expected_identity: Some(weak_id)` SUCCEEDS and reaches Running,
    //     then after unexpected drop stops cleanly (never auto-reattaches, even via RecoveryOrchestrator).
    let s18_manual = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_18.id.clone()),
                tmux_attach: Some(TmuxAttachConfig {
                    session_name: "deploy".into(),
                    session_id: Some("$0".into()),
                    window_id: None,
                    socket_name: None,
                    binary_path: None,
                    read_only: false,
                    create_if_missing: false,
                    expected_identity: Some(weak_id),
                    tmux_version: Some((1, 8)),
                    intent: TmuxAttachIntent::ManualInitial,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let running_18 = wait_for_state(
        &sessions,
        &s18_manual.session_id,
        &[SessionState::Running],
        4000,
    )
    .await;
    assert_eq!(running_18.state, SessionState::Running);
    assert_eq!(attach_18.load(Ordering::SeqCst), 1);

    let dropped_18 = wait_for_state(
        &sessions,
        &s18_manual.session_id,
        &[SessionState::Failed],
        4000,
    )
    .await;
    assert_eq!(
        dropped_18.error_payload.as_ref().map(|p| p.code.as_str()),
        Some("TMUX_LEGACY_MANUAL_REATTACH_REQUIRED")
    );
    assert_eq!(attach_18.load(Ordering::SeqCst), 1);

    // Part B: AttachOrCreate where post-create identity probe fails BEFORE disconnect, and
    // another user recreates a same-name session -> RecoveryOrchestrator & AutoReconnect MUST refuse!
    let (port_aoc, state_aoc, attach_aoc, _, _) = start_mock_tmux_ssh(
        &tmp.0,
        "aoc-unfrozen",
        MockTmuxState {
            suppress_identity_probes: true,
            drop_first_attach_unexpectedly: true,
            ..Default::default()
        },
    )
    .await;
    let host_aoc = save_host(
        &store,
        "aoc-host",
        port_aoc,
        HostEnvironment::Dev,
        HostProtectionMode::Standard,
        false,
        true,
        None,
    );
    let saoc = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_aoc.id.clone()),
                tmux_attach: Some(TmuxAttachConfig {
                    session_name: "deploy".into(),
                    session_id: None,
                    window_id: None,
                    socket_name: None,
                    binary_path: None,
                    read_only: false,
                    create_if_missing: true,
                    expected_identity: None,
                    tmux_version: None,
                    intent: TmuxAttachIntent::ManualInitial,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let aoc_failed =
        wait_for_state(&sessions, &saoc.session_id, &[SessionState::Failed], 4000).await;
    assert_eq!(
        aoc_failed.error_payload.as_ref().map(|p| p.code.as_str()),
        Some("TMUX_AUTO_RECONNECT_REQUIRES_STRONG_IDENTITY")
    );
    assert_eq!(attach_aoc.load(Ordering::SeqCst), 1);

    // Simulate another user recreating same-name "deploy" on a restarted server
    {
        let mut st = state_aoc.lock().unwrap();
        st.suppress_identity_probes = false;
        st.server_pid = Some(9999);
        st.server_start_time = Some(1700009999);
        st.session_created = Some(1700010000);
    }

    // RecoveryOrchestrator MUST skip both unfrozen AttachOrCreate & weak legacy 1.8 sessions!
    let orchestrator = Arc::new(RecoveryOrchestrator::new(
        Arc::clone(&store),
        Arc::clone(&sessions),
        Arc::clone(&sftp),
        Arc::clone(&pf),
    ));
    orchestrator.set_debounce_window(Duration::from_millis(1));
    let _ev = orchestrator
        .run_recovery(RecoveryTrigger::SystemWake, None)
        .await;
    assert_eq!(
        attach_18.load(Ordering::SeqCst),
        1,
        "RecoveryOrchestrator must not reattach legacy 1.8"
    );
    assert_eq!(
        attach_aoc.load(Ordering::SeqCst),
        1,
        "RecoveryOrchestrator must not reattach unfrozen AttachOrCreate"
    );

    // Direct non-interactive reconnect MUST also fail closed with TMUX_AUTO_RECONNECT_REQUIRES_STRONG_IDENTITY
    sessions
        .reconnect_ssh_session_with_options(Arc::clone(&store), &saoc.session_id, true)
        .unwrap();
    let aoc_retry_failed =
        wait_for_state(&sessions, &saoc.session_id, &[SessionState::Failed], 4000).await;
    assert_eq!(
        aoc_retry_failed
            .error_payload
            .as_ref()
            .map(|p| p.code.as_str()),
        Some("TMUX_AUTO_RECONNECT_REQUIRES_STRONG_IDENTITY")
    );
    assert_eq!(attach_aoc.load(Ordering::SeqCst), 1);

    sessions.close_all();
}

#[tokio::test]
async fn v060_cr_agent_timeout_immediate_exec_exit_and_trzsz_zero_input() {
    let tmp = TempDirGuard::new("v060-cr-ssh-trzsz");
    let store = setup_store(&tmp.0);
    let sessions = Arc::new(SessionManager::new());

    // Part A (P2-01): Exec returns Success then tmux immediately exits with code 1 inside startup window ->
    // MUST NEVER emit SessionState::Running!
    let (port_imm, _, _, _, _) = start_mock_tmux_ssh(
        &tmp.0,
        "imm-exit",
        MockTmuxState {
            immediate_attach_exit_code: Some(1),
            ..Default::default()
        },
    )
    .await;
    let host_imm = save_host(
        &store,
        "imm-exit-host",
        port_imm,
        HostEnvironment::Dev,
        HostProtectionMode::Standard,
        false,
        false,
        None,
    );
    let mut ev_rx = sessions.subscribe_events();
    let s_imm = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_imm.id.clone()),
                tmux_attach: Some(TmuxAttachConfig {
                    session_name: "deploy".into(),
                    session_id: Some("$0".into()),
                    window_id: None,
                    socket_name: None,
                    binary_path: None,
                    read_only: false,
                    create_if_missing: false,
                    expected_identity: None,
                    tmux_version: Some((3, 4)),
                    intent: TmuxAttachIntent::ManualInitial,
                }),
                ..Default::default()
            },
        )
        .unwrap();

    let mut saw_running = false;
    let mut saw_failed = false;
    let mut fail_msg = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(200), ev_rx.recv()).await {
            Ok(Ok(ev)) if ev.session_id == s_imm.session_id => {
                if ev.state == SessionState::Running {
                    saw_running = true;
                }
                if ev.state == SessionState::Failed {
                    saw_failed = true;
                    fail_msg = ev.error.unwrap_or_default();
                    break;
                }
            }
            _ => {}
        }
    }
    assert!(
        !saw_running,
        "immediate tmux startup failure must NEVER emit Running"
    );
    assert!(
        saw_failed,
        "immediate tmux startup failure must transition directly to Failed"
    );
    assert!(
        fail_msg.contains("can't find session") || fail_msg.contains("code 1"),
        "startup error should preserve remote diagnostic output, got: {fail_msg}"
    );

    // Part B (P2-01): Hanging agent_forward reply MUST abort the channel (0 attach execs sent!)
    let (port_hang, _, _, _, execs_hang) = start_mock_tmux_ssh(
        &tmp.0,
        "af-hang",
        MockTmuxState {
            hang_agent_forward_reply: true,
            ..Default::default()
        },
    )
    .await;
    let host_hang = save_host(
        &store,
        "af-hang-host",
        port_hang,
        HostEnvironment::Dev,
        HostProtectionMode::Standard,
        true,  // agent_forwarding=true -> server hangs reply!
        false, // auto_reconnect=false
        None,
    );
    let s_hang = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_hang.id.clone()),
                tmux_attach: Some(TmuxAttachConfig {
                    session_name: "deploy".into(),
                    session_id: Some("$0".into()),
                    window_id: None,
                    socket_name: None,
                    binary_path: None,
                    read_only: false,
                    create_if_missing: false,
                    expected_identity: None,
                    tmux_version: Some((3, 4)),
                    intent: TmuxAttachIntent::ManualInitial,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let failed_hang =
        wait_for_state(&sessions, &s_hang.session_id, &[SessionState::Failed], 8000).await;
    assert!(
        failed_hang
            .error
            .as_deref()
            .unwrap_or("")
            .contains("agent_forward"),
        "expected agent_forward timeout error, got: {:?}",
        failed_hang.error
    );
    assert!(
        !execs_hang
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.contains("attach-session")),
        "channel must be aborted on agent_forward reply timeout before sending exec"
    );

    // Part C (P1-06): `::TRZSZ:TRANSFER:` emitted inside tmux attach (both `-r` and writable) MUST
    // trigger 0 trzsz transfer requests and write 0 bytes to the remote PTY!
    let (port_trz, _, _, pty_trz, _) = start_mock_tmux_ssh(
        &tmp.0,
        "trz-tmux",
        MockTmuxState {
            emit_trzsz_on_attach: true,
            ..Default::default()
        },
    )
    .await;
    let host_trz = save_host(
        &store,
        "trz-tmux-host",
        port_trz,
        HostEnvironment::Dev,
        HostProtectionMode::Standard,
        false,
        false,
        None,
    );
    let mut trz_rx = sessions.subscribe_trzsz_requests();

    for read_only in [true, false] {
        let s_trz = sessions
            .create_ssh_session(
                Arc::clone(&store),
                SshConnectRequest {
                    host_id: Some(host_trz.id.clone()),
                    tmux_attach: Some(TmuxAttachConfig {
                        session_name: "deploy".into(),
                        session_id: Some("$0".into()),
                        window_id: None,
                        socket_name: None,
                        binary_path: None,
                        read_only,
                        create_if_missing: false,
                        expected_identity: None,
                        tmux_version: Some((3, 4)),
                        intent: TmuxAttachIntent::ManualInitial,
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
        wait_for_state(&sessions, &s_trz.session_id, &[SessionState::Running], 4000).await;
    }

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        trz_rx.try_recv().is_err(),
        "trzsz transfer request must NEVER fire on tmux-attached sessions"
    );
    assert!(
        pty_trz.lock().unwrap().is_empty(),
        "trzsz must write ZERO bytes (including cancel frames) to tmux PTY"
    );

    sessions.close_all();
}
