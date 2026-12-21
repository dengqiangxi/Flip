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
use flip_core::mcp::policy::{McpVisibilityContext, is_session_visible_to_client};
use flip_core::mcp::store::{McpClientPolicy, McpClientRecord};
use flip_core::paths::FlipPaths;
use flip_core::session::{
    AutomatedInputOrigin, SessionInputActor, SessionManager, SessionState,
};
use flip_core::ssh::types::SshConnectRequest;
use flip_core::store::entities::{
    GroupInput, HostEnvironment, HostInput, HostProtectionMode, SshConfigData, TmuxAutoAttachMode,
    TmuxHostConfig,
};
use flip_core::store::{Store, new_uuid_v7};
use flip_core::tmux::{
    TmuxAttachConfig, TmuxCreateSessionRequest, TmuxDetachClientRequest, TmuxDiscoverRequest,
    TmuxIdentityStrength, TmuxKillSessionRequest, TmuxOpStatus, TmuxPostExitState,
    TmuxRenameSessionRequest, create_tmux_session, detach_tmux_client, discover_host_tmux,
    kill_tmux_session, rename_tmux_session,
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
    /// If true, SSH server rejects ALL exec requests (menu bastion).
    reject_exec: bool,
    /// If true, mutating exec drops transport after Success without ExitStatus/Close.
    drop_after_exec_success: bool,
    /// If true, on attach exec, server emits EOF BEFORE ExitStatus(0) + Close after 150ms.
    auto_eof_then_exit_on_attach: bool,
    /// If true, simulating `destroy-unattached on`: closing/exiting attach removes session.
    destroy_unattached: bool,
    /// If true, drop the FIRST attach abruptly (`Disconnect`) to trigger auto-reconnect.
    drop_first_attach_unexpectedly: bool,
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
            reject_exec: false,
            drop_after_exec_success: false,
            auto_eof_then_exit_on_attach: false,
            destroy_unattached: false,
            drop_first_attach_unexpectedly: false,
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
        let decline = self.state.lock().unwrap().decline_agent_forward;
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
            let sep = '\x1f';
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
            let sep = '\x1f';
            let mut out = format!("__FLIP_TMUX_VERSION__\n{}\n__FLIP_TMUX_SESSIONS__\n", snap.version_line);
            if snap.server_running {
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
            let _ = session.data(
                channel,
                format!("TMUX_ATTACHED_OK:{}:{n}\r\n", snap.session_name).into_bytes(),
            );
            let handle = session.handle();
            if snap.drop_first_attach_unexpectedly
                && !self.dropped_once.swap(true, Ordering::SeqCst)
            {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(120)).await;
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
                    tokio::time::sleep(Duration::from_millis(120)).await;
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
            let sep = '\x1f';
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
            let line = format!(
                "{pid_s}{sep}{start_s}{sep}$1{sep}{created_s}{sep}created_sess\n"
            );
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
        .args(["-q", "-t", "ed25519", "-N", "", "-f", key_path.to_str().unwrap()])
        .output()
        .expect("ssh-keygen");
    assert!(out.status.success());
    let key = russh::keys::load_secret_key(&key_path, None).unwrap();

    let mut config = server::Config::default();
    config.auth_rejection_time = Duration::from_millis(5);
    config.auth_rejection_time_initial = Some(Duration::from_millis(0));
    config.keys.push(key);
    let config = Arc::new(config);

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
    assert_eq!(inv.sessions[0].identity.identity_strength, TmuxIdentityStrength::Strong);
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
                }),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(ro_attach_err.to_string().contains("HOST_STRICT_READONLY_DENIED"));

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
    assert!(ro_create_err.to_string().contains("HOST_STRICT_READONLY_DENIED"));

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
    assert!(legacy_err.to_string().contains("TMUX_FEATURE_UNSUPPORTED_VERSION"));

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
    assert!(drift_kill.to_string().contains("TMUX_SESSION_IDENTITY_MISMATCH"));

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
    assert!(bad_confirm.to_string().contains("TMUX_KILL_CONFIRM_MISMATCH"));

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
        true,  // agent_forwarding=true -> declined by mock!
        true,  // auto_reconnect=true -> must NOT trigger on clean detach!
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
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let ended = wait_for_state(&sessions, &s1.session_id, &[SessionState::Exited], 4000).await;
    assert_eq!(ended.exit_code, Some(0), "EOF before ExitStatus must preserve exit_code=0");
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
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let failed_bastion = wait_for_state(&sessions, &sb.session_id, &[SessionState::Failed], 4000).await;
    assert_eq!(
        failed_bastion.error_payload.as_ref().map(|p| p.code.as_str()),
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
        assert!(tokio::time::Instant::now() < deadline, "auto-reattach did not complete");
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(pty_a.lock().unwrap().is_empty(), "auto-reattach must inject 0 extra bytes");

    // Trigger graceful local detach via SessionManager::detach_tmux_session -> must verify DetachedAlive
    sessions.detach_tmux_session(&sa.session_id).unwrap();
    let detached = wait_for_state(&sessions, &sa.session_id, &[SessionState::Exited], 4000).await;
    assert_eq!(
        detached.tmux_binding.as_ref().map(|b| b.post_exit_state),
        Some(TmuxPostExitState::DetachedAlive)
    );

    // Subcase B: Recreated same-name session with different `session_created` -> reconnect MUST BLOCK!
    state_a.lock().unwrap().session_created = Some(1700009999);
    let _ = sessions.reconnect_ssh_session(Arc::clone(&store), &sa.session_id).unwrap();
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
    let _ = sessions.reconnect_ssh_session(Arc::clone(&store), &sa.session_id).unwrap();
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
                }),
                ..Default::default()
            },
        )
        .unwrap();
    wait_for_state(&sessions, &s_ro.session_id, &[SessionState::Running], 4000).await;

    let human_ro_err = sessions
        .send_input(&s_ro.session_id, b"ls\n".to_vec())
        .unwrap_err();
    assert!(human_ro_err.to_string().contains("TMUX_READONLY_ATTACH_DENIED"));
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
            &[s_rw.session_id.clone()],
            b"echo hi\n",
            AutomatedInputOrigin::BatchCommand,
            Some("echo hi"),
        )
        .unwrap_err();
    assert!(batch_err.to_string().contains("TMUX_SESSION_AUTOMATED_INPUT_DENIED"));

    let mcp_err = sessions
        .send_input_with_actor(&s_rw.session_id, b"id\n".to_vec(), SessionInputActor::McpClient)
        .unwrap_err();
    assert!(mcp_err.to_string().contains("TMUX_SESSION_AUTOMATED_INPUT_DENIED"));

    // Cluster InteractivePty targeting explicit tmux session MUST be BlockedByPolicy
    let cluster = Arc::new(ClusterManager::new());
    let frozen = Arc::new(
        FrozenTargetSet::from_sessions(&store, &sessions, &[s_rw.session_id.clone()]).unwrap(),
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
    assert_eq!(out.report.results[0].status, ClusterHostStatus::BlockedByPolicy);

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
    assert!(inv.sessions[0].flip_attached_session_ids.contains(&s_ro.session_id));
    assert!(!inv.sessions[0].flip_attached_session_ids.contains(&s_rw.session_id));

    // HumanGui typing on writable tmux tab succeeds
    sessions
        .send_input(&s_rw.session_id, b"echo ok\n".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(String::from_utf8_lossy(&pty_rx.lock().unwrap()).contains("echo ok"));

    sessions.close_all();
}
