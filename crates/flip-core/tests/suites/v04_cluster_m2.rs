use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flip_core::cluster::runner::{ClusterManager, ClusterRunRequest};
use flip_core::cluster::{
    ClusterActor, ClusterChannelUsed, ClusterConsensus, ClusterExecMode, ClusterHostStatus,
    ClusterOperationKind, ClusterStrategy, FrozenTargetSet,
};
use flip_core::keychain::InMemoryKeychain;
use flip_core::paths::FlipPaths;
use flip_core::session::{SessionInputActor, SessionManager, SessionState};
use flip_core::ssh::types::SshConnectRequest;
use flip_core::store::entities::{HostEnvironment, HostInput, HostProtectionMode, SshConfigData};
use flip_core::store::{Store, new_uuid_v7};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Sig};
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

#[derive(Clone, Copy)]
enum ServerMode {
    /// Normal exec with configurable per-command fault behaviors (inspects command string).
    FaultMatrix,
    /// Bastion host: rejects exec with Failure, serves menu prompt on shell, records every PTY byte.
    BastionMenu,
    /// Rejects exec with Failure, serves an OSC-133 shell on PTY that echoes marker results.
    RejectExecIdleShell,
    /// Fixed static output returned on exec.
    StaticOutput(&'static str),
}

#[derive(Clone)]
struct MockFaultSshServer {
    mode: ServerMode,
    exec_invocations: Arc<AtomicUsize>,
    pty_received: Arc<Mutex<Vec<u8>>>,
}

struct MockFaultSshHandler {
    mode: ServerMode,
    exec_invocations: Arc<AtomicUsize>,
    pty_received: Arc<Mutex<Vec<u8>>>,
    pty_line_buf: Vec<u8>,
}

impl server::Server for MockFaultSshServer {
    type Handler = MockFaultSshHandler;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self::Handler {
        MockFaultSshHandler {
            mode: self.mode,
            exec_invocations: Arc::clone(&self.exec_invocations),
            pty_received: Arc::clone(&self.pty_received),
            pty_line_buf: Vec::new(),
        }
    }
}

impl server::Handler for MockFaultSshHandler {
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

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).to_string();
        match self.mode {
            ServerMode::BastionMenu | ServerMode::RejectExecIdleShell => {
                let _ = session.channel_failure(channel);
                let _ = session.close(channel);
                return Ok(());
            }
            ServerMode::StaticOutput(out) => {
                self.exec_invocations.fetch_add(1, Ordering::SeqCst);
                let _ = session.channel_success(channel);
                let _ = session.data(channel, out.as_bytes().to_vec());
                let _ = session.exit_status_request(channel, 0);
                let _ = session.eof(channel);
                let _ = session.close(channel);
                return Ok(());
            }
            ServerMode::FaultMatrix => {}
        }

        self.exec_invocations.fetch_add(1, Ordering::SeqCst);
        let handle = session.handle();

        if cmd == "eof_then_exit" {
            let _ = session.channel_success(channel);
            let _ = session.data(channel, b"hello-stdout\n".to_vec());
            let _ = session.extended_data(channel, 1, b"warn-stderr\n".to_vec());
            // RFC 4254 §5.3: send EOF BEFORE ExitStatus + Close
            let _ = session.eof(channel);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(60)).await;
                let _ = handle.exit_status_request(channel, 0).await;
                let _ = handle.close(channel).await;
            });
        } else if cmd == "missing_exit_close" {
            let _ = session.channel_success(channel);
            let _ = session.data(channel, b"done-without-exit-status\n".to_vec());
            let _ = session.eof(channel);
            let _ = session.close(channel);
        } else if cmd == "exit_signal_kill" {
            let _ = session.channel_success(channel);
            let _ = session.extended_data(channel, 1, b"oom killed\n".to_vec());
            let _ = session.exit_signal_request(channel, Sig::KILL, false, "Killed by OOM", "en");
            let _ = session.eof(channel);
            let _ = session.close(channel);
        } else if cmd == "drop_after_success" {
            let _ = session.channel_success(channel);
            let _ = session.data(channel, b"partial-mutating-output\n".to_vec());
            // Abruptly disconnect transport WITHOUT ChannelMsg::Close or ExitStatus
            return Err(russh::Error::Disconnect);
        } else if cmd == "sleep_slow" {
            let _ = session.channel_success(channel);
            let _ = session.data(channel, b"started-slow\n".to_vec());
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let _ = handle.exit_status_request(channel, 0).await;
                let _ = handle.close(channel).await;
            });
        } else if cmd == "delay_fast_ok" {
            let _ = session.channel_success(channel);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                let _ = handle.data(channel, b"fast-ok\n".to_vec()).await;
                let _ = handle.exit_status_request(channel, 0).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            });
        } else {
            let _ = session.channel_success(channel);
            let _ = session.data(channel, format!("ran:{cmd}\n").into_bytes());
            let _ = session.exit_status_request(channel, 0);
            let _ = session.eof(channel);
            let _ = session.close(channel);
        }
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

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        match self.mode {
            ServerMode::BastionMenu => {
                let _ = session.data(channel, b"Bastion Menu> Select host [1-3]: ".to_vec());
            }
            ServerMode::RejectExecIdleShell => {
                // Emit active OSC 133;A prompt so session is confirmed idle
                let _ = session.data(channel, b"\x1b]133;A\x07$ \x1b]133;B\x07".to_vec());
            }
            _ => {
                let _ = session.data(channel, b"$ ".to_vec());
            }
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty_received.lock().unwrap().extend_from_slice(data);
        if matches!(self.mode, ServerMode::RejectExecIdleShell) {
            self.pty_line_buf.extend_from_slice(data);
            let line = String::from_utf8_lossy(&self.pty_line_buf).to_string();
            if line.contains('\r') || line.contains('\n') {
                // Parse Flip's marker wrapper: printf '\n__FS_%s__\n' '<id>'; <cmd>; printf '\n__FE_%s__:%d\n' '<id>' $?
                if let Some(id_start) = line.find("' '") {
                    let rest = &line[id_start + 3..];
                    if let Some(id_end) = rest.find('\'') {
                        let mid = &rest[..id_end];
                        let reply = format!(
                            "\r\n__FS_{mid}__\r\nPTY_FALLBACK_OK\r\n__FE_{mid}__:0\r\n\x1b]133;A\x07$ "
                        );
                        let _ = session.data(channel, reply.into_bytes());
                    }
                } else if line.contains("ENTER_ALT") {
                    let _ = session.data(channel, b"\x1b[?1049hVIM_ACTIVE".to_vec());
                }
                self.pty_line_buf.clear();
            }
        }
        Ok(())
    }
}

async fn start_fault_ssh_server(
    dir: &Path,
    tag: &str,
    mode: ServerMode,
) -> (u16, Arc<AtomicUsize>, Arc<Mutex<Vec<u8>>>) {
    let key_path = dir.join(format!("mock_{tag}_ed25519"));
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

    let exec_invocations = Arc::new(AtomicUsize::new(0));
    let pty_received = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = MockFaultSshServer {
        mode,
        exec_invocations: Arc::clone(&exec_invocations),
        pty_received: Arc::clone(&pty_received),
    };
    tokio::spawn(async move {
        let mut s = srv;
        let _ = s.run_on_socket(config, &listener).await;
    });
    (port, exec_invocations, pty_received)
}

fn save_test_host(
    store: &Store,
    label: &str,
    port: u16,
    env: HostEnvironment,
) -> flip_core::store::entities::HostRecord {
    store
        .save_host(&HostInput {
            label: label.into(),
            address: "127.0.0.1".into(),
            port,
            environment: Some(env),
            protection_mode: Some(HostProtectionMode::Standard),
            password: Some("testpw".into()),
            ssh_config: SshConfigData {
                username: Some("tester".into()),
                strict_host_key_checking: Some(false),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap()
}

async fn open_running_ssh(
    sessions: &Arc<SessionManager>,
    store: &Arc<Store>,
    host_id: &str,
) -> String {
    let info = sessions
        .create_ssh_session(
            Arc::clone(store),
            SshConnectRequest {
                host_id: Some(host_id.to_string()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .unwrap();
    let sid = info.session_id.clone();
    for _ in 0..60 {
        if let Ok(cur) = sessions.get_session(&sid)
            && cur.state == SessionState::Running
        {
            return sid;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("SSH session {sid} did not reach Running");
}

#[tokio::test]
async fn v4_m2_exec_state_machine_fault_injection_pty_guard_and_cancel() {
    let dir = TempDirGuard::new("v4m2-exec");
    let paths = FlipPaths::from_data_dir(dir.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let sessions = Arc::new(SessionManager::new());
    sessions
        .configure_shell_integration(Arc::clone(&store), &paths.data_dir)
        .unwrap();
    let cluster = Arc::new(ClusterManager::new());

    let (fault_port, fault_invocations, _) =
        start_fault_ssh_server(&dir.0, "fault", ServerMode::FaultMatrix).await;
    let fault_host = save_test_host(&store, "fault-01", fault_port, HostEnvironment::Dev);

    let run_one = |cmd: &str, mode: ClusterExecMode, timeout: Duration| {
        let cluster = Arc::clone(&cluster);
        let store = Arc::clone(&store);
        let sessions = Arc::clone(&sessions);
        let host = fault_host.clone();
        let cmd = cmd.to_string();
        async move {
            let frozen = Arc::new(FrozenTargetSet::from_hosts(&store, &[host]).unwrap());
            cluster
                .run_task(
                    store,
                    sessions,
                    frozen,
                    ClusterRunRequest {
                        task_id: None,
                        owner_window: "main".into(),
                        actor: ClusterActor::HumanGui {
                            owner_window: "main".into(),
                        },
                        op_kind: ClusterOperationKind::CommandExec,
                        command: cmd,
                        exec_mode: mode,
                        allow_pty_fallback: mode == ClusterExecMode::Auto,
                        on_demand_connect: true,
                        accept_new_host_keys: false,
                        strategy: ClusterStrategy::Parallel,
                        fail_fast: false,
                        max_concurrency: 4,
                        per_host_timeout: timeout,
                        total_deadline: None,
                        max_bytes_per_host: 16_384,
                        strip_ansi: true,
                        task_auth: None,
                    },
                    None,
                )
                .await
        }
    };

    // 1. RFC 4254 §5.3: EOF arrives BEFORE ExitStatus -> runner MUST keep waiting and return Succeeded
    fault_invocations.store(0, Ordering::SeqCst);
    let out1 = run_one(
        "eof_then_exit",
        ClusterExecMode::ExecOnly,
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(out1.report.results[0].status, ClusterHostStatus::Succeeded);
    assert_eq!(out1.report.results[0].exit_code, Some(0));
    assert_eq!(out1.report.results[0].stdout, "hello-stdout");
    assert_eq!(out1.report.results[0].stderr, "warn-stderr");
    assert!(out1.report.summary.all_complete);
    assert_eq!(fault_invocations.load(Ordering::SeqCst), 1);

    // 2. RFC 4254 §6.10: clean Close with NO ExitStatus -> CompletedMissingExit, allComplete=false, 0 retries
    fault_invocations.store(0, Ordering::SeqCst);
    let out2 = run_one(
        "missing_exit_close",
        ClusterExecMode::Auto,
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(
        out2.report.results[0].status,
        ClusterHostStatus::CompletedMissingExit
    );
    assert_eq!(out2.report.results[0].exit_code, None);
    assert!(!out2.report.summary.all_complete);
    assert_eq!(out2.report.summary.missing_exit, 1);
    assert_eq!(fault_invocations.load(Ordering::SeqCst), 1);

    // 3. ExitSignal -> Failed with exit_signal recorded
    let out3 = run_one(
        "exit_signal_kill",
        ClusterExecMode::ExecOnly,
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(out3.report.results[0].status, ClusterHostStatus::Failed);
    assert!(
        out3.report.results[0]
            .exit_signal
            .as_deref()
            .unwrap_or("")
            .contains("KILL")
    );

    // 4. Disconnect after Success WITHOUT ChannelMsg::Close -> OutcomeUnknown, ZERO retries!
    fault_invocations.store(0, Ordering::SeqCst);
    let out4 = run_one(
        "drop_after_success",
        ClusterExecMode::Auto,
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(
        out4.report.results[0].status,
        ClusterHostStatus::OutcomeUnknown
    );
    assert_eq!(out4.report.unknown_outcome_hosts, vec!["fault-01"]);
    assert_eq!(fault_invocations.load(Ordering::SeqCst), 1);

    // 5. Timeout -> TimedOut, ZERO retries!
    fault_invocations.store(0, Ordering::SeqCst);
    let out5 = run_one(
        "sleep_slow",
        ClusterExecMode::Auto,
        Duration::from_millis(250),
    )
    .await;
    assert_eq!(out5.report.results[0].status, ClusterHostStatus::TimedOut);
    assert_eq!(fault_invocations.load(Ordering::SeqCst), 1);

    // 6. Bastion rejects exec -> Auto mode MUST inject 0 bytes into menu PTY!
    let (bastion_port, _, bastion_pty_rx) =
        start_fault_ssh_server(&dir.0, "bastion", ServerMode::BastionMenu).await;
    let bastion_host = save_test_host(&store, "bastion-01", bastion_port, HostEnvironment::Prod);
    let _bastion_sid = open_running_ssh(&sessions, &store, &bastion_host.id).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let frozen_b = Arc::new(FrozenTargetSet::from_hosts(&store, &[bastion_host]).unwrap());
    let out_b = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            frozen_b,
            ClusterRunRequest {
                task_id: None,
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "whoami".into(),
                exec_mode: ClusterExecMode::Auto,
                allow_pty_fallback: true,
                on_demand_connect: false,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                max_concurrency: 4,
                per_host_timeout: Duration::from_secs(3),
                total_deadline: None,
                max_bytes_per_host: 8192,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    assert_eq!(
        out_b.report.results[0].status,
        ClusterHostStatus::ExecRejectedBeforeSend
    );
    assert!(
        bastion_pty_rx.lock().unwrap().is_empty(),
        "bastion menu PTY MUST receive 0 bytes on exec failure"
    );

    // 7. RejectExec + confirmed idle OSC-133 shell -> Auto mode falls back cleanly to PTY;
    //    then once user types dirty input (uncommitted command), Auto mode REFUSES fallback!
    let (idle_port, _, idle_pty_rx) =
        start_fault_ssh_server(&dir.0, "idle", ServerMode::RejectExecIdleShell).await;
    let idle_host = save_test_host(&store, "idle-01", idle_port, HostEnvironment::Dev);
    let idle_sid = open_running_ssh(&sessions, &store, &idle_host.id).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        sessions.is_pty_idle_for_auto_fallback(&idle_sid),
        "OSC 133;A shell should be recognized as idle"
    );
    let frozen_i =
        Arc::new(FrozenTargetSet::from_hosts(&store, std::slice::from_ref(&idle_host)).unwrap());
    let out_i_ok = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&frozen_i),
            ClusterRunRequest {
                task_id: None,
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "echo hi".into(),
                exec_mode: ClusterExecMode::Auto,
                allow_pty_fallback: true,
                on_demand_connect: false,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                max_concurrency: 4,
                per_host_timeout: Duration::from_secs(3),
                total_deadline: None,
                max_bytes_per_host: 8192,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    assert_eq!(
        out_i_ok.report.results[0].status,
        ClusterHostStatus::Succeeded
    );
    assert_eq!(
        out_i_ok.report.results[0].channel_used,
        ClusterChannelUsed::Pty
    );
    assert_eq!(out_i_ok.report.results[0].stdout, "PTY_FALLBACK_OK");

    // Wait for next OSC 133;A prompt, then simulate uncommitted user keystroke (`vi /etc`)
    tokio::time::sleep(Duration::from_millis(100)).await;
    sessions
        .send_input_with_actor(&idle_sid, b"vi /etc".to_vec(), SessionInputActor::HumanGui)
        .unwrap();
    assert!(!sessions.is_pty_idle_for_auto_fallback(&idle_sid));
    // Wait for the 7 human keystroke bytes (`vi /etc`) to reach the mock SSH server before snapshotting
    tokio::time::sleep(Duration::from_millis(80)).await;
    let bytes_before = idle_pty_rx.lock().unwrap().len();
    let out_i_dirty = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            frozen_i,
            ClusterRunRequest {
                task_id: None,
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "echo should-not-run".into(),
                exec_mode: ClusterExecMode::Auto,
                allow_pty_fallback: true,
                on_demand_connect: false,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                max_concurrency: 4,
                per_host_timeout: Duration::from_secs(3),
                total_deadline: None,
                max_bytes_per_host: 8192,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    assert_eq!(
        out_i_dirty.report.results[0].status,
        ClusterHostStatus::ExecRejectedBeforeSend
    );
    assert_eq!(
        idle_pty_rx.lock().unwrap().len(),
        bytes_before,
        "dirty prompt MUST NOT receive automatic PTY fallback injection"
    );

    // 8. In-flight cancellation on Serial 2-host task:
    //    host #0 -> CancelledOutcomeUnknown, host #1 -> CancelledBeforeStart (never started!)
    let fault_host_2 = save_test_host(&store, "fault-02", fault_port, HostEnvironment::Dev);
    fault_invocations.store(0, Ordering::SeqCst);
    let cancel_task_id = "task-cancel-serial-1".to_string();
    let frozen_two = Arc::new(
        FrozenTargetSet::from_hosts(&store, &[fault_host.clone(), fault_host_2.clone()]).unwrap(),
    );
    let cluster_c = Arc::clone(&cluster);
    let tid_c = cancel_task_id.clone();
    let cancel_trigger = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(180)).await;
        // Wrong window cannot cancel!
        assert!(!cluster_c.cancel_task("other-window", &tid_c));
        assert!(cluster_c.cancel_task("main", &tid_c));
    });
    let out_cancel = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            frozen_two,
            ClusterRunRequest {
                task_id: Some(cancel_task_id),
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "sleep_slow".into(),
                exec_mode: ClusterExecMode::ExecOnly,
                allow_pty_fallback: false,
                on_demand_connect: true,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Serial,
                fail_fast: false,
                max_concurrency: 4,
                per_host_timeout: Duration::from_secs(5),
                total_deadline: None,
                max_bytes_per_host: 8192,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    cancel_trigger.await.unwrap();
    assert_eq!(
        out_cancel.report.results[0].status,
        ClusterHostStatus::CancelledOutcomeUnknown
    );
    assert_eq!(
        out_cancel.report.results[1].status,
        ClusterHostStatus::CancelledBeforeStart
    );
    assert_eq!(
        fault_invocations.load(Ordering::SeqCst),
        1,
        "second serial host must never start after cancellation"
    );

    sessions.close_all();
}

#[tokio::test]
async fn v4_m2_pre_redaction_compare_boundary_redaction_split_consensus_canary_and_midrun_drift() {
    let dir = TempDirGuard::new("v4m2-cons");
    let paths = FlipPaths::from_data_dir(dir.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let sessions = Arc::new(SessionManager::new());
    let cluster = Arc::new(ClusterManager::new());

    // 1. Pre-redaction comparison + cross-boundary secret redaction:
    //    Two hosts emit DIFFERENT secrets straddling `max_bytes_per_host = 28`!
    let (p_sec_a, _, _) = start_fault_ssh_server(
        &dir.0,
        "seca",
        ServerMode::StaticOutput("prefix-12345 API_KEY=sk-aaaaaaaaaaaaaaaaaaaaaaaa1111\n"),
    )
    .await;
    let (p_sec_b, _, _) = start_fault_ssh_server(
        &dir.0,
        "secb",
        ServerMode::StaticOutput("prefix-12345 API_KEY=sk-bbbbbbbbbbbbbbbbbbbbbbbb2222\n"),
    )
    .await;
    let h_a = save_test_host(&store, "sec-a", p_sec_a, HostEnvironment::Dev);
    let h_b = save_test_host(&store, "sec-b", p_sec_b, HostEnvironment::Dev);
    let frozen_sec = Arc::new(FrozenTargetSet::from_hosts(&store, &[h_a, h_b]).unwrap());

    let out_sec = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            frozen_sec,
            ClusterRunRequest {
                task_id: None,
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "env".into(),
                exec_mode: ClusterExecMode::ExecOnly,
                allow_pty_fallback: false,
                on_demand_connect: true,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                max_concurrency: 4,
                per_host_timeout: Duration::from_secs(3),
                total_deadline: None,
                max_bytes_per_host: 28,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    // Neither display output may leak any secret characters across the 28-byte cut!
    for r in &out_sec.report.results {
        assert!(
            !r.stdout.contains("sk-aaaa"),
            "secret A leaked: {:?}",
            r.stdout
        );
        assert!(
            !r.stdout.contains("sk-bbbb"),
            "secret B leaked: {:?}",
            r.stdout
        );
    }
    // Pre-redaction comparison MUST keep them in 2 separate groups (never falsely identical!)
    assert!(!out_sec.report.summary.all_identical);
    assert_eq!(out_sec.output_groups.len(), 2);

    // 2. 2-vs-2 equal split -> consensus == Split, outliers MUST be empty!
    let (p_v1, _, _) =
        start_fault_ssh_server(&dir.0, "v1", ServerMode::StaticOutput("v1.0\n")).await;
    let (p_v2, _, _) =
        start_fault_ssh_server(&dir.0, "v2", ServerMode::StaticOutput("v2.0\n")).await;
    let hosts_4 = vec![
        save_test_host(&store, "node-01", p_v1, HostEnvironment::Dev),
        save_test_host(&store, "node-02", p_v1, HostEnvironment::Dev),
        save_test_host(&store, "node-03", p_v2, HostEnvironment::Dev),
        save_test_host(&store, "node-04", p_v2, HostEnvironment::Dev),
    ];
    let frozen_4 = Arc::new(FrozenTargetSet::from_hosts(&store, &hosts_4).unwrap());
    let out_4 = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            frozen_4,
            ClusterRunRequest {
                task_id: None,
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "cat /etc/version".into(),
                exec_mode: ClusterExecMode::ExecOnly,
                allow_pty_fallback: false,
                on_demand_connect: true,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                max_concurrency: 4,
                per_host_timeout: Duration::from_secs(3),
                total_deadline: None,
                max_bytes_per_host: 4096,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    assert!(out_4.report.summary.all_complete);
    assert!(!out_4.report.summary.all_identical);
    assert_eq!(out_4.report.summary.consensus, ClusterConsensus::Split);
    assert!(
        out_4.report.outliers.is_empty(),
        "2-vs-2 tie must NOT arbitrarily blame one half as outliers: {:?}",
        out_4.report.outliers
    );

    // 3. Canary halts on CompletedMissingExit (node #0 missing exit -> nodes #1,#2 SkippedByFailFast)
    let (p_fault, fault_inv, _) =
        start_fault_ssh_server(&dir.0, "canary", ServerMode::FaultMatrix).await;
    let canary_hosts = vec![
        save_test_host(&store, "can-01", p_fault, HostEnvironment::Dev),
        save_test_host(&store, "can-02", p_fault, HostEnvironment::Dev),
        save_test_host(&store, "can-03", p_fault, HostEnvironment::Dev),
    ];
    let frozen_canary = Arc::new(FrozenTargetSet::from_hosts(&store, &canary_hosts).unwrap());
    let out_canary = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            frozen_canary,
            ClusterRunRequest {
                task_id: None,
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "missing_exit_close".into(),
                exec_mode: ClusterExecMode::ExecOnly,
                allow_pty_fallback: false,
                on_demand_connect: true,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Canary,
                fail_fast: true,
                max_concurrency: 4,
                per_host_timeout: Duration::from_secs(3),
                total_deadline: None,
                max_bytes_per_host: 4096,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    assert_eq!(
        out_canary.report.results[0].status,
        ClusterHostStatus::CompletedMissingExit
    );
    assert_eq!(
        out_canary.report.results[1].status,
        ClusterHostStatus::SkippedByFailFast
    );
    assert_eq!(
        out_canary.report.results[2].status,
        ClusterHostStatus::SkippedByFailFast
    );
    assert!(out_canary.report.summary.aborted_by_fail_fast);
    assert_eq!(fault_inv.load(Ordering::SeqCst), 1);

    // 4. Serial mid-run governance tightening: host #1 tightened to StrictReadonly while host #0 runs -> BlockedByPolicy!
    fault_inv.store(0, Ordering::SeqCst);
    let ser_0 = save_test_host(&store, "ser-01", p_fault, HostEnvironment::Dev);
    let ser_1 = save_test_host(&store, "ser-02", p_fault, HostEnvironment::Dev);
    let frozen_ser =
        Arc::new(FrozenTargetSet::from_hosts(&store, &[ser_0, ser_1.clone()]).unwrap());
    let store_mut = Arc::clone(&store);
    let ser1_mut = ser_1.clone();
    let tighten_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        store_mut
            .save_host(&HostInput {
                id: Some(ser1_mut.id.clone()),
                label: ser1_mut.label.clone(),
                address: ser1_mut.address.clone(),
                port: ser1_mut.port,
                environment: Some(HostEnvironment::Prod),
                protection_mode: Some(HostProtectionMode::StrictReadonly),
                password: Some("testpw".into()),
                ssh_config: ser1_mut.ssh_config.clone(),
                ..Default::default()
            })
            .unwrap();
    });
    let out_ser = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            frozen_ser,
            ClusterRunRequest {
                task_id: None,
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "delay_fast_ok".into(),
                exec_mode: ClusterExecMode::ExecOnly,
                allow_pty_fallback: false,
                on_demand_connect: true,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Serial,
                fail_fast: false,
                max_concurrency: 4,
                per_host_timeout: Duration::from_secs(3),
                total_deadline: None,
                max_bytes_per_host: 4096,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    tighten_task.await.unwrap();
    assert_eq!(
        out_ser.report.results[0].status,
        ClusterHostStatus::Succeeded
    );
    assert_eq!(
        out_ser.report.results[1].status,
        ClusterHostStatus::BlockedByPolicy
    );
    assert_eq!(out_ser.report.summary.blocked_by_policy, 1);
    assert_eq!(
        fault_inv.load(Ordering::SeqCst),
        1,
        "ser-02 must be blocked before SSH exec after mid-run tightening"
    );
}
