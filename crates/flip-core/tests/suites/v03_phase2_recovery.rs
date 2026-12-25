use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use flip_core::keychain::InMemoryKeychain;
use flip_core::paths::FlipPaths;
use flip_core::pf::{PfHealthOutcome, PfRuntimeStatus, PortForwardManager};
use flip_core::recovery::{RecoveryOrchestrator, RecoveryStageStatus, RecoveryTrigger};
use flip_core::session::{SessionManager, SessionState};
use flip_core::sftp::{SftpManager, SftpProbeOutcome};
use flip_core::ssh::client::{HandleProbeOutcome, probe_ssh_handle_alive};
use flip_core::ssh::types::{AuthPromptKind, AuthPromptResponse, SshConnectRequest};
use flip_core::store::entities::{
    HostInput, KeyStorageMode, PortForwardRuleRecord, SshConfigData, SshKeyImportInput,
};
use flip_core::store::{Store, new_uuid_v7};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

fn pick_free_port() -> u16 {
    StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn run_cmd(prog: &str, args: &[&str]) -> String {
    let out = Command::new(prog).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{prog} {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn current_user() -> String {
    std::env::var("USER").unwrap_or_else(|_| run_cmd("/usr/bin/id", &["-un"]).trim().to_string())
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let p = PathBuf::from(format!("/tmp/fl-v3p2-{tag}-{}", new_uuid_v7()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct OpenSshdInstance {
    port: u16,
    child: Child,
}

impl OpenSshdInstance {
    fn spawn(
        base_dir: &Path,
        name: &str,
        authorized_keys_content: &str,
        allow_password_only: bool,
    ) -> Self {
        let dir = base_dir.join(name);
        fs::create_dir_all(&dir).unwrap();
        let host_key_path = dir.join("host_ed25519");
        run_cmd(
            "/usr/bin/ssh-keygen",
            &[
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                host_key_path.to_str().unwrap(),
            ],
        );

        let auth_keys_path = dir.join("authorized_keys");
        fs::write(&auth_keys_path, authorized_keys_content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&auth_keys_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let port = pick_free_port();
        let cfg_path = dir.join("sshd_config");
        let pubkey = if allow_password_only { "no" } else { "yes" };
        let password_auth = if allow_password_only { "yes" } else { "no" };
        let cfg = format!(
            "Port {port}\n\
             ListenAddress 127.0.0.1\n\
             HostKey {}\n\
             AuthorizedKeysFile {}\n\
             PidFile {}\n\
             Subsystem sftp internal-sftp\n\
             UsePAM no\n\
             PasswordAuthentication {password_auth}\n\
             KbdInteractiveAuthentication no\n\
             PubkeyAuthentication {pubkey}\n\
             AllowTcpForwarding yes\n\
             GatewayPorts yes\n\
             StrictModes no\n\
             MaxStartups 120:30:200\n\
             LogLevel ERROR\n",
            host_key_path.display(),
            auth_keys_path.display(),
            dir.join("sshd.pid").display(),
        );
        fs::write(&cfg_path, cfg).unwrap();

        let stderr_file = fs::File::create(dir.join("sshd.log")).unwrap();
        let mut child = Command::new("/usr/sbin/sshd")
            .args(["-D", "-e", "-f", cfg_path.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .expect("failed to spawn /usr/sbin/sshd");

        for _ in 0..60 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Self { port, child };
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        let _ = child.kill();
        let _ = child.wait();
        let log = fs::read_to_string(dir.join("sshd.log")).unwrap_or_default();
        panic!("sshd {name} on port {port} failed to start:\n{log}");
    }
}

impl Drop for OpenSshdInstance {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// TCP relay proxy that can freeze all existing connections into a true half-open TCP blackhole
/// (sockets remain open without FIN/RST, dropping all traffic) while accepting fresh connections
/// after simulated network/wake restoration.
struct TcpBlackholeProxy {
    listen_port: u16,
    epoch: Arc<AtomicU64>,
    epoch_notify: Arc<Notify>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
}

impl TcpBlackholeProxy {
    async fn start(upstream_port: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_port = listener.local_addr().unwrap().port();
        let epoch = Arc::new(AtomicU64::new(0));
        let epoch_notify = Arc::new(Notify::new());
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());

        let ep = Arc::clone(&epoch);
        let ep_n = Arc::clone(&epoch_notify);
        let sd = Arc::clone(&shutdown);
        let sd_n = Arc::clone(&shutdown_notify);

        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = sd_n.notified() => break,
                    res = listener.accept() => res,
                };
                let Ok((client, _)) = accepted else { break };
                if sd.load(Ordering::Acquire) {
                    break;
                }
                let my_epoch = ep.load(Ordering::Acquire);
                let ep_c = Arc::clone(&ep);
                let ep_n_c = Arc::clone(&ep_n);
                let sd_n_c = Arc::clone(&sd_n);

                tokio::spawn(async move {
                    let Ok(upstream) = TcpStream::connect(("127.0.0.1", upstream_port)).await
                    else {
                        return;
                    };
                    let (mut cr, mut cw) = client.into_split();
                    let (mut ur, mut uw) = upstream.into_split();

                    let c2u = async {
                        let mut buf = [0u8; 16 * 1024];
                        loop {
                            let n = cr.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            if uw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    };
                    let u2c = async {
                        let mut buf = [0u8; 16 * 1024];
                        loop {
                            let n = ur.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            if cw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    };
                    let wait_blackhole = async {
                        loop {
                            if ep_c.load(Ordering::Acquire) != my_epoch {
                                break;
                            }
                            ep_n_c.notified().await;
                        }
                    };

                    tokio::select! {
                        _ = async { tokio::join!(c2u, u2c) } => {}
                        _ = wait_blackhole => {
                            // Hold sockets open in half-open blackhole state until test shuts down!
                            sd_n_c.notified().await;
                        }
                        _ = sd_n_c.notified() => {}
                    }
                });
            }
        });

        Self {
            listen_port,
            epoch,
            epoch_notify,
            shutdown,
            shutdown_notify,
        }
    }

    fn blackhole_existing_connections(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.epoch_notify.notify_waiters();
    }
}

impl Drop for TcpBlackholeProxy {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
    }
}

fn generate_client_key(base: &Path) -> (PathBuf, String) {
    let key_path = base.join("client_ed25519");
    run_cmd(
        "/usr/bin/ssh-keygen",
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            key_path.to_str().unwrap(),
        ],
    );
    let pub_key = fs::read_to_string(base.join("client_ed25519.pub")).unwrap();
    (key_path, pub_key)
}

fn auto_accept_host_key(mgr: &Arc<SessionManager>) {
    let mut rx = mgr.subscribe_prompts();
    let m = Arc::clone(mgr);
    tokio::spawn(async move {
        while let Ok(req) = rx.recv().await {
            let resp = match req.kind {
                AuthPromptKind::Fingerprint { .. } => AuthPromptResponse::HostKeyDecision {
                    accept: true,
                    replace_existing: false,
                },
                _ => AuthPromptResponse::Cancel,
            };
            let _ = m.respond_auth_prompt(&req.request_id, resp);
        }
    });
}

async fn wait_for_session_state(
    mgr: &SessionManager,
    session_id: &str,
    expected: SessionState,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(info) = mgr.get_session(session_id)
            && info.state == expected
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let cur = mgr.get_session(session_id).ok();
    panic!("session {session_id} did not reach {expected:?} within {timeout:?}; current={cur:?}");
}

// =========================================================================
// V3-T1 (Part 1): Active SSH Handle Probe — Healthy vs ZombieTimeout vs Dead
// =========================================================================

#[tokio::test]
async fn v3_t1_zombie_ssh_probe_timeout_and_dead_detection() {
    let tmp = TempDirGuard::new("probe");
    let (key_path, pub_key) = generate_client_key(&tmp.0);
    let sshd = OpenSshdInstance::spawn(&tmp.0, "sshd-probe", &pub_key, false);
    let proxy = TcpBlackholeProxy::start(sshd.port).await;

    let paths = FlipPaths::from_data_dir(tmp.0.join("data"));
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let key_rec = store
        .import_ssh_key(&SshKeyImportInput {
            label: "v3-probe-key".into(),
            storage_mode: KeyStorageMode::FileRef,
            private_key_path: Some(key_path.to_string_lossy().into_owned()),
            private_key_pem: None,
            passphrase: None,
        })
        .unwrap();
    let host = store
        .save_host(&HostInput {
            label: "probe-node".into(),
            address: "127.0.0.1".into(),
            port: proxy.listen_port,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                ssh_key_id: Some(key_rec.id.clone()),
                identities_only: Some(true),
                auto_reconnect: Some(true),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();

    let sessions = Arc::new(SessionManager::new());
    auto_accept_host_key(&sessions);

    let sess = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .unwrap();
    wait_for_session_state(
        &sessions,
        &sess.session_id,
        SessionState::Running,
        Duration::from_secs(10),
    )
    .await;

    let handle = sessions
        .get_ssh_handle(&sess.session_id)
        .expect("running ssh handle");

    // 1) Healthy handle responds promptly to SSH ping
    let healthy = probe_ssh_handle_alive(&handle, Duration::from_secs(2)).await;
    assert_eq!(healthy, HandleProbeOutcome::Alive);

    // 2) Freeze TCP connection into true half-open blackhole (no FIN/RST) -> must detect ZombieTimeout rapidly
    proxy.blackhole_existing_connections();
    let t0 = Instant::now();
    let zombie = probe_ssh_handle_alive(&handle, Duration::from_millis(350)).await;
    let elapsed = t0.elapsed();
    assert_eq!(zombie, HandleProbeOutcome::ZombieTimeout);
    assert!(
        elapsed < Duration::from_secs(2),
        "zombie probe must fail fast within timeout budget, took {elapsed:?}"
    );

    // 3) Explicitly closed handle -> must NEVER report Alive (guards russh send_ping Ok(()) pitfall)
    let _ = tokio::time::timeout(
        Duration::from_millis(200),
        handle.disconnect(russh::Disconnect::ByApplication, "test close", "en"),
    )
    .await;
    // Wait briefly for handle closure to propagate, then confirm probe returns Dead (never Alive)
    let dead_outcome = probe_ssh_handle_alive(&handle, Duration::from_millis(350)).await;
    assert!(
        !matches!(dead_outcome, HandleProbeOutcome::Alive),
        "closed/blackholed handle must never report Alive, got {dead_outcome:?}"
    );
    // Also verify force_disconnect_zombie_session transitions cleanly and logs zombie warning
    sessions
        .force_disconnect_zombie_session(&sess.session_id, "blackhole test")
        .unwrap();
    let logs = sessions.get_connection_logs(&sess.session_id).unwrap();
    assert!(
        logs.iter()
            .any(|l| l.message.contains("Zombie SSH connection detected")),
        "expected zombie log entry: {logs:?}"
    );
    sessions.close_all();
}

// =========================================================================
// V3-T1 (Part 2): 3-Stage Unified Recovery (SSH -> SFTP In-Place & CWD Fallback
//                 -> PF Suspended Recovery + User-Stopped Guard) + Debounce/Single-Flight
// =========================================================================

#[tokio::test]
async fn v3_t1_three_stage_recovery_sftp_cwd_pf_and_debounce() {
    let tmp = TempDirGuard::new("3stage");
    let (key_path, pub_key) = generate_client_key(&tmp.0);
    let sshd = OpenSshdInstance::spawn(&tmp.0, "sshd-3stage", &pub_key, false);
    let proxy = TcpBlackholeProxy::start(sshd.port).await;

    // Echo target server for local port forwarding verification
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let paths = FlipPaths::from_data_dir(tmp.0.join("data"));
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let key_rec = store
        .import_ssh_key(&SshKeyImportInput {
            label: "v3-3stage-key".into(),
            storage_mode: KeyStorageMode::FileRef,
            private_key_path: Some(key_path.to_string_lossy().into_owned()),
            private_key_pem: None,
            passphrase: None,
        })
        .unwrap();
    let host = store
        .save_host(&HostInput {
            label: "prod-app-01".into(),
            address: "127.0.0.1".into(),
            port: proxy.listen_port,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                ssh_key_id: Some(key_rec.id.clone()),
                identities_only: Some(true),
                auto_reconnect: Some(true),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();

    let sessions = Arc::new(SessionManager::new());
    auto_accept_host_key(&sessions);
    let sftp = Arc::new(SftpManager::new());
    sftp.set_data_dir(paths.data_dir.clone());
    let pf = Arc::new(PortForwardManager::new());

    let orchestrator = Arc::new(RecoveryOrchestrator::new(
        Arc::clone(&store),
        Arc::clone(&sessions),
        Arc::clone(&sftp),
        Arc::clone(&pf),
    ));
    orchestrator.set_probe_timeout(Duration::from_millis(350));
    orchestrator.set_debounce_window(Duration::from_secs(2));

    // 1. Open SSH session (also caches host key in known_hosts so non-interactive recovery passes!)
    let ssh_sess = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .unwrap();
    wait_for_session_state(
        &sessions,
        &ssh_sess.session_id,
        SessionState::Running,
        Duration::from_secs(10),
    )
    .await;

    // 2. Open SFTP session and navigate into a real working directory
    let work_dir = tmp.0.join("remote_app_logs");
    fs::create_dir_all(&work_dir).unwrap();
    let work_dir_str = fs::canonicalize(&work_dir)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let sftp_info = sftp
        .open_sftp_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
            sessions.get_ssh_handle(&ssh_sess.session_id),
            sessions.make_prompt_requester("sftp-init".into()),
        )
        .await
        .unwrap();
    let original_sftp_id = sftp_info.sftp_id.clone();
    let (listed_dir, _) = sftp
        .list_remote_dir(&original_sftp_id, &work_dir_str)
        .await
        .unwrap();
    assert_eq!(listed_dir, work_dir_str);
    assert_eq!(
        sftp.get_session_cwd(&original_sftp_id).as_deref(),
        Some(work_dir_str.as_str())
    );

    // 3. Create 2 Port Forward rules:
    //    - `rule_active`: running before wake -> must recover
    //    - `rule_user_stopped`: auto_start=true, explicitly stopped by user -> must NOT be resurrected!
    let rule_active = PortForwardRuleRecord {
        id: new_uuid_v7(),
        host_id: host.id.clone(),
        rule_type: "local".into(),
        bind_address: "127.0.0.1".into(),
        local_port: pick_free_port(),
        target_host: Some("127.0.0.1".into()),
        target_port: Some(echo_port),
        enabled: true,
        auto_start: false,
    };
    let rule_user_stopped = PortForwardRuleRecord {
        id: new_uuid_v7(),
        host_id: host.id.clone(),
        rule_type: "local".into(),
        bind_address: "127.0.0.1".into(),
        local_port: pick_free_port(),
        target_host: Some("127.0.0.1".into()),
        target_port: Some(echo_port),
        enabled: true,
        auto_start: true,
    };
    store.save_port_forward_rule(&rule_active).unwrap();
    store.save_port_forward_rule(&rule_user_stopped).unwrap();

    pf.start_rule(
        Arc::clone(&store),
        rule_active.clone(),
        None,
        None,
        sessions.make_prompt_requester("pf-1".into()),
    )
    .await
    .unwrap();
    pf.start_rule(
        Arc::clone(&store),
        rule_user_stopped.clone(),
        None,
        None,
        sessions.make_prompt_requester("pf-2".into()),
    )
    .await
    .unwrap();
    pf.stop_rule_user(&rule_user_stopped.id).await.unwrap();
    assert!(pf.is_user_stopped(&rule_user_stopped.id));

    // 4. Freeze ALL existing TCP sockets into half-open blackhole (simulating sleep/wake!)
    proxy.blackhole_existing_connections();

    // 5. Fire 3 rapid automatic triggers simultaneously -> debounce + single-flight must coalesce to 1 run!
    let o1 = Arc::clone(&orchestrator);
    let o2 = Arc::clone(&orchestrator);
    let o3 = Arc::clone(&orchestrator);
    let (ev1, _ev2, _ev3) = tokio::join!(
        o1.run_recovery(RecoveryTrigger::SystemWake, None),
        async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            o2.run_recovery(RecoveryTrigger::NetworkOnline, None).await
        },
        async {
            tokio::time::sleep(Duration::from_millis(60)).await;
            o3.run_recovery(RecoveryTrigger::WallClockGap, None).await
        },
    );

    assert_eq!(
        orchestrator.runs_executed_count(),
        1,
        "burst wake + online + wall-clock triggers must coalesce into a single recovery run"
    );
    assert!(!ev1.in_progress);
    assert!(ev1.had_actionable_work);
    assert_eq!(ev1.failed_count, 0);
    assert_eq!(ev1.needs_manual_auth_count, 0);

    let item = ev1
        .hosts
        .iter()
        .find(|h| h.group_key == host.id)
        .expect("host item");
    assert_eq!(item.ssh_status, RecoveryStageStatus::Recovered);
    assert_eq!(item.ssh_recovered_count, 1);
    assert_eq!(item.sftp_status, RecoveryStageStatus::Recovered);
    assert_eq!(item.sftp_recovered_count, 1);
    assert_eq!(item.sftp_cwd_fallback_count, 0);
    assert_eq!(item.pf_status, RecoveryStageStatus::Recovered);
    assert_eq!(item.pf_recovered_count, 1);
    assert_eq!(item.overall, RecoveryStageStatus::Recovered);

    // Verify SFTP kept EXACT SAME sftp_id AND restored work_dir!
    assert_eq!(
        sftp.get_session_cwd(&original_sftp_id).as_deref(),
        Some(work_dir_str.as_str())
    );
    assert_eq!(
        sftp.probe_session(&original_sftp_id, Duration::from_secs(2))
            .await,
        SftpProbeOutcome::Alive
    );

    // Verify PF `rule_active` is alive & forwards real traffic, while `rule_user_stopped` stayed stopped!
    assert_eq!(
        pf.probe_rule_health(&rule_active.id, Duration::from_secs(2))
            .await,
        PfHealthOutcome::Alive
    );
    let pf_states = pf.list_states();
    assert!(
        pf_states
            .iter()
            .any(|s| s.rule_id == rule_active.id && s.status == PfRuntimeStatus::Running)
    );
    assert!(
        !pf_states.iter().any(|s| s.rule_id == rule_user_stopped.id),
        "user-stopped auto_start rule MUST NOT be resurrected by wake recovery"
    );

    // Verify forwarded TCP traffic works end-to-end on the recovered tunnel
    let mut client = TcpStream::connect(("127.0.0.1", rule_active.local_port))
        .await
        .unwrap();
    client.write_all(b"flip-v03-ping").await.unwrap();
    let mut reply = [0u8; 13];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"flip-v03-ping");

    // 6. Now DELETE work_dir on server, blackhole again, and run manual retry -> verify CWD fallback to $HOME!
    fs::remove_dir_all(&work_dir).unwrap();
    proxy.blackhole_existing_connections();

    let ev_fallback = orchestrator
        .run_recovery(RecoveryTrigger::ManualRetry, Some(&host.id))
        .await;
    let item_fb = ev_fallback
        .hosts
        .iter()
        .find(|h| h.group_key == host.id)
        .expect("fallback host item");
    assert_eq!(item_fb.sftp_status, RecoveryStageStatus::Recovered);
    assert_eq!(item_fb.sftp_cwd_fallback_count, 1);
    let reconnected = item_fb
        .sftp_reconnected
        .iter()
        .find(|r| r.sftp_id == original_sftp_id)
        .expect("reconnected sftp result");
    assert!(reconnected.cwd_fallback);
    assert_ne!(reconnected.cwd, work_dir_str);
    assert_eq!(
        sftp.get_session_cwd(&original_sftp_id).as_deref(),
        Some(reconnected.cwd.as_str())
    );

    pf.stop_all().await;
    sftp.close_all();
    sessions.close_all();
}

// =========================================================================
// V3-T1 (Part 3): Sleep Gating, Non-Interactive Auth Storm Prevention, and
//                 Closed / auto_reconnect=false Exclusion
// =========================================================================

#[tokio::test]
async fn v3_t1_non_interactive_auth_guard_sleep_gating_and_closed_exclusion() {
    let tmp = TempDirGuard::new("authguard");
    let (_, pub_key) = generate_client_key(&tmp.0);
    // Spawn sshd that ONLY accepts password auth (rejects pubkey), so recovery requires interactive prompt!
    let sshd_pw = OpenSshdInstance::spawn(&tmp.0, "sshd-pw", &pub_key, true);

    let paths = FlipPaths::from_data_dir(tmp.0.join("data"));
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    // Host A: requires interactive password, auto_reconnect = true
    let host_auth = store
        .save_host(&HostInput {
            label: "pw-only-prod".into(),
            address: "127.0.0.1".into(),
            port: sshd_pw.port,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                identities_only: Some(true),
                auto_reconnect: Some(true),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();

    // Host B: auto_reconnect = false (failed) -> must NOT be auto-recovered on wake!
    let host_no_reconn = store
        .save_host(&HostInput {
            label: "no-auto-reconn".into(),
            address: "127.0.0.1".into(),
            port: sshd_pw.port,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                identities_only: Some(true),
                auto_reconnect: Some(false),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();

    let sessions = Arc::new(SessionManager::new());
    let prompt_counter = Arc::new(AtomicUsize::new(0));
    let count_prompts = Arc::new(AtomicBool::new(false));
    {
        let mut rx = sessions.subscribe_prompts();
        let m = Arc::clone(&sessions);
        let cnt = Arc::clone(&prompt_counter);
        let active = Arc::clone(&count_prompts);
        tokio::spawn(async move {
            while let Ok(req) = rx.recv().await {
                if active.load(Ordering::Acquire) {
                    cnt.fetch_add(1, Ordering::AcqRel);
                }
                let resp = match req.kind {
                    AuthPromptKind::Fingerprint { .. } => AuthPromptResponse::HostKeyDecision {
                        accept: true,
                        replace_existing: false,
                    },
                    _ => AuthPromptResponse::Cancel,
                };
                let _ = m.respond_auth_prompt(&req.request_id, resp);
            }
        });
    }

    // Create initial sessions and let them land in Failed (cancelled password prompt) so host key is trusted
    let s_auth = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_auth.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .unwrap();
    let s_no_reconn = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_no_reconn.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .unwrap();
    let s_closed = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_auth.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .unwrap();

    wait_for_session_state(
        &sessions,
        &s_auth.session_id,
        SessionState::Failed,
        Duration::from_secs(10),
    )
    .await;
    wait_for_session_state(
        &sessions,
        &s_no_reconn.session_id,
        SessionState::Failed,
        Duration::from_secs(10),
    )
    .await;
    sessions.close_session(&s_closed.session_id).unwrap();

    let sftp = Arc::new(SftpManager::new());
    let pf = Arc::new(PortForwardManager::new());
    let orchestrator = Arc::new(RecoveryOrchestrator::new(
        Arc::clone(&store),
        Arc::clone(&sessions),
        Arc::clone(&sftp),
        Arc::clone(&pf),
    ));
    orchestrator.set_probe_timeout(Duration::from_millis(300));
    orchestrator.set_debounce_window(Duration::from_millis(10));

    // Begin counting interactive prompts during automatic recovery -> MUST stay 0!
    count_prompts.store(true, Ordering::Release);

    // 1. Sleep gating: while macOS is sleeping, BOTH NetworkOnline and delayed SystemWake are ignored
    orchestrator.on_system_will_sleep();
    assert!(orchestrator.is_sleeping());
    let ev_sleep = orchestrator
        .run_recovery(RecoveryTrigger::NetworkOnline, None)
        .await;
    assert_eq!(ev_sleep.total_hosts, 0);
    let ev_sleep_wake = orchestrator
        .run_recovery(RecoveryTrigger::SystemWake, None)
        .await;
    assert_eq!(ev_sleep_wake.total_hosts, 0);
    assert_eq!(orchestrator.runs_executed_count(), 0);

    // 2. Wake recovery: triggers non-interactive recovery & increments wake_epoch
    let ep1 = orchestrator.on_system_did_wake();
    assert!(ep1 > 0);
    assert!(!orchestrator.is_sleeping());
    let ev_wake = orchestrator
        .run_recovery(RecoveryTrigger::SystemWake, None)
        .await;

    // Must NOT include host_no_reconn (auto_reconnect=false) or s_closed (Closed)
    assert_eq!(ev_wake.total_hosts, 1);
    assert_eq!(ev_wake.needs_manual_auth_count, 1);
    let item = &ev_wake.hosts[0];
    assert_eq!(item.group_key, host_auth.id);
    assert_eq!(item.ssh_session_ids, vec![s_auth.session_id.clone()]);
    assert_eq!(item.ssh_status, RecoveryStageStatus::NeedsManualAuth);
    assert_eq!(item.overall, RecoveryStageStatus::NeedsManualAuth);

    // Zero auth prompt modals emitted during automatic wake recovery!
    assert_eq!(
        prompt_counter.load(Ordering::Acquire),
        0,
        "automatic recovery must NEVER pop interactive auth modals"
    );

    // Closed session was removed and never recreated/recovered
    assert!(sessions.get_session(&s_closed.session_id).is_err());

    sessions.close_all();
}
