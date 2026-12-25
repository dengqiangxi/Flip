use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use flip_core::cluster::exec::run_pty_marker_command;
use flip_core::cluster::health::{
    ClusterHealthRequest, ClusterHealthStatus, collect_cluster_health,
};
use flip_core::cluster::patch::{
    ClusterPatchHostStatus, ClusterPatchManager, ClusterPatchSpec, ExecutePreparedPatchRequest,
    MAX_PREPARED_PATCHES, PendingVerifyOutcome, PrepareClusterPatchRequest,
    open_or_reuse_non_private_host_sftp,
};
use flip_core::cluster::runner::{ClusterManager, ClusterRunRequest};
use flip_core::cluster::{
    ClusterActor, ClusterChannelUsed, ClusterExecMode, ClusterHostStatus, ClusterOperationKind,
    ClusterStrategy, FrozenTargetSet,
};
use flip_core::keychain::InMemoryKeychain;
use flip_core::mcp::TextPatchHunk;
use flip_core::paths::FlipPaths;
use flip_core::pty::LocalPtyOptions;
use flip_core::session::{SessionInputActor, SessionManager, SessionState};
use flip_core::sftp::SftpManager;
use flip_core::ssh::types::SshConnectRequest;
use flip_core::store::entities::{HostEnvironment, HostInput, HostProtectionMode, SshConfigData};
use flip_core::store::{Store, new_uuid_v7};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, Status,
    StatusCode, Version,
};
use russh_sftp::server::Handler as SftpServerHandler;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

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
enum M6ServerMode {
    /// Disconnects immediately upon receiving exec_request BEFORE sending ChannelMsg::Success!
    DropBeforeSuccess,
    /// Normal exec returning "SAME_OUT\n" after a configurable delay_ms.
    ExecStaticDelay { delay_ms: u64 },
    /// Rejects exec with Failure; PTY starts with OSC-133 idle prompt, supports alt-screen enter/exit
    /// and marker replies returning "SAME_OUT".
    RejectExecAltScreenShell,
}

#[derive(Clone)]
struct M6SshServer {
    mode: M6ServerMode,
    exec_count: Arc<AtomicUsize>,
    pty_rx: Arc<Mutex<Vec<u8>>>,
}

struct M6SshHandler {
    mode: M6ServerMode,
    exec_count: Arc<AtomicUsize>,
    pty_rx: Arc<Mutex<Vec<u8>>>,
    line_buf: Vec<u8>,
}

impl server::Server for M6SshServer {
    type Handler = M6SshHandler;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self::Handler {
        M6SshHandler {
            mode: self.mode,
            exec_count: Arc::clone(&self.exec_count),
            pty_rx: Arc::clone(&self.pty_rx),
            line_buf: Vec::new(),
        }
    }
}

impl server::Handler for M6SshHandler {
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
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.mode {
            M6ServerMode::DropBeforeSuccess => {
                self.exec_count.fetch_add(1, Ordering::SeqCst);
                // Abrupt disconnect AFTER exec submitted, BEFORE sending Success or Failure!
                return Err(russh::Error::Disconnect);
            }
            M6ServerMode::ExecStaticDelay { delay_ms } => {
                self.exec_count.fetch_add(1, Ordering::SeqCst);
                let _ = session.channel_success(channel);
                let handle = session.handle();
                tokio::spawn(async move {
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let _ = handle.data(channel, b"SAME_OUT\n".to_vec()).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.eof(channel).await;
                    let _ = handle.close(channel).await;
                });
            }
            M6ServerMode::RejectExecAltScreenShell => {
                let _ = session.channel_failure(channel);
                let _ = session.close(channel);
            }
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
        if matches!(self.mode, M6ServerMode::RejectExecAltScreenShell) {
            let _ = session.data(channel, b"\x1b]133;A\x07$ \x1b]133;B\x07".to_vec());
        } else {
            let _ = session.data(channel, b"$ ".to_vec());
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty_rx.lock().unwrap().extend_from_slice(data);
        if matches!(self.mode, M6ServerMode::RejectExecAltScreenShell) {
            self.line_buf.extend_from_slice(data);
            let line = String::from_utf8_lossy(&self.line_buf).to_string();
            if line.contains('\r') || line.contains('\n') {
                if line.contains("ENTER_ALT") {
                    let _ = session.data(channel, b"\x1b[?1049hVIM_OPEN".to_vec());
                } else if line.contains("EXIT_ALT") {
                    let _ = session.data(
                        channel,
                        b"\x1b[?1049l\x1b]133;D;0\x07\x1b]133;A\x07$ \x1b]133;B\x07".to_vec(),
                    );
                } else if let Some(id_start) = line.find("' '") {
                    let rest = &line[id_start + 3..];
                    if let Some(id_end) = rest.find('\'') {
                        let mid = &rest[..id_end];
                        let reply = format!(
                            "\r\n__FS_{mid}__\r\nSAME_OUT\r\n__FE_{mid}__:0\r\n\x1b]133;A\x07$ \x1b]133;B\x07"
                        );
                        let _ = session.data(channel, reply.into_bytes());
                    }
                }
                self.line_buf.clear();
            }
        }
        Ok(())
    }
}

async fn start_m6_ssh(
    dir: &Path,
    tag: &str,
    mode: M6ServerMode,
) -> (u16, Arc<AtomicUsize>, Arc<Mutex<Vec<u8>>>) {
    let key_path = dir.join(format!("m6_{tag}_ed25519"));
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

    let exec_count = Arc::new(AtomicUsize::new(0));
    let pty_rx = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_exec = Arc::clone(&exec_count);
    let srv_pty = Arc::clone(&pty_rx);
    tokio::spawn(async move {
        let mut srv = M6SshServer {
            mode,
            exec_count: srv_exec,
            pty_rx: srv_pty,
        };
        let _ = srv.run_on_socket(config, &listener).await;
    });
    (port, exec_count, pty_rx)
}

fn save_host(store: &Store, label: &str, port: u16) -> flip_core::store::entities::HostRecord {
    store
        .save_host(&HostInput {
            label: label.into(),
            address: "127.0.0.1".into(),
            port,
            environment: Some(HostEnvironment::Dev),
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

async fn open_ssh_running(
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
            && sessions.get_ssh_handle(&sid).is_some()
        {
            return sid;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("SSH session {sid} did not become running");
}

#[tokio::test]
async fn v4_m6_drop_before_success_alt_screen_guard_mixed_channels_deadline_and_progress_isolation()
{
    let dir = TempDirGuard::new("v4m6-matrix");
    let paths = FlipPaths::from_data_dir(dir.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let sessions = Arc::new(SessionManager::new());
    sessions
        .configure_shell_integration(Arc::clone(&store), &paths.data_dir)
        .unwrap();
    let cluster = Arc::new(ClusterManager::new());

    // 1. Disconnect AFTER exec submission BEFORE ChannelMsg::Success -> OutcomeUnknown, ZERO retries!
    let (p_drop, drop_execs, _) =
        start_m6_ssh(&dir.0, "drop", M6ServerMode::DropBeforeSuccess).await;
    let h_drop = save_host(&store, "drop-before-success", p_drop);
    let out_drop = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::new(FrozenTargetSet::from_hosts(&store, &[h_drop]).unwrap()),
            ClusterRunRequest {
                task_id: None,
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "apply-mutation".into(),
                exec_mode: ClusterExecMode::Auto,
                allow_pty_fallback: true,
                on_demand_connect: true,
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
        out_drop.report.results[0].status,
        ClusterHostStatus::OutcomeUnknown
    );
    assert_eq!(drop_execs.load(Ordering::SeqCst), 1);

    // 2. End-to-end Alternate Screen guard on Auto PTY fallback + recovery after exiting alt screen
    let (p_alt, _, alt_pty_rx) =
        start_m6_ssh(&dir.0, "alt", M6ServerMode::RejectExecAltScreenShell).await;
    let h_alt = save_host(&store, "alt-node", p_alt);
    let alt_sid = open_ssh_running(&sessions, &store, &h_alt.id).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(sessions.is_pty_idle_for_auto_fallback(&alt_sid));

    // Enter alternate screen (simulates vim/top/less open in terminal)
    sessions
        .send_input_with_actor(
            &alt_sid,
            b"ENTER_ALT\r".to_vec(),
            SessionInputActor::HumanGui,
        )
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        !sessions.is_pty_idle_for_auto_fallback(&alt_sid),
        "alt-screen session MUST NOT be eligible for auto PTY fallback"
    );
    let pty_len_before = alt_pty_rx.lock().unwrap().len();
    let frozen_alt =
        Arc::new(FrozenTargetSet::from_hosts(&store, std::slice::from_ref(&h_alt)).unwrap());
    let out_alt_blocked = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&frozen_alt),
            ClusterRunRequest {
                task_id: None,
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "echo no-vim-inject".into(),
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
        out_alt_blocked.report.results[0].status,
        ClusterHostStatus::ExecRejectedBeforeSend
    );
    assert_eq!(
        alt_pty_rx.lock().unwrap().len(),
        pty_len_before,
        "alt-screen PTY MUST receive 0 injected bytes"
    );

    // Exit alt screen -> returns to idle OSC-133 prompt!
    sessions
        .send_input_with_actor(
            &alt_sid,
            b"EXIT_ALT\r".to_vec(),
            SessionInputActor::HumanGui,
        )
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(sessions.is_pty_idle_for_auto_fallback(&alt_sid));

    // 3. Mixed Exec + Pty in same batch -> output groups preserve channel semantics separately
    let (p_exec, _, _) = start_m6_ssh(
        &dir.0,
        "exec",
        M6ServerMode::ExecStaticDelay { delay_ms: 0 },
    )
    .await;
    let h_exec = save_host(&store, "exec-node", p_exec);
    let frozen_mix =
        Arc::new(FrozenTargetSet::from_hosts(&store, &[h_exec.clone(), h_alt.clone()]).unwrap());
    let out_mix = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            frozen_mix,
            ClusterRunRequest {
                task_id: None,
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "echo SAME_OUT".into(),
                exec_mode: ClusterExecMode::Auto,
                allow_pty_fallback: true,
                on_demand_connect: true,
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
    assert_eq!(out_mix.report.summary.succeeded, 2);
    assert_eq!(
        out_mix.report.results[0].channel_used,
        ClusterChannelUsed::Exec
    );
    assert_eq!(
        out_mix.report.results[1].channel_used,
        ClusterChannelUsed::Pty
    );
    // Distinct channels MUST NOT silently merge into a single group without channel metadata!
    assert_eq!(out_mix.output_groups.len(), 2);
    assert!(
        out_mix
            .output_groups
            .iter()
            .any(|g| g.channel_used == ClusterChannelUsed::Exec)
    );
    assert!(
        out_mix
            .output_groups
            .iter()
            .any(|g| g.channel_used == ClusterChannelUsed::Pty)
    );

    // 4. Total deadline budget + monotonic progress events + window-scoped live snapshot
    let (p_slow, slow_execs, _) = start_m6_ssh(
        &dir.0,
        "slow",
        M6ServerMode::ExecStaticDelay { delay_ms: 250 },
    )
    .await;
    let h_s1 = save_host(&store, "slow-1", p_slow);
    let h_s2 = save_host(&store, "slow-2", p_slow);
    let h_s3 = save_host(&store, "slow-3", p_slow);

    let mut prog_rx = cluster.subscribe_progress();
    let cluster_snap = Arc::clone(&cluster);
    let task_id_dl = "m6-deadline-task".to_string();
    let tid_c = task_id_dl.clone();
    let snap_checker = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let own = cluster_snap.get_task_snapshot("win-A", &tid_c);
        let foreign = cluster_snap.get_task_snapshot("win-B", &tid_c);
        (own, foreign)
    });

    let out_dl = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::new(FrozenTargetSet::from_hosts(&store, &[h_s1, h_s2, h_s3]).unwrap()),
            ClusterRunRequest {
                task_id: Some(task_id_dl.clone()),
                owner_window: "win-A".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "win-A".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "echo slow".into(),
                exec_mode: ClusterExecMode::ExecOnly,
                allow_pty_fallback: false,
                on_demand_connect: true,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Serial,
                fail_fast: false,
                max_concurrency: 1,
                per_host_timeout: Duration::from_secs(3),
                // Total budget allows host 0 (~250ms) to finish, then stops before host 1 & 2!
                total_deadline: Some(Instant::now() + Duration::from_millis(340)),
                max_bytes_per_host: 8192,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    let (own_snap, foreign_snap) = snap_checker.await.unwrap();
    assert!(
        own_snap.is_some(),
        "owning window should read live task snapshot"
    );
    assert!(
        foreign_snap.is_none(),
        "other window MUST NOT read win-A snapshot"
    );

    assert_eq!(
        out_dl.report.results[0].status,
        ClusterHostStatus::Succeeded
    );
    assert!(
        matches!(
            out_dl.report.results[1].status,
            ClusterHostStatus::TimedOut | ClusterHostStatus::CancelledBeforeStart
        ),
        "host 1 should either time out against clamped budget or cancel before start, got {:?}",
        out_dl.report.results[1].status
    );
    assert_eq!(
        out_dl.report.results[2].status,
        ClusterHostStatus::CancelledBeforeStart
    );
    assert!(
        slow_execs.load(Ordering::SeqCst) <= 2,
        "host 2 MUST NOT execute after total_deadline expires"
    );

    // Verify monotonic `seq` and strict `owner_window == "win-A"` on progress events for this task
    let mut prev_seq = 0u64;
    let mut seen_events = 0usize;
    while let Ok(ev) = prog_rx.try_recv() {
        if ev.task_id == task_id_dl {
            assert_eq!(ev.owner_window, "win-A");
            assert!(ev.seq > prev_seq, "progress seq must be strictly monotonic");
            prev_seq = ev.seq;
            seen_events += 1;
        }
    }
    assert!(
        seen_events >= 3,
        "expected progress events for all 3 targets, got {seen_events}"
    );

    // 5. Private-session cluster task MUST NOT enter ClusterHistoryStore
    let priv_local = sessions
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            private_mode: true,
            ..Default::default()
        })
        .unwrap();
    let hist_before = cluster.history().list_for_window("win-priv").len();
    let frozen_priv = Arc::new(
        FrozenTargetSet::from_sessions(&store, &sessions, &[priv_local.session_id]).unwrap(),
    );
    assert!(frozen_priv.private_task);
    let out_priv = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            frozen_priv,
            ClusterRunRequest {
                task_id: Some("m6-priv-task".into()),
                owner_window: "win-priv".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "win-priv".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "echo secret".into(),
                exec_mode: ClusterExecMode::InteractivePty,
                allow_pty_fallback: false,
                on_demand_connect: false,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                max_concurrency: 2,
                per_host_timeout: Duration::from_secs(3),
                total_deadline: None,
                max_bytes_per_host: 8192,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    assert!(out_priv.report.private_task);
    assert_eq!(
        cluster.history().list_for_window("win-priv").len(),
        hist_before,
        "private cluster task MUST NEVER enter history"
    );

    sessions.close_all();
}

// =========================================================================
// Minimal Mock SFTP for PendingVerifyRecord `VerifiedUnchanged` & `DivergedExternal`
// =========================================================================

#[derive(Default)]
struct SimpleMockFs {
    files: BTreeMap<String, Vec<u8>>,
    drop_before_apply_rename: bool,
}

struct SimpleSftpHandler {
    fs: Arc<Mutex<SimpleMockFs>>,
    next_id: u64,
    handles: HashMap<SftpHandle, (String, bool)>,
    kill_tx: Option<oneshot::Sender<()>>,
}

fn ok_st(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en".into(),
    }
}

impl SftpServerHandler for SimpleSftpHandler {
    type Error = StatusCode;
    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }
    async fn init(
        &mut self,
        version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        let mut exts = HashMap::new();
        exts.insert("posix-rename@openssh.com".into(), "1".into());
        Ok(Version {
            version: version.min(3),
            extensions: exts,
        })
    }
    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let st = self.fs.lock().unwrap();
        if let Some(d) = st.files.get(&path) {
            return Ok(Attrs {
                id,
                attrs: FileAttributes {
                    size: Some(d.len() as u64),
                    uid: Some(1000),
                    gid: Some(1000),
                    permissions: Some(0o100640),
                    mtime: Some(1_700_000_001),
                    ..Default::default()
                },
            });
        }
        if path == "/" || path == "/etc" {
            return Ok(Attrs {
                id,
                attrs: FileAttributes {
                    size: Some(4096),
                    uid: Some(1000),
                    gid: Some(1000),
                    permissions: Some(0o040755),
                    mtime: Some(1_700_000_001),
                    ..Default::default()
                },
            });
        }
        Err(StatusCode::NoSuchFile)
    }
    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }
    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let (path, _) = self
            .handles
            .get(&handle)
            .cloned()
            .ok_or(StatusCode::Failure)?;
        self.stat(id, path).await
    }
    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        Ok(Name {
            id,
            files: vec![File::dummy(path)],
        })
    }
    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let is_write = pflags.contains(OpenFlags::WRITE) || pflags.contains(OpenFlags::CREATE);
        {
            let mut st = self.fs.lock().unwrap();
            if is_write {
                if pflags.contains(OpenFlags::EXCLUDE) && st.files.contains_key(&filename) {
                    return Err(StatusCode::Failure);
                }
                st.files.insert(filename.clone(), Vec::new());
            } else if !st.files.contains_key(&filename) {
                return Err(StatusCode::NoSuchFile);
            }
        }
        self.next_id += 1;
        let h = SftpHandle::from(format!("h{}", self.next_id));
        self.handles.insert(h.clone(), (filename, is_write));
        Ok(Handle { id, handle: h })
    }
    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let (path, _) = self
            .handles
            .get(&handle)
            .cloned()
            .ok_or(StatusCode::Failure)?;
        let st = self.fs.lock().unwrap();
        let data = st.files.get(&path).ok_or(StatusCode::NoSuchFile)?;
        let start = offset as usize;
        if start >= data.len() {
            return Err(StatusCode::Eof);
        }
        let end = (start + len as usize).min(data.len());
        Ok(Data {
            id,
            data: data[start..end].to_vec(),
        })
    }
    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let (path, _) = self
            .handles
            .get(&handle)
            .cloned()
            .ok_or(StatusCode::Failure)?;
        let mut st = self.fs.lock().unwrap();
        let buf = st.files.get_mut(&path).ok_or(StatusCode::NoSuchFile)?;
        let start = offset as usize;
        if buf.len() < start + data.len() {
            buf.resize(start + data.len(), 0);
        }
        buf[start..start + data.len()].copy_from_slice(&data);
        Ok(ok_st(id))
    }
    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.handles.remove(&handle);
        Ok(ok_st(id))
    }
    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        let _ = self.fs.lock().unwrap().files.remove(&filename);
        Ok(ok_st(id))
    }
    async fn setstat(
        &mut self,
        id: u32,
        _path: String,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Ok(ok_st(id))
    }
    async fn extended(
        &mut self,
        id: u32,
        request: String,
        _data: Vec<u8>,
    ) -> Result<Packet, Self::Error> {
        if request == "posix-rename@openssh.com" {
            let should_drop = {
                let mut st = self.fs.lock().unwrap();
                let d = st.drop_before_apply_rename;
                st.drop_before_apply_rename = false;
                d
            };
            if should_drop {
                // Drop WITHOUT applying rename!
                if let Some(tx) = self.kill_tx.take() {
                    let _ = tx.send(());
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
                return Err(StatusCode::ConnectionLost);
            }
            return Ok(Packet::Status(ok_st(id)));
        }
        Err(StatusCode::OpUnsupported)
    }
}

async fn spawn_simple_sftp(
    mgr: &SftpManager,
    store: Arc<Store>,
    host_id: &str,
    fs: Arc<Mutex<SimpleMockFs>>,
) -> String {
    let (client_io, server_io) = tokio::io::duplex(128 * 1024);
    let (kill_tx, kill_rx) = oneshot::channel();
    let handler = SimpleSftpHandler {
        fs,
        next_id: 0,
        handles: HashMap::new(),
        kill_tx: Some(kill_tx),
    };
    tokio::spawn(async move {
        let inner = tokio::spawn(async move {
            russh_sftp::server::run(server_io, handler).await;
            std::future::pending::<()>().await;
        });
        let _ = kill_rx.await;
        inner.abort();
    });
    let sess = SftpSession::new(client_io).await.unwrap();
    sess.set_timeout(2);
    mgr.register_sftp_session(
        sess,
        Some(store),
        Some(host_id.to_string()),
        "m6".into(),
        "/etc".into(),
    )
    .sftp_id
}

#[tokio::test]
async fn v4_m6_pending_verify_distinguishes_unchanged_and_external_divergence() {
    let dir = TempDirGuard::new("v4m6-pv");
    let paths = FlipPaths::from_data_dir(dir.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let sessions = Arc::new(SessionManager::new());
    let sftp = Arc::new(SftpManager::new());
    let write_locks = Arc::new(Mutex::new(HashMap::new()));
    let patches = ClusterPatchManager::default();
    let actor = ClusterActor::HumanGui {
        owner_window: "main".into(),
    };

    let host = save_host(&store, "pv-node", 22);
    let fs = Arc::new(Mutex::new(SimpleMockFs::default()));
    fs.lock()
        .unwrap()
        .files
        .insert("/etc/cfg.ini".into(), b"k=old\n".to_vec());
    let s1 = spawn_simple_sftp(&sftp, Arc::clone(&store), &host.id, Arc::clone(&fs)).await;

    let prep = patches
        .prepare_cluster_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            Arc::new(FrozenTargetSet::from_hosts(&store, std::slice::from_ref(&host)).unwrap()),
            PrepareClusterPatchRequest {
                owner_window: "main".into(),
                actor: actor.clone(),
                remote_path: "/etc/cfg.ini".into(),
                patch_spec: ClusterPatchSpec::Hunks {
                    hunks: vec![TextPatchHunk {
                        old_text: "k=old".into(),
                        new_text: "k=new".into(),
                        replace_all: false,
                    }],
                },
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                backup: false,
                abort_on_precheck_fail: true,
                verify_command: None,
                verify_exec_mode: ClusterExecMode::ExecOnly,
                verify_timeout_secs: 5,
                rollback_on_verify_fail: true,
                rollback_on_verify_timeout: false,
                display_names: HashMap::new(),
                keep_new_sftp_open: false,
                accept_new_host_keys: false,
            },
        )
        .await
        .expect("prepare");

    // Drop connection BEFORE server applies rename
    fs.lock().unwrap().drop_before_apply_rename = true;
    let rep = patches
        .execute_prepared_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            write_locks,
            ExecutePreparedPatchRequest {
                patch_id: prep.patch_id,
                owner_window: "main".into(),
                actor,
                expected_remote_path: None,
                expected_target_set_hash: None,
                allow_without_full_rollback: false,
                task_auth: None,
                total_deadline: None,
            },
        )
        .await
        .expect("execute");
    assert_eq!(
        rep.results[0].status,
        ClusterPatchHostStatus::ReplaceOutcomeUnknown
    );
    let vid = rep.pending_verify_ids[0].clone();

    // Reconnect -> re-verify sees original bytes -> VerifiedUnchanged!
    let _ = sftp.close_sftp_session(&s1);
    let _s2 = spawn_simple_sftp(&sftp, Arc::clone(&store), &host.id, Arc::clone(&fs)).await;
    let check1 = patches
        .verify_unknown_patch_target(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            &vid,
            "main",
        )
        .await
        .expect("check1");
    assert!(matches!(
        check1.last_check,
        Some(PendingVerifyOutcome::VerifiedUnchanged { .. })
    ));

    // Third party writes completely different content -> DivergedExternal!
    fs.lock()
        .unwrap()
        .files
        .insert("/etc/cfg.ini".into(), b"k=third_party\n".to_vec());
    let check2 = patches
        .verify_unknown_patch_target(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            &vid,
            "main",
        )
        .await
        .expect("check2");
    assert!(matches!(
        check2.last_check,
        Some(PendingVerifyOutcome::DivergedExternal { .. })
    ));
}

// =========================================================================
// CR Regression Tests: Private SFTP Isolation, Blackhole Dial Cancel/Timeout,
// Patch Total-Deadline + Prepared Cap, and PTY Lock Wait Cancel/Timeout
// =========================================================================

fn make_store(dir: &TempDirGuard) -> Arc<Store> {
    Arc::new(
        Store::open(
            &FlipPaths::from_data_dir(dir.0.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn cr_private_sftp_session_is_never_reused_by_cluster_patch() {
    let dir = TempDirGuard::new("cr-priv-sftp");
    let store = make_store(&dir);
    let sessions = Arc::new(SessionManager::new());
    let sftp = Arc::new(SftpManager::new());

    let host = store
        .save_host(&HostInput {
            label: "priv-sftp-host".into(),
            address: "127.0.0.1".into(),
            port: 1, // unreachable if dial attempted
            environment: Some(HostEnvironment::Dev),
            ..Default::default()
        })
        .unwrap();

    let fs = Arc::new(Mutex::new(SimpleMockFs {
        files: BTreeMap::from([("/etc/a.conf".into(), b"v=1\n".to_vec())]),
        drop_before_apply_rename: false,
    }));

    // 1. Register an SFTP session marked `private_mode = true`
    let priv_sftp_id =
        spawn_simple_sftp(&sftp, Arc::clone(&store), &host.id, Arc::clone(&fs)).await;
    sftp.set_session_private_mode(&priv_sftp_id, true).unwrap();

    // `find_non_private_sftp_session_for_host` MUST exclude the private session
    assert_eq!(sftp.find_non_private_sftp_session_for_host(&host.id), None);

    // `open_or_reuse_non_private_host_sftp` MUST NOT return `priv_sftp_id`
    let err = open_or_reuse_non_private_host_sftp(
        Arc::clone(&store),
        Arc::clone(&sessions),
        Arc::clone(&sftp),
        &host.id,
    )
    .await
    .expect_err("must not reuse private SFTP session (and port 1 dial must fail)");
    assert!(!err.contains(&priv_sftp_id));

    // 2. Register a second NON-PRIVATE SFTP session -> MUST reuse ONLY the non-private one!
    let pub_sftp_id = spawn_simple_sftp(&sftp, Arc::clone(&store), &host.id, Arc::clone(&fs)).await;
    assert_eq!(
        sftp.find_non_private_sftp_session_for_host(&host.id)
            .as_deref(),
        Some(pub_sftp_id.as_str())
    );
    let (chosen, created_new) = open_or_reuse_non_private_host_sftp(
        Arc::clone(&store),
        Arc::clone(&sessions),
        Arc::clone(&sftp),
        &host.id,
    )
    .await
    .expect("should reuse non-private SFTP");
    assert_eq!(chosen, pub_sftp_id);
    assert!(!created_new);
}

#[tokio::test]
async fn cr_on_demand_ssh_dial_respects_per_host_timeout_and_cancel_without_hanging() {
    let dir = TempDirGuard::new("cr-blackhole");
    let store = make_store(&dir);
    let sessions = Arc::new(SessionManager::new());

    // Blackhole TCP listener: accepts connections and NEVER sends an SSH banner (simulates hung dial)
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let blackhole_port = listener.local_addr().unwrap().port();
    let _blackhole = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            held.push(sock);
        }
    });

    let host = store
        .save_host(&HostInput {
            label: "blackhole-01".into(),
            address: "127.0.0.1".into(),
            port: blackhole_port,
            environment: Some(HostEnvironment::Dev),
            ssh_config: SshConfigData {
                username: Some("ops".into()),
                strict_host_key_checking: Some(false),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    let frozen = Arc::new(FrozenTargetSet::from_hosts(&store, &[host]).unwrap());
    let mgr = Arc::new(ClusterManager::new());

    // 1. Runner on-demand dial MUST honor per_host_timeout (250ms) and return ConnectFailed promptly
    let t0 = Instant::now();
    let out1 = mgr
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&frozen),
            ClusterRunRequest {
                task_id: None,
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "uname".into(),
                exec_mode: ClusterExecMode::ExecOnly,
                allow_pty_fallback: false,
                on_demand_connect: true,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                max_concurrency: 4,
                per_host_timeout: Duration::from_millis(250),
                total_deadline: None,
                max_bytes_per_host: 4096,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "blackhole dial ignored per_host_timeout: {:?}",
        t0.elapsed()
    );
    assert_eq!(
        out1.report.results[0].status,
        ClusterHostStatus::ConnectFailed
    );

    // 2. Runner on-demand dial with 30s timeout MUST abort immediately when task is cancelled
    let t1 = Instant::now();
    let tid = format!("cr-cancel-dial-{}", new_uuid_v7());
    let mgr_c = Arc::clone(&mgr);
    let tid_c = tid.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(mgr_c.cancel_task("main", &tid_c));
    });
    let out2 = mgr
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&frozen),
            ClusterRunRequest {
                task_id: Some(tid),
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "uname".into(),
                exec_mode: ClusterExecMode::ExecOnly,
                allow_pty_fallback: false,
                on_demand_connect: true,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                max_concurrency: 4,
                per_host_timeout: Duration::from_secs(30),
                total_deadline: None,
                max_bytes_per_host: 4096,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    assert!(
        t1.elapsed() < Duration::from_secs(3),
        "blackhole dial ignored cancel_task: {:?}",
        t1.elapsed()
    );
    assert_eq!(
        out2.report.results[0].status,
        ClusterHostStatus::CancelledBeforeStart
    );

    // 3. Health probe on-demand dial MUST honor per_host_timeout (250ms) promptly
    let t2 = Instant::now();
    let hrep = collect_cluster_health(
        Arc::clone(&store),
        Arc::clone(&sessions),
        Arc::clone(&frozen),
        ClusterHealthRequest {
            on_demand_connect: true,
            accept_new_host_keys: false,
            per_host_timeout: Duration::from_millis(250),
            ..Default::default()
        },
    )
    .await;
    assert!(
        t2.elapsed() < Duration::from_secs(3),
        "health blackhole dial ignored per_host_timeout: {:?}",
        t2.elapsed()
    );
    assert_eq!(hrep.rows[0].status, ClusterHealthStatus::Failed);
}

#[tokio::test]
async fn cr_patch_execute_enforces_total_deadline_and_caps_prepared_cache() {
    let dir = TempDirGuard::new("cr-patch-cap");
    let store = make_store(&dir);
    let sessions = Arc::new(SessionManager::new());
    let sftp = Arc::new(SftpManager::new());
    let patches = ClusterPatchManager::default();

    let host = store
        .save_host(&HostInput {
            label: "cap-host-01".into(),
            address: "127.0.0.1".into(),
            port: 22,
            environment: Some(HostEnvironment::Dev),
            ..Default::default()
        })
        .unwrap();
    let fs = Arc::new(Mutex::new(SimpleMockFs {
        files: BTreeMap::from([("/etc/app.conf".into(), b"mode=old\n".to_vec())]),
        drop_before_apply_rename: false,
    }));
    let _sftp_id = spawn_simple_sftp(&sftp, Arc::clone(&store), &host.id, Arc::clone(&fs)).await;
    let frozen = Arc::new(FrozenTargetSet::from_hosts(&store, &[host]).unwrap());
    let actor = ClusterActor::HumanGui {
        owner_window: "main".into(),
    };

    // 1. Prepare MAX_PREPARED_PATCHES + 2 patches -> oldest MUST be evicted so memory stays bounded
    let mut patch_ids = Vec::new();
    for _ in 0..(MAX_PREPARED_PATCHES + 2) {
        let p = patches
            .prepare_cluster_patch(
                Arc::clone(&store),
                Arc::clone(&sessions),
                Arc::clone(&sftp),
                Arc::clone(&frozen),
                PrepareClusterPatchRequest {
                    owner_window: "main".into(),
                    actor: actor.clone(),
                    remote_path: "/etc/app.conf".into(),
                    patch_spec: ClusterPatchSpec::Hunks {
                        hunks: vec![TextPatchHunk {
                            old_text: "mode=old".into(),
                            new_text: "mode=new".into(),
                            replace_all: false,
                        }],
                    },
                    strategy: ClusterStrategy::Serial,
                    fail_fast: true,
                    backup: false,
                    abort_on_precheck_fail: true,
                    verify_command: None,
                    verify_exec_mode: ClusterExecMode::ExecOnly,
                    verify_timeout_secs: 10,
                    rollback_on_verify_fail: true,
                    rollback_on_verify_timeout: false,
                    display_names: HashMap::new(),
                    keep_new_sftp_open: false,
                    accept_new_host_keys: false,
                },
            )
            .await
            .expect("prepare");
        patch_ids.push(p.patch_id);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    // Oldest prepared patch (index 0) MUST have been evicted!
    assert!(
        !patches.discard_prepared_patch("main", &patch_ids[0], &sftp),
        "oldest prepared patch must be evicted once MAX_PREPARED_PATCHES is exceeded"
    );

    // 2. Execute latest prepared patch with an already-expired `total_deadline` -> MUST skip host & NOT write file!
    let latest_id = patch_ids.pop().unwrap();
    let rep = patches
        .execute_prepared_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            Arc::new(Mutex::new(HashMap::new())),
            ExecutePreparedPatchRequest {
                patch_id: latest_id,
                owner_window: "main".into(),
                actor,
                expected_remote_path: Some("/etc/app.conf".into()),
                expected_target_set_hash: None,
                allow_without_full_rollback: false,
                task_auth: None,
                total_deadline: Some(Instant::now() - Duration::from_secs(1)),
            },
        )
        .await
        .expect("execute");
    assert_eq!(rep.succeeded, 0);
    assert_eq!(rep.skipped, 1);
    assert_eq!(
        rep.skipped_hosts[0].status,
        ClusterPatchHostStatus::SkippedByFailFast
    );
    assert_eq!(
        fs.lock().unwrap().files.get("/etc/app.conf").unwrap(),
        b"mode=old\n",
        "expired total_deadline must prevent writing to remote file"
    );
}

#[tokio::test]
async fn cr_pty_lock_wait_honors_cancel_and_timeout_immediately() {
    let dir = TempDirGuard::new("cr-pty-lock");
    let store = make_store(&dir);
    let sessions = Arc::new(SessionManager::new());
    sessions
        .configure_shell_integration(Arc::clone(&store), &dir.0)
        .unwrap();

    let local = sessions
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            ..Default::default()
        })
        .unwrap();

    // Hold write_lock externally to simulate a long-running earlier command on the same PTY
    let write_lock = Arc::new(tokio::sync::Mutex::new(()));
    let _held_guard = write_lock.lock().await;

    // 1. Cancel while blocked on write_lock -> MUST return CancelledBeforeStart immediately
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let submitted = std::sync::atomic::AtomicBool::new(false);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = cancel_tx.send(true);
    });
    let t0 = Instant::now();
    let out_cancel = run_pty_marker_command(
        Arc::clone(&sessions),
        Arc::clone(&write_lock),
        &local.session_id,
        "echo never_sent",
        SessionInputActor::AutomatedGui,
        Duration::from_secs(10),
        4096,
        true,
        cancel_rx,
        &submitted,
    )
    .await;
    assert!(t0.elapsed() < Duration::from_secs(2));
    assert_eq!(out_cancel.status, ClusterHostStatus::CancelledBeforeStart);
    assert!(!submitted.load(Ordering::Acquire));

    // 2. Timeout while blocked on write_lock -> MUST return TimedOut promptly without sending
    let (_cancel_tx2, cancel_rx2) = tokio::sync::watch::channel(false);
    let submitted2 = std::sync::atomic::AtomicBool::new(false);
    let t1 = Instant::now();
    let out_to = run_pty_marker_command(
        Arc::clone(&sessions),
        Arc::clone(&write_lock),
        &local.session_id,
        "echo never_sent",
        SessionInputActor::AutomatedGui,
        Duration::from_millis(120),
        4096,
        true,
        cancel_rx2,
        &submitted2,
    )
    .await;
    assert!(t1.elapsed() < Duration::from_secs(2));
    assert_eq!(out_to.status, ClusterHostStatus::TimedOut);
    assert!(!submitted2.load(Ordering::Acquire));

    drop(_held_guard);
    sessions.close_all();
}

#[tokio::test]
async fn cr_gui_only_tofu_accepts_unseen_key_but_blocks_changed_key_and_mcp() {
    let dir = TempDirGuard::new("cr-tofu");
    let store = make_store(&dir);
    let sessions = Arc::new(SessionManager::new());

    let (port1, _, _) = start_m6_ssh(
        &dir.0,
        "tofu1",
        M6ServerMode::ExecStaticDelay { delay_ms: 0 },
    )
    .await;
    let (port2, _, _) = start_m6_ssh(
        &dir.0,
        "tofu2",
        M6ServerMode::ExecStaticDelay { delay_ms: 0 },
    )
    .await;

    let alias = format!("tofu-alias-{}", &new_uuid_v7()[..8]);
    let host = store
        .save_host(&HostInput {
            label: "tofu-node-01".into(),
            address: "127.0.0.1".into(),
            port: port1,
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Standard),
            password: Some("testpw".into()),
            ssh_config: SshConfigData {
                username: Some("tester".into()),
                strict_host_key_checking: Some(true),
                host_key_alias: Some(alias.clone()),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    let frozen1 =
        Arc::new(FrozenTargetSet::from_hosts(&store, std::slice::from_ref(&host)).unwrap());
    let mgr = Arc::new(ClusterManager::new());

    let mk_req = |actor: ClusterActor, accept_new: bool| ClusterRunRequest {
        task_id: None,
        owner_window: "main".into(),
        actor,
        op_kind: ClusterOperationKind::CommandExec,
        command: "uname".into(),
        exec_mode: ClusterExecMode::ExecOnly,
        allow_pty_fallback: false,
        on_demand_connect: true,
        accept_new_host_keys: accept_new,
        strategy: ClusterStrategy::Parallel,
        fail_fast: false,
        max_concurrency: 4,
        per_host_timeout: Duration::from_secs(5),
        total_deadline: None,
        max_bytes_per_host: 4096,
        strip_ansi: true,
        task_auth: None,
    };

    // 1. GUI with accept_new_host_keys=false -> blocked with NeedsManualAuth (new host key)
    let out_strict = mgr
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&frozen1),
            mk_req(
                ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                false,
            ),
            None,
        )
        .await;
    assert_eq!(
        out_strict.report.results[0].status,
        ClusterHostStatus::NeedsManualAuth
    );
    assert!(
        out_strict.report.results[0]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("new host key verification required")
    );

    // 2. MCP actor with accept_new_host_keys=true -> STILL blocked! MCP NEVER honors TOFU!
    let mcp_client = store
        .upsert_mcp_client(
            "codex",
            "fp-m6-tofu-codex",
            &["sessions:exec".into(), "sessions:write".into()],
        )
        .unwrap();
    let out_mcp = mgr
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&frozen1),
            mk_req(
                ClusterActor::McpClient {
                    client_id: mcp_client.id.clone(),
                    client_name: "codex".into(),
                },
                true,
            ),
            None,
        )
        .await;
    assert_eq!(
        out_mcp.report.results[0].status,
        ClusterHostStatus::NeedsManualAuth
    );

    // 3. GUI with accept_new_host_keys=true -> accepts unseen key, persists to known_hosts, succeeds!
    let out_tofu = mgr
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&frozen1),
            mk_req(
                ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                true,
            ),
            None,
        )
        .await;
    assert_eq!(
        out_tofu.report.results[0].status,
        ClusterHostStatus::Succeeded,
        "GUI TOFU should accept first-time unseen key: {:?}",
        out_tofu.report.results[0].error
    );
    let saved_kh = store
        .list_app_known_hosts()
        .unwrap()
        .into_iter()
        .find(|kh| kh.hostnames.contains(&alias))
        .expect("accepted TOFU host key must be persisted in app known_hosts");

    // 4. Pin srv1's saved key to `[alias]:port2`, then dial srv2 on port2 (DIFFERENT server key -> Changed / MITM):
    //    GUI with accept_new_host_keys=true MUST STILL BLOCK with NeedsManualAuth!
    store
        .upsert_app_known_host(
            &format!("[{alias}]:{port2}"),
            "",
            &saved_kh.key_type,
            &saved_kh.public_key,
            "app",
            false,
        )
        .unwrap();
    let host_mitm = store
        .save_host(&HostInput {
            id: Some(host.id.clone()),
            label: "tofu-node-01".into(),
            address: "127.0.0.1".into(),
            port: port2,
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Standard),
            password: Some("testpw".into()),
            ssh_config: SshConfigData {
                username: Some("tester".into()),
                strict_host_key_checking: Some(true),
                host_key_alias: Some(alias.clone()),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    let frozen2 = Arc::new(FrozenTargetSet::from_hosts(&store, &[host_mitm]).unwrap());
    let out_changed = mgr
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            frozen2,
            mk_req(
                ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                true,
            ),
            None,
        )
        .await;
    assert_eq!(
        out_changed.report.results[0].status,
        ClusterHostStatus::NeedsManualAuth,
        "changed host key MUST NEVER be auto-accepted by TOFU: {:?}",
        out_changed.report.results[0].error
    );
    assert!(
        out_changed.report.results[0]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("host key changed"),
        "expected changed host key warning, got: {:?}",
        out_changed.report.results[0].error
    );
}
