use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flip_core::cluster::patch::{
    ClusterPatchHostStatus, ClusterPatchManager, ClusterPatchSpec, ExecutePreparedPatchRequest,
    ManualRollbackHostStatus, PendingVerifyOutcome, PrepareClusterPatchRequest,
    RollbackCapacityStatus,
};
use flip_core::cluster::{
    ClusterActor, ClusterExecMode, ClusterStrategy, ClusterTaskAuthorization, FrozenTargetSet,
    sha256_hex_str,
};
use flip_core::error::FlipError;
use flip_core::keychain::InMemoryKeychain;
use flip_core::mcp::TextPatchHunk;
use flip_core::paths::FlipPaths;
use flip_core::session::SessionManager;
use flip_core::sftp::SftpManager;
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

#[derive(Clone)]
struct MockFile {
    data: Vec<u8>,
    mode: u32,
    mtime: u32,
}

impl MockFile {
    fn to_attrs(&self) -> FileAttributes {
        FileAttributes {
            size: Some(self.data.len() as u64),
            uid: Some(1000),
            gid: Some(1000),
            permissions: Some(0o100000 | (self.mode & 0o7777)),
            atime: Some(self.mtime),
            mtime: Some(self.mtime),
            ..Default::default()
        }
    }
}

#[derive(Default)]
struct MockFs {
    files: BTreeMap<String, MockFile>,
    clock: u32,
    /// When set, drop SFTP stream right during posix_rename (`apply_before_drop` controls whether
    /// the server already committed the rename before the connection dropped).
    drop_on_posix_rename: Option<bool>,
}

impl MockFs {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            clock: 1_700_000_000,
            drop_on_posix_rename: None,
        }
    }

    fn tick(&mut self) -> u32 {
        self.clock += 1;
        self.clock
    }

    fn put(&mut self, path: &str, bytes: &[u8]) {
        let mtime = self.tick();
        self.files.insert(
            path.to_string(),
            MockFile {
                data: bytes.to_vec(),
                mode: 0o640,
                mtime,
            },
        );
    }

    fn get(&self, path: &str) -> Option<Vec<u8>> {
        self.files.get(path).map(|f| f.data.clone())
    }
}

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en".into(),
    }
}

fn parse_two_ssh_strings(data: &[u8]) -> Option<(String, String)> {
    if data.len() < 4 {
        return None;
    }
    let l1 = u32::from_be_bytes(data[0..4].try_into().ok()?) as usize;
    let rest = data.get(4 + l1..)?;
    let s1 = String::from_utf8(data.get(4..4 + l1)?.to_vec()).ok()?;
    if rest.len() < 4 {
        return None;
    }
    let l2 = u32::from_be_bytes(rest[0..4].try_into().ok()?) as usize;
    let s2 = String::from_utf8(rest.get(4..4 + l2)?.to_vec()).ok()?;
    Some((s1, s2))
}

struct MockSftpHandler {
    fs: Arc<Mutex<MockFs>>,
    next_id: u64,
    handles: HashMap<SftpHandle, (String, bool, Option<Vec<File>>)>,
    kill_tx: Option<oneshot::Sender<()>>,
}

impl SftpServerHandler for MockSftpHandler {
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
        if let Some(f) = st.files.get(&path) {
            return Ok(Attrs {
                id,
                attrs: f.to_attrs(),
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
                    mtime: Some(st.clock),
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
        let (path, _, _) = self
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
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let is_write = pflags.contains(OpenFlags::WRITE) || pflags.contains(OpenFlags::CREATE);
        {
            let mut st = self.fs.lock().unwrap();
            if is_write {
                if pflags.contains(OpenFlags::EXCLUDE) && st.files.contains_key(&filename) {
                    return Err(StatusCode::Failure);
                }
                let mode = attrs.permissions.map(|p| p & 0o7777).unwrap_or(0o600);
                let mtime = st.tick();
                if pflags.contains(OpenFlags::TRUNCATE) || !st.files.contains_key(&filename) {
                    st.files.insert(
                        filename.clone(),
                        MockFile {
                            data: Vec::new(),
                            mode,
                            mtime,
                        },
                    );
                }
            } else if !st.files.contains_key(&filename) {
                return Err(StatusCode::NoSuchFile);
            }
        }
        self.next_id += 1;
        let h = SftpHandle::from(format!("h{}", self.next_id));
        self.handles.insert(h.clone(), (filename, is_write, None));
        Ok(Handle { id, handle: h })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let (path, _, _) = self
            .handles
            .get(&handle)
            .cloned()
            .ok_or(StatusCode::Failure)?;
        let st = self.fs.lock().unwrap();
        let f = st.files.get(&path).ok_or(StatusCode::NoSuchFile)?;
        let start = offset as usize;
        if start >= f.data.len() {
            return Err(StatusCode::Eof);
        }
        let end = (start + len as usize).min(f.data.len());
        Ok(Data {
            id,
            data: f.data[start..end].to_vec(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let (path, _, _) = self
            .handles
            .get(&handle)
            .cloned()
            .ok_or(StatusCode::Failure)?;
        let mut st = self.fs.lock().unwrap();
        let mtime = st.tick();
        let f = st.files.get_mut(&path).ok_or(StatusCode::NoSuchFile)?;
        let start = offset as usize;
        if f.data.len() < start + data.len() {
            f.data.resize(start + data.len(), 0);
        }
        f.data[start..start + data.len()].copy_from_slice(&data);
        f.mtime = mtime;
        Ok(ok_status(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.handles.remove(&handle);
        Ok(ok_status(id))
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        let mut st = self.fs.lock().unwrap();
        if st.files.remove(&filename).is_some() {
            Ok(ok_status(id))
        } else {
            Err(StatusCode::NoSuchFile)
        }
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let mut st = self.fs.lock().unwrap();
        if let Some(f) = st.files.get_mut(&path)
            && let Some(p) = attrs.permissions
        {
            f.mode = p & 0o7777;
        }
        Ok(ok_status(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let dir = path.trim_end_matches('/').to_string();
        let prefix = if dir.is_empty() {
            "/".to_string()
        } else {
            format!("{dir}/")
        };
        let st = self.fs.lock().unwrap();
        let mut files = Vec::new();
        for (k, node) in &st.files {
            if let Some(rest) = k.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                files.push(File::new(rest, node.to_attrs()));
            }
        }
        self.next_id += 1;
        let h = SftpHandle::from(format!("d{}", self.next_id));
        self.handles.insert(h.clone(), (dir, false, Some(files)));
        Ok(Handle { id, handle: h })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let (_, _, entries_opt) = self.handles.get_mut(&handle).ok_or(StatusCode::Failure)?;
        let Some(files) = entries_opt.take() else {
            return Err(StatusCode::Eof);
        };
        if files.is_empty() {
            return Err(StatusCode::Eof);
        }
        Ok(Name { id, files })
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> Result<Packet, Self::Error> {
        if request == "posix-rename@openssh.com" {
            let (old, new) = parse_two_ssh_strings(&data).ok_or(StatusCode::BadMessage)?;
            let drop_opt = {
                let mut st = self.fs.lock().unwrap();
                let d = st.drop_on_posix_rename.take();
                if d.is_none() || d == Some(true) {
                    if let Some(node) = st.files.remove(&old) {
                        st.files.insert(new, node);
                    } else {
                        return Err(StatusCode::NoSuchFile);
                    }
                }
                d
            };
            if drop_opt.is_some() {
                if let Some(tx) = self.kill_tx.take() {
                    let _ = tx.send(());
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
                return Err(StatusCode::ConnectionLost);
            }
            return Ok(Packet::Status(ok_status(id)));
        }
        Err(StatusCode::OpUnsupported)
    }
}

async fn spawn_mock_sftp(
    mgr: &SftpManager,
    store: Arc<Store>,
    host_id: &str,
    label: &str,
    fs: Arc<Mutex<MockFs>>,
) -> String {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let (kill_tx, kill_rx) = oneshot::channel::<()>();
    let handler = MockSftpHandler {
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
    let session = SftpSession::new(client_io).await.expect("SftpSession::new");
    session.set_timeout(2);
    let info = mgr.register_sftp_session(
        session,
        Some(store),
        Some(host_id.to_string()),
        label.into(),
        "/etc".into(),
    );
    info.sftp_id
}

#[derive(Clone)]
enum MockVerifyExecBehavior {
    ExitCode(u32),
    Hang,
}

#[derive(Clone)]
struct MockVerifyExecServer {
    behavior: MockVerifyExecBehavior,
}

struct MockVerifyExecHandler {
    behavior: MockVerifyExecBehavior,
}

impl server::Server for MockVerifyExecServer {
    type Handler = MockVerifyExecHandler;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self::Handler {
        MockVerifyExecHandler {
            behavior: self.behavior.clone(),
        }
    }
}

impl server::Handler for MockVerifyExecHandler {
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
        let _ = session.channel_success(channel);
        match self.behavior {
            MockVerifyExecBehavior::ExitCode(code) => {
                let _ = session.data(channel, format!("verify exit {code}\n").into_bytes());
                let _ = session.exit_status_request(channel, code);
                let _ = session.eof(channel);
                let _ = session.close(channel);
            }
            MockVerifyExecBehavior::Hang => {
                // Intentionally never finish so verifyCommand times out!
            }
        }
        Ok(())
    }
}

async fn start_verify_exec_server(dir: &Path, tag: &str, behavior: MockVerifyExecBehavior) -> u16 {
    let key_path = dir.join(format!("m5_exec_{tag}_ed25519"));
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

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut srv = MockVerifyExecServer { behavior };
        let _ = srv.run_on_socket(config, &listener).await;
    });
    port
}

#[tokio::test]
async fn v4_m5_dual_lifecycle_prepared_patch_rollback_conflict_identity_drift_and_capacity_reserve()
{
    let dir = TempDirGuard::new("v4m5-dual");
    let paths = FlipPaths::from_data_dir(dir.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let sessions = Arc::new(SessionManager::new());
    let sftp = Arc::new(SftpManager::new());
    let write_locks = Arc::new(Mutex::new(HashMap::new()));

    let h1 = store
        .save_host(&HostInput {
            label: "prod-01".into(),
            address: "10.0.0.1".into(),
            port: 22,
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Guarded),
            ..Default::default()
        })
        .unwrap();
    let h2 = store
        .save_host(&HostInput {
            label: "prod-02".into(),
            address: "10.0.0.2".into(),
            port: 22,
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Standard),
            ..Default::default()
        })
        .unwrap();

    let fs1 = Arc::new(Mutex::new(MockFs::new()));
    let fs2 = Arc::new(Mutex::new(MockFs::new()));
    fs1.lock()
        .unwrap()
        .put("/etc/app.conf", b"timeout=30\nmode=prod\n");
    fs2.lock()
        .unwrap()
        .put("/etc/app.conf", b"timeout=30\nmode=edge\n");

    let _s1 = spawn_mock_sftp(
        &sftp,
        Arc::clone(&store),
        &h1.id,
        "prod-01",
        Arc::clone(&fs1),
    )
    .await;
    let _s2 = spawn_mock_sftp(
        &sftp,
        Arc::clone(&store),
        &h2.id,
        "prod-02",
        Arc::clone(&fs2),
    )
    .await;

    let patches = ClusterPatchManager::default();
    let frozen = Arc::new(FrozenTargetSet::from_hosts(&store, &[h1.clone(), h2.clone()]).unwrap());
    let gui_actor = ClusterActor::HumanGui {
        owner_window: "main".into(),
    };

    // 1. Prepare patch -> verify multi-variant diff groups & sufficient rollback capacity
    let prep = patches
        .prepare_cluster_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            Arc::clone(&frozen),
            PrepareClusterPatchRequest {
                owner_window: "main".into(),
                actor: gui_actor.clone(),
                remote_path: "/etc/app.conf".into(),
                patch_spec: ClusterPatchSpec::Hunks {
                    hunks: vec![TextPatchHunk {
                        old_text: "timeout=30".into(),
                        new_text: "timeout=60".into(),
                        replace_all: false,
                    }],
                },
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                backup: true,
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
    assert_eq!(prep.diff_groups.len(), 2);
    assert!(matches!(
        prep.rollback_capacity,
        RollbackCapacityStatus::Sufficient { .. }
    ));

    // 2. Wrong window / tampered remotePath MUST be rejected WITHOUT consuming PreparedPatch!
    let mismatch = patches
        .execute_prepared_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            Arc::clone(&write_locks),
            ExecutePreparedPatchRequest {
                patch_id: prep.patch_id.clone(),
                owner_window: "other-win".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "other-win".into(),
                },
                expected_remote_path: Some("/etc/app.conf".into()),
                expected_target_set_hash: Some(prep.target_set_hash.clone()),
                allow_without_full_rollback: false,
                task_auth: None,
                total_deadline: None,
            },
        )
        .await
        .expect_err("window mismatch must fail");
    assert!(
        matches!(mismatch, FlipError::PolicyDenied { ref code, .. } if code == "PREPARED_PATCH_MISMATCH")
    );

    // 3. Execute validly with scoped GUI task_auth for Guarded h1 -> succeeds & returns independent rollback_id
    let task_auth = ClusterTaskAuthorization::new(
        prep.patch_id.clone(),
        "main".into(),
        prep.target_set_hash.clone(),
        sha256_hex_str("/etc/app.conf"),
        ClusterExecMode::ExecOnly,
        HashSet::from([h1.id.clone()]),
        Duration::from_secs(60),
    );
    let exec_rep = patches
        .execute_prepared_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            Arc::clone(&write_locks),
            ExecutePreparedPatchRequest {
                patch_id: prep.patch_id.clone(),
                owner_window: "main".into(),
                actor: gui_actor.clone(),
                expected_remote_path: Some("/etc/app.conf".into()),
                expected_target_set_hash: Some(prep.target_set_hash.clone()),
                allow_without_full_rollback: false,
                task_auth: Some(task_auth),
                total_deadline: None,
            },
        )
        .await
        .expect("execute patch");
    assert_eq!(exec_rep.succeeded, 2);
    assert!(exec_rep.rollback_reserved);
    let rollback_id = exec_rep.rollback_id.clone().expect("rollback_id");

    // 4. Replaying same PreparedPatch MUST be rejected (`PREPARED_PATCH_EXPIRED_OR_CONSUMED`)!
    let replay = patches
        .execute_prepared_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            Arc::clone(&write_locks),
            ExecutePreparedPatchRequest {
                patch_id: prep.patch_id.clone(),
                owner_window: "main".into(),
                actor: gui_actor.clone(),
                expected_remote_path: Some("/etc/app.conf".into()),
                expected_target_set_hash: Some(prep.target_set_hash.clone()),
                allow_without_full_rollback: false,
                task_auth: None,
                total_deadline: None,
            },
        )
        .await
        .expect_err("replay must fail");
    assert!(
        matches!(replay, FlipError::PolicyDenied { ref code, .. } if code == "PREPARED_PATCH_EXPIRED_OR_CONSUMED")
    );

    // 5. Third party modifies prod-02 AFTER our patch -> manual rollback MUST refuse to overwrite prod-02
    //    (`RollbackAbortedConflict`) while cleanly rolling back Guarded prod-01 (with scoped auth)!
    fs2.lock()
        .unwrap()
        .put("/etc/app.conf", b"timeout=999\n# edited by ops\n");

    // First verify Guarded prod-01 without task_auth is blocked
    let rb_no_auth = patches
        .rollback_patch_batch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            &rollback_id,
            "main",
            &gui_actor,
            Some(&HashSet::from([h1.id.clone()])),
            None,
        )
        .await
        .expect("rollback report");
    assert_eq!(rb_no_auth.blocked, 1);
    assert_eq!(
        rb_no_auth.results[0].status,
        ManualRollbackHostStatus::BlockedByPolicy
    );

    // Now provide valid scoped rollback auth for prod-01 and run across BOTH hosts
    let rb_auth = ClusterTaskAuthorization::new(
        rollback_id.clone(),
        "main".into(),
        rollback_id.clone(),
        sha256_hex_str(&format!("rollback:{rollback_id}:/etc/app.conf")),
        ClusterExecMode::ExecOnly,
        HashSet::from([h1.id.clone()]),
        Duration::from_secs(60),
    );
    let rb_rep = patches
        .rollback_patch_batch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            &rollback_id,
            "main",
            &gui_actor,
            None,
            Some(&rb_auth),
        )
        .await
        .expect("rollback report");
    assert_eq!(rb_rep.succeeded, 1);
    assert_eq!(rb_rep.conflicted, 1);
    assert_eq!(
        fs1.lock().unwrap().get("/etc/app.conf").unwrap(),
        b"timeout=30\nmode=prod\n"
    );
    assert_eq!(
        fs2.lock().unwrap().get("/etc/app.conf").unwrap(),
        b"timeout=999\n# edited by ops\n"
    );

    // 6. Test TTL expiry on short-TTL manager AND rollback capacity exhaustion block BEFORE writing!
    let tiny_patches = ClusterPatchManager::new(
        Duration::from_millis(40),
        1024, // Only 1 KiB rollback store cap!
        4,
        Duration::from_secs(60),
    );
    // Seed a 2000-byte file on prod-02 (> 1024 B rollback cap)
    let big_body = format!("header=1\n{}\n", "x".repeat(2000));
    fs2.lock()
        .unwrap()
        .put("/etc/big.conf", big_body.as_bytes());
    let frozen_h2 =
        Arc::new(FrozenTargetSet::from_hosts(&store, std::slice::from_ref(&h2)).unwrap());

    // 6a. TTL expiry test
    let short_prep = tiny_patches
        .prepare_cluster_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            Arc::clone(&frozen_h2),
            PrepareClusterPatchRequest {
                owner_window: "main".into(),
                actor: gui_actor.clone(),
                remote_path: "/etc/big.conf".into(),
                patch_spec: ClusterPatchSpec::Hunks {
                    hunks: vec![TextPatchHunk {
                        old_text: "header=1".into(),
                        new_text: "header=2".into(),
                        replace_all: false,
                    }],
                },
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                backup: true,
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
        .expect("prepare big");
    assert!(matches!(
        short_prep.rollback_capacity,
        RollbackCapacityStatus::Insufficient { .. }
    ));
    tokio::time::sleep(Duration::from_millis(70)).await;
    let exp_err = tiny_patches
        .execute_prepared_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            Arc::clone(&write_locks),
            ExecutePreparedPatchRequest {
                patch_id: short_prep.patch_id,
                owner_window: "main".into(),
                actor: gui_actor.clone(),
                expected_remote_path: None,
                expected_target_set_hash: None,
                allow_without_full_rollback: true,
                task_auth: None,
                total_deadline: None,
            },
        )
        .await
        .expect_err("expired patch must fail");
    assert!(
        matches!(exp_err, FlipError::PolicyDenied { ref code, .. } if code == "PREPARED_PATCH_EXPIRED_OR_CONSUMED")
    );

    // 6b. Upfront capacity reservation blocks write BEFORE touching remote file!
    let cap_patches =
        ClusterPatchManager::new(Duration::from_secs(60), 1024, 4, Duration::from_secs(60));
    let cap_prep = cap_patches
        .prepare_cluster_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            Arc::clone(&frozen_h2),
            PrepareClusterPatchRequest {
                owner_window: "main".into(),
                actor: gui_actor.clone(),
                remote_path: "/etc/big.conf".into(),
                patch_spec: ClusterPatchSpec::Hunks {
                    hunks: vec![TextPatchHunk {
                        old_text: "header=1".into(),
                        new_text: "header=2".into(),
                        replace_all: false,
                    }],
                },
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                backup: true,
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
        .expect("prepare cap");
    let cap_err = cap_patches
        .execute_prepared_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            Arc::clone(&write_locks),
            ExecutePreparedPatchRequest {
                patch_id: cap_prep.patch_id,
                owner_window: "main".into(),
                actor: gui_actor.clone(),
                expected_remote_path: None,
                expected_target_set_hash: None,
                allow_without_full_rollback: false,
                task_auth: None,
                total_deadline: None,
            },
        )
        .await
        .expect_err("exceeded rollback capacity must block before write");
    assert!(
        matches!(cap_err, FlipError::PolicyDenied { ref code, .. } if code == "ROLLBACK_CAPACITY_EXCEEDED")
    );
    // Remote file remained 100% untouched!
    assert_eq!(
        fs2.lock().unwrap().get("/etc/big.conf").unwrap(),
        big_body.as_bytes()
    );

    // 7. Connection identity drift BEFORE manual rollback -> BlockedByPolicy!
    store
        .save_host(&HostInput {
            id: Some(h2.id.clone()),
            label: h2.label.clone(),
            address: "10.99.99.99".into(), // Mutated address!
            port: 22,
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Standard),
            ..Default::default()
        })
        .unwrap();
    let rb_drift = patches
        .rollback_patch_batch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            &rollback_id,
            "main",
            &gui_actor,
            Some(&HashSet::from([h2.id.clone()])),
            None,
        )
        .await
        .expect("drift rollback report");
    assert_eq!(rb_drift.blocked, 1);
    assert_eq!(
        rb_drift.results[0].status,
        ManualRollbackHostStatus::BlockedByPolicy
    );
}

#[tokio::test]
async fn v4_m5_replace_outcome_unknown_pending_verify_and_verify_timeout_vs_fail_split() {
    let dir = TempDirGuard::new("v4m5-faults");
    let p_hang = start_verify_exec_server(&dir.0, "hang", MockVerifyExecBehavior::Hang).await;
    let p_fail =
        start_verify_exec_server(&dir.0, "fail", MockVerifyExecBehavior::ExitCode(1)).await;

    let paths = FlipPaths::from_data_dir(dir.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let sessions = Arc::new(SessionManager::new());
    let sftp = Arc::new(SftpManager::new());
    let write_locks = Arc::new(Mutex::new(HashMap::new()));
    let patches = ClusterPatchManager::default();
    let gui_actor = ClusterActor::HumanGui {
        owner_window: "main".into(),
    };

    let mk_host = |label: &str, port: u16| {
        store
            .save_host(&HostInput {
                label: label.into(),
                address: "127.0.0.1".into(),
                port,
                environment: Some(HostEnvironment::Staging),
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
    };

    // Part A: SFTP_REPLACE_OUTCOME_UNKNOWN -> NO RollbackRecord, creates PendingVerifyRecord, re-verifies remote!
    let h_unk = mk_host("unk-node", p_fail);
    let fs_unk = Arc::new(Mutex::new(MockFs::new()));
    fs_unk.lock().unwrap().put("/etc/svc.conf", b"ver=1\n");
    let s_unk = spawn_mock_sftp(
        &sftp,
        Arc::clone(&store),
        &h_unk.id,
        "unk-node",
        Arc::clone(&fs_unk),
    )
    .await;

    let frozen_unk =
        Arc::new(FrozenTargetSet::from_hosts(&store, std::slice::from_ref(&h_unk)).unwrap());
    let prep_unk = patches
        .prepare_cluster_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            frozen_unk,
            PrepareClusterPatchRequest {
                owner_window: "main".into(),
                actor: gui_actor.clone(),
                remote_path: "/etc/svc.conf".into(),
                patch_spec: ClusterPatchSpec::Hunks {
                    hunks: vec![TextPatchHunk {
                        old_text: "ver=1".into(),
                        new_text: "ver=2".into(),
                        replace_all: false,
                    }],
                },
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                backup: true,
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
        .expect("prepare unk");

    // Arm fault: server commits posix_rename then drops TCP before sending Status::Ok!
    fs_unk.lock().unwrap().drop_on_posix_rename = Some(true);
    let rep_unk = patches
        .execute_prepared_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            Arc::clone(&write_locks),
            ExecutePreparedPatchRequest {
                patch_id: prep_unk.patch_id,
                owner_window: "main".into(),
                actor: gui_actor.clone(),
                expected_remote_path: None,
                expected_target_set_hash: None,
                allow_without_full_rollback: false,
                task_auth: None,
                total_deadline: None,
            },
        )
        .await
        .expect("exec unk");

    assert_eq!(rep_unk.unknown_replace_count, 1);
    assert_eq!(
        rep_unk.results[0].status,
        ClusterPatchHostStatus::ReplaceOutcomeUnknown
    );
    assert!(rep_unk.rollback_id.is_none()); // Must NOT enter RollbackRecord!
    assert_eq!(rep_unk.pending_verify_ids.len(), 1);
    let vid = rep_unk.pending_verify_ids[0].clone();

    // Close broken SFTP session & reconnect fresh mock SFTP to the same server filesystem, then re-verify!
    let _ = sftp.close_sftp_session(&s_unk);
    let _s_unk2 = spawn_mock_sftp(
        &sftp,
        Arc::clone(&store),
        &h_unk.id,
        "unk-node",
        Arc::clone(&fs_unk),
    )
    .await;
    let verified = patches
        .verify_unknown_patch_target(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            &vid,
            "main",
        )
        .await
        .expect("re-verify unknown");
    assert!(
        matches!(
            verified.last_check,
            Some(PendingVerifyOutcome::VerifiedWritten { .. })
        ),
        "expected VerifiedWritten, got {:?}",
        verified.last_check
    );

    // Part B: verifyCommand TIMEOUT with default rollbackOnVerifyTimeout=false -> VerifyOutcomeUnknown (NO auto rollback!)
    let h_hang = mk_host("hang-verify", p_hang);
    let fs_hang = Arc::new(Mutex::new(MockFs::new()));
    fs_hang.lock().unwrap().put("/etc/svc.conf", b"ver=1\n");
    let _s_hang = spawn_mock_sftp(
        &sftp,
        Arc::clone(&store),
        &h_hang.id,
        "hang-verify",
        Arc::clone(&fs_hang),
    )
    .await;

    let frozen_hang =
        Arc::new(FrozenTargetSet::from_hosts(&store, std::slice::from_ref(&h_hang)).unwrap());
    let prep_hang = patches
        .prepare_cluster_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            frozen_hang,
            PrepareClusterPatchRequest {
                owner_window: "main".into(),
                actor: gui_actor.clone(),
                remote_path: "/etc/svc.conf".into(),
                patch_spec: ClusterPatchSpec::Hunks {
                    hunks: vec![TextPatchHunk {
                        old_text: "ver=1".into(),
                        new_text: "ver=2".into(),
                        replace_all: false,
                    }],
                },
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                backup: true,
                abort_on_precheck_fail: true,
                verify_command: Some("nginx -t".into()),
                verify_exec_mode: ClusterExecMode::ExecOnly,
                verify_timeout_secs: 2,
                rollback_on_verify_fail: true,
                rollback_on_verify_timeout: false, // Default: do NOT auto-rollback on verify timeout!
                display_names: HashMap::new(),
                keep_new_sftp_open: false,
                accept_new_host_keys: false,
            },
        )
        .await
        .expect("prepare hang");
    let rep_hang = patches
        .execute_prepared_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            Arc::clone(&write_locks),
            ExecutePreparedPatchRequest {
                patch_id: prep_hang.patch_id,
                owner_window: "main".into(),
                actor: gui_actor.clone(),
                expected_remote_path: None,
                expected_target_set_hash: None,
                allow_without_full_rollback: false,
                task_auth: None,
                total_deadline: None,
            },
        )
        .await
        .expect("exec hang");
    assert_eq!(rep_hang.unknown_verify_count, 1);
    assert_eq!(
        rep_hang.results[0].status,
        ClusterPatchHostStatus::VerifyOutcomeUnknown
    );
    assert!(!rep_hang.results[0].rolled_back);
    assert_eq!(
        fs_hang.lock().unwrap().get("/etc/svc.conf").unwrap(),
        b"ver=2\n"
    );
    assert!(rep_hang.rollback_id.is_some()); // Available for deliberate human rollback!

    // Part C: verifyCommand EXPLICIT non-zero exit (1) with rollbackOnVerifyFail=true -> auto-rollback restores original!
    let h_fail = mk_host("fail-verify", p_fail);
    let fs_fail = Arc::new(Mutex::new(MockFs::new()));
    fs_fail.lock().unwrap().put("/etc/svc.conf", b"ver=1\n");
    let _s_fail = spawn_mock_sftp(
        &sftp,
        Arc::clone(&store),
        &h_fail.id,
        "fail-verify",
        Arc::clone(&fs_fail),
    )
    .await;

    let frozen_fail =
        Arc::new(FrozenTargetSet::from_hosts(&store, std::slice::from_ref(&h_fail)).unwrap());
    let prep_fail = patches
        .prepare_cluster_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            frozen_fail,
            PrepareClusterPatchRequest {
                owner_window: "main".into(),
                actor: gui_actor.clone(),
                remote_path: "/etc/svc.conf".into(),
                patch_spec: ClusterPatchSpec::Hunks {
                    hunks: vec![TextPatchHunk {
                        old_text: "ver=1".into(),
                        new_text: "ver=2".into(),
                        replace_all: false,
                    }],
                },
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                backup: true,
                abort_on_precheck_fail: true,
                verify_command: Some("nginx -t".into()),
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
        .expect("prepare fail");
    let rep_fail = patches
        .execute_prepared_patch(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            Arc::clone(&write_locks),
            ExecutePreparedPatchRequest {
                patch_id: prep_fail.patch_id,
                owner_window: "main".into(),
                actor: gui_actor,
                expected_remote_path: None,
                expected_target_set_hash: None,
                allow_without_full_rollback: false,
                task_auth: None,
                total_deadline: None,
            },
        )
        .await
        .expect("exec fail");
    assert_eq!(rep_fail.rolled_back_count, 1);
    assert_eq!(
        rep_fail.results[0].status,
        ClusterPatchHostStatus::RolledBackSingleHost
    );
    assert!(rep_fail.results[0].rolled_back);
    assert_eq!(
        fs_fail.lock().unwrap().get("/etc/svc.conf").unwrap(),
        b"ver=1\n"
    );
}
