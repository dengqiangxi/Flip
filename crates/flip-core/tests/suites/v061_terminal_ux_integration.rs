use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flip_core::error::FlipError;
use flip_core::keychain::InMemoryKeychain;
use flip_core::paths::FlipPaths;
use flip_core::pf::{PortForwardManager, normalize_ephemeral_remote_loopback_host};
use flip_core::pty::LocalPtyOptions;
use flip_core::session::{
    SessionManager, SessionState, read_local_text_preview_file, validate_local_file_open_safe,
};
use flip_core::sftp::SftpManager;
use flip_core::ssh::types::{AuthPromptKind, AuthPromptResponse, SshConnectRequest};
use flip_core::store::entities::{HostEnvironment, HostInput, HostProtectionMode, SshConfigData};
use flip_core::store::{Store, new_uuid_v7};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode, Version,
};
use russh_sftp::server::Handler as SftpServerHandler;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let short = &new_uuid_v7()[..8];
        let p = PathBuf::from(format!("/tmp/fl-v061-{prefix}-{short}"));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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

fn ssh_req_for_host(host_id: &str) -> SshConnectRequest {
    SshConnectRequest {
        host_id: Some(host_id.to_string()),
        cols: 80,
        rows: 24,
        ..Default::default()
    }
}

fn auto_accept_host_key_prompt(mgr: &Arc<SessionManager>) {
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

async fn wait_for_ssh_running(mgr: &Arc<SessionManager>, session_id: &str) {
    for _ in 0..120 {
        if let Ok(info) = mgr.get_session(session_id) {
            if info.state == SessionState::Running && info.ssh_conn_epoch > 0 {
                return;
            }
            if info.state == SessionState::Failed || info.state == SessionState::Exited {
                panic!(
                    "SSH session {session_id} ended unexpectedly: state={:?}, err={:?}",
                    info.state, info.error
                );
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for SSH session {session_id} to reach Running");
}

// =========================================================================
// Embedded Mock SSH + SFTP + direct-tcpip Server (Cross-Platform Deterministic)
// =========================================================================

#[derive(Clone)]
enum MockFsNode {
    File { data: Vec<u8>, mode: u32 },
    Dir { mode: u32 },
}

impl MockFsNode {
    fn attrs(&self) -> FileAttributes {
        match self {
            MockFsNode::File { data, mode } => FileAttributes {
                size: Some(data.len() as u64),
                uid: Some(1000),
                user: None,
                gid: Some(1000),
                group: None,
                permissions: Some(0o100000 | (*mode & 0o7777)),
                atime: Some(1_700_000_000),
                mtime: Some(1_700_000_000),
            },
            MockFsNode::Dir { mode } => FileAttributes {
                size: Some(0),
                uid: Some(1000),
                user: None,
                gid: Some(1000),
                group: None,
                permissions: Some(0o040000 | (*mode & 0o7777)),
                atime: Some(1_700_000_000),
                mtime: Some(1_700_000_000),
            },
        }
    }
}

struct MockSshSftpShared {
    fs: Mutex<BTreeMap<String, MockFsNode>>,
    max_sessions: AtomicUsize,
    slow_readdir_ms: AtomicU64,
    readdir_batch_size: AtomicUsize,
    sftp_open_attempts: AtomicUsize,
    open_dir_handles: AtomicUsize,
    closed_dir_handles: AtomicUsize,
    pty_received: Mutex<Vec<u8>>,
    shell_output_tx: Mutex<Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>>,
    initial_shell_banner: Mutex<Vec<u8>>,
}

impl MockSshSftpShared {
    fn new() -> Arc<Self> {
        let mut fs = BTreeMap::new();
        fs.insert("/".into(), MockFsNode::Dir { mode: 0o755 });
        fs.insert("/home".into(), MockFsNode::Dir { mode: 0o755 });
        fs.insert("/home/tester".into(), MockFsNode::Dir { mode: 0o755 });
        fs.insert("/big".into(), MockFsNode::Dir { mode: 0o755 });
        for i in 0..560 {
            fs.insert(
                format!("/big/item_{i:04}.log"),
                MockFsNode::File {
                    data: format!("log line {i}\n").into_bytes(),
                    mode: 0o644,
                },
            );
        }
        fs.insert(
            "/home/tester/readme.txt".into(),
            MockFsNode::File {
                data: b"line1\nline2\nline3\n".to_vec(),
                mode: 0o644,
            },
        );
        fs.insert(
            "/home/tester/bin.dat".into(),
            MockFsNode::File {
                data: vec![0x7f, b'E', b'L', b'F', 0x00, 0x01, 0x02],
                mode: 0o644,
            },
        );
        fs.insert(
            "/home/tester/huge.txt".into(),
            MockFsNode::File {
                data: vec![b'A'; 2 * 1024 * 1024 + 128],
                mode: 0o644,
            },
        );
        Arc::new(Self {
            fs: Mutex::new(fs),
            max_sessions: AtomicUsize::new(4),
            slow_readdir_ms: AtomicU64::new(0),
            readdir_batch_size: AtomicUsize::new(100),
            sftp_open_attempts: AtomicUsize::new(0),
            open_dir_handles: AtomicUsize::new(0),
            closed_dir_handles: AtomicUsize::new(0),
            pty_received: Mutex::new(Vec::new()),
            shell_output_tx: Mutex::new(None),
            initial_shell_banner: Mutex::new(b"$ ".to_vec()),
        })
    }

    fn send_shell_output(&self, bytes: &[u8]) {
        if let Some(tx) = self.shell_output_tx.lock().unwrap().as_ref() {
            let _ = tx.send(bytes.to_vec());
        }
    }
}

struct MockOpenHandle {
    is_dir: bool,
    dir_remaining: Vec<File>,
    file_data: Vec<u8>,
}

struct SessionSlotGuard(Arc<AtomicUsize>);
impl Drop for SessionSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct MockSftpSubsys {
    shared: Arc<MockSshSftpShared>,
    next_id: u64,
    handles: HashMap<SftpHandle, MockOpenHandle>,
    _slot_guard: SessionSlotGuard,
}

fn sftp_ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en-US".into(),
    }
}

impl SftpServerHandler for MockSftpSubsys {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version {
            version: 3,
            extensions: HashMap::new(),
        })
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let p = path.to_string();
        let resolved = if p == "." || p.is_empty() {
            "/home/tester".to_string()
        } else {
            p
        };
        Ok(Name {
            id,
            files: vec![File::dummy(resolved)],
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let fs = self.shared.fs.lock().unwrap();
        let node = fs.get(&path.to_string()).ok_or(StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: node.attrs(),
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let dir = path.to_string().trim_end_matches('/').to_string();
        let prefix = if dir.is_empty() {
            "/".to_string()
        } else {
            format!("{dir}/")
        };
        let entries: Vec<File> = {
            let fs = self.shared.fs.lock().unwrap();
            let dir_key = if dir.is_empty() { "/" } else { dir.as_str() };
            if !matches!(fs.get(dir_key), Some(MockFsNode::Dir { .. })) {
                return Err(StatusCode::NoSuchFile);
            }
            fs.iter()
                .filter_map(|(k, node)| {
                    let rest = k.strip_prefix(&prefix)?;
                    if rest.is_empty() || rest.contains('/') {
                        return None;
                    }
                    Some(File::new(rest, node.attrs()))
                })
                .collect()
        };
        self.next_id += 1;
        let handle = SftpHandle::from(format!("d{}", self.next_id));
        self.shared.open_dir_handles.fetch_add(1, Ordering::SeqCst);
        self.handles.insert(
            handle.clone(),
            MockOpenHandle {
                is_dir: true,
                dir_remaining: entries,
                file_data: Vec::new(),
            },
        );
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let delay = self.shared.slow_readdir_ms.load(Ordering::SeqCst);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        let batch = self.shared.readdir_batch_size.load(Ordering::SeqCst).max(1);
        let entry = self.handles.get_mut(&handle).ok_or(StatusCode::Failure)?;
        if entry.dir_remaining.is_empty() {
            return Err(StatusCode::Eof);
        }
        let take = batch.min(entry.dir_remaining.len());
        let files: Vec<File> = entry.dir_remaining.drain(..take).collect();
        Ok(Name { id, files })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        _pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let data = {
            let fs = self.shared.fs.lock().unwrap();
            match fs.get(&filename.to_string()) {
                Some(MockFsNode::File { data, .. }) => data.clone(),
                _ => return Err(StatusCode::NoSuchFile),
            }
        };
        self.next_id += 1;
        let handle = SftpHandle::from(format!("f{}", self.next_id));
        self.handles.insert(
            handle.clone(),
            MockOpenHandle {
                is_dir: false,
                dir_remaining: Vec::new(),
                file_data: data,
            },
        );
        Ok(Handle { id, handle })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let entry = self.handles.get(&handle).ok_or(StatusCode::Failure)?;
        let off = offset as usize;
        if off >= entry.file_data.len() {
            return Err(StatusCode::Eof);
        }
        let end = (off + len as usize).min(entry.file_data.len());
        Ok(Data {
            id,
            data: entry.file_data[off..end].to_vec(),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        if let Some(removed) = self.handles.remove(&handle)
            && removed.is_dir
        {
            self.shared.open_dir_handles.fetch_sub(1, Ordering::SeqCst);
            self.shared
                .closed_dir_handles
                .fetch_add(1, Ordering::SeqCst);
        }
        Ok(sftp_ok(id))
    }
}

#[derive(Clone)]
struct MockSshSftpServer {
    shared: Arc<MockSshSftpShared>,
}

struct MockSshSftpHandler {
    shared: Arc<MockSshSftpShared>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    sftp_managed_channels: HashSet<ChannelId>,
    conn_active_sessions: Arc<AtomicUsize>,
    shell_channel: Option<ChannelId>,
}

impl server::Server for MockSshSftpServer {
    type Handler = MockSshSftpHandler;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self::Handler {
        MockSshSftpHandler {
            shared: Arc::clone(&self.shared),
            channels: HashMap::new(),
            sftp_managed_channels: HashSet::new(),
            conn_active_sessions: Arc::new(AtomicUsize::new(0)),
            shell_channel: None,
        }
    }
}

impl server::Handler for MockSshSftpHandler {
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
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let max = self.shared.max_sessions.load(Ordering::SeqCst);
        let current = self.conn_active_sessions.load(Ordering::SeqCst);
        if current >= max {
            self.shared
                .sftp_open_attempts
                .fetch_add(1, Ordering::SeqCst);
            drop(reply);
            return Ok(());
        }
        self.conn_active_sessions.fetch_add(1, Ordering::SeqCst);
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let target = format!("{host_to_connect}:{port_to_connect}");
        match TcpStream::connect(&target).await {
            Ok(mut upstream) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                });
            }
            Err(_) => {
                drop(reply);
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
        self.shell_channel = Some(channel);
        self.channels.remove(&channel);
        let _ = session.channel_success(channel);
        let banner = self.shared.initial_shell_banner.lock().unwrap().clone();
        if !banner.is_empty() {
            let _ = session.data(channel, banner);
        }
        let handle = session.handle();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        *self.shared.shell_output_tx.lock().unwrap() = Some(tx);
        tokio::spawn(async move {
            while let Some(chunk) = rx.recv().await {
                if handle.data(channel, chunk).await.is_err() {
                    break;
                }
            }
        });
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            self.shared
                .sftp_open_attempts
                .fetch_add(1, Ordering::SeqCst);
            if let Some(ch) = self.channels.remove(&channel_id) {
                self.sftp_managed_channels.insert(channel_id);
                let slot_guard = SessionSlotGuard(Arc::clone(&self.conn_active_sessions));
                let _ = session.channel_success(channel_id);
                let subsys = MockSftpSubsys {
                    shared: Arc::clone(&self.shared),
                    next_id: 0,
                    handles: HashMap::new(),
                    _slot_guard: slot_guard,
                };
                russh_sftp::server::run(ch.into_stream(), subsys).await;
                return Ok(());
            }
        }
        let _ = session.channel_failure(channel_id);
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.shell_channel == Some(channel) {
            self.shared
                .pty_received
                .lock()
                .unwrap()
                .extend_from_slice(data);
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.close(channel);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        if !self.sftp_managed_channels.remove(&channel) {
            let cur = self.conn_active_sessions.load(Ordering::SeqCst);
            if cur > 0 {
                self.conn_active_sessions.fetch_sub(1, Ordering::SeqCst);
            }
        }
        Ok(())
    }
}

async fn spawn_mock_ssh_sftp_server(dir: &Path, tag: &str, shared: Arc<MockSshSftpShared>) -> u16 {
    let key_path = dir.join(format!("mock_v061_{tag}_ed25519"));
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
    let key = russh::keys::load_secret_key(&key_path, None).unwrap();
    let config = Arc::new(server::Config {
        auth_rejection_time: Duration::from_millis(5),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![key],
        ..Default::default()
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut srv = MockSshSftpServer { shared };
    tokio::spawn(async move {
        let _ = srv.run_on_socket(config, &listener).await;
    });
    port
}

fn save_mock_host(
    store: &Store,
    label: &str,
    port: u16,
    protection_mode: HostProtectionMode,
) -> String {
    let h = store
        .save_host(&HostInput {
            id: None,
            label: label.into(),
            address: "127.0.0.1".into(),
            port,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some("tester".into()),
                strict_host_key_checking: Some(false),
                ..Default::default()
            },
            password: Some("testpw".into()),
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            environment: Some(HostEnvironment::Staging),
            protection_mode: Some(protection_mode),
            ..Default::default()
        })
        .unwrap();
    h.id
}

// =========================================================================
// Test 1 (M1): Local path completion truncation (>512 vs ==512), dirs_only, symlinks
// =========================================================================

#[tokio::test]
async fn m1_local_path_completion_truncation_dirs_only_and_symlinks() {
    let tmp = TempDirGuard::new("local-ac");
    let big_dir = tmp.0.join("big");
    let exact_dir = tmp.0.join("exact512");
    let mix_dir = tmp.0.join("mix");
    fs::create_dir_all(&big_dir).unwrap();
    fs::create_dir_all(&exact_dir).unwrap();
    fs::create_dir_all(&mix_dir).unwrap();

    for i in 0..550 {
        fs::write(big_dir.join(format!("f_{i:04}.txt")), b"x").unwrap();
    }
    for i in 0..512 {
        fs::write(exact_dir.join(format!("e_{i:04}.txt")), b"x").unwrap();
    }

    let sub = mix_dir.join("alpha_dir");
    fs::create_dir_all(&sub).unwrap();
    let reg = mix_dir.join("notes.txt");
    fs::write(&reg, b"hello").unwrap();
    let exe = mix_dir.join("run.sh");
    fs::write(&exe, b"#!/bin/sh\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&sub, mix_dir.join("link_to_dir")).unwrap();
        std::os::unix::fs::symlink(&reg, mix_dir.join("link_to_file")).unwrap();
    }

    let mgr = Arc::new(SessionManager::new());

    let sess = mgr
        .create_local_session(LocalPtyOptions {
            cwd: Some(tmp.0.display().to_string()),
            cols: 80,
            rows: 24,
            ..Default::default()
        })
        .unwrap();

    // > 512 entries => truncated = true, capped at 512
    let r_big = mgr
        .complete_session_path(
            &sess.session_id,
            big_dir.to_str().unwrap(),
            false,
            512,
            2000,
        )
        .await
        .unwrap();
    assert!(!r_big.fallback_to_shell);
    assert_eq!(r_big.entries.len(), 512);
    assert!(
        r_big.truncated,
        "550 entries with max_scan=512 must set truncated=true"
    );

    // == 512 entries => truncated = false
    let r_exact = mgr
        .complete_session_path(
            &sess.session_id,
            exact_dir.to_str().unwrap(),
            false,
            512,
            2000,
        )
        .await
        .unwrap();
    assert!(!r_exact.fallback_to_shell);
    assert_eq!(r_exact.entries.len(), 512);
    assert!(
        !r_exact.truncated,
        "exact 512 entries with max_scan=512 must NOT set truncated=true"
    );

    // dirs_only = true returns real dir + symlink-to-dir only
    let r_dirs = mgr
        .complete_session_path(&sess.session_id, mix_dir.to_str().unwrap(), true, 512, 2000)
        .await
        .unwrap();
    let dir_names: Vec<&str> = r_dirs.entries.iter().map(|e| e.name.as_str()).collect();
    assert!(dir_names.contains(&"alpha_dir"));
    #[cfg(unix)]
    assert!(dir_names.contains(&"link_to_dir"));
    assert!(!dir_names.contains(&"notes.txt"));
    assert!(!dir_names.contains(&"link_to_file"));

    // dirs_only = false includes executable flag & symlink flag
    let r_all = mgr
        .complete_session_path(
            &sess.session_id,
            mix_dir.to_str().unwrap(),
            false,
            512,
            2000,
        )
        .await
        .unwrap();
    let exe_entry = r_all.entries.iter().find(|e| e.name == "run.sh").unwrap();
    assert!(exe_entry.is_executable);
    #[cfg(unix)]
    {
        let link_dir = r_all
            .entries
            .iter()
            .find(|e| e.name == "link_to_dir")
            .unwrap();
        assert!(link_dir.is_symlink);
        assert!(link_dir.is_dir);
    }

    let _ = mgr.close_session(&sess.session_id);
}

// =========================================================================
// Test 2 (M1 & M2): Embedded SSH+SFTP server:
//   - >512 remote entries batched readdir + accurate truncated=true
//   - slow readdir timeout -> RawHandleGuard Drop closes remote dir handle (0 leaks)
//   - MaxSessions=1 unsupported epoch cache + reset on reconnect (ssh_conn_epoch++)
//   - Aux SFTP stat_session_path + read_session_text_preview (text, binary, >2MiB)
// =========================================================================

#[tokio::test]
async fn m1_and_m2_embedded_ssh_aux_sftp_timeout_handle_close_epoch_and_preview() {
    let tmp = TempDirGuard::new("mock-ssh-sftp");
    let paths = FlipPaths::from_data_dir(tmp.0.join("data"));
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let mgr = Arc::new(SessionManager::new());
    auto_accept_host_key_prompt(&mgr);

    let shared = MockSshSftpShared::new();
    shared.max_sessions.store(1, Ordering::SeqCst);
    let port = spawn_mock_ssh_sftp_server(&tmp.0, "aux", Arc::clone(&shared)).await;
    let host_id = save_mock_host(&store, "mock-sftp", port, HostProtectionMode::Standard);

    let sess = mgr
        .create_ssh_session(Arc::clone(&store), ssh_req_for_host(&host_id))
        .unwrap();
    wait_for_ssh_running(&mgr, &sess.session_id).await;

    let epoch1 = mgr.get_ssh_conn_epoch(&sess.session_id).unwrap();
    assert_eq!(epoch1, 1);

    // First Tab completion hits MaxSessions=1 rejection -> fallback_to_shell = true
    let r1 = mgr
        .complete_session_path(&sess.session_id, "/big", false, 512, 1500)
        .await
        .unwrap();
    assert!(r1.fallback_to_shell);
    assert_eq!(r1.ssh_conn_epoch, epoch1);
    let attempts_after_first = shared.sftp_open_attempts.load(Ordering::SeqCst);
    assert_eq!(attempts_after_first, 1);

    // Second Tab completion on SAME epoch must hit fast-path unsupported cache (0 extra channel attempts!)
    let r2 = mgr
        .complete_session_path(&sess.session_id, "/big", false, 512, 1500)
        .await
        .unwrap();
    assert!(r2.fallback_to_shell);
    assert_eq!(
        shared.sftp_open_attempts.load(Ordering::SeqCst),
        attempts_after_first,
        "MaxSessions=1 unsupported epoch cache must prevent repeated SFTP channel open storms"
    );

    // Now allow multiple sessions and reconnect -> ssh_conn_epoch increments and cache resets!
    shared.max_sessions.store(4, Ordering::SeqCst);
    mgr.reconnect_ssh_session(Arc::clone(&store), &sess.session_id)
        .unwrap();
    let mut epoch2 = epoch1;
    for _ in 0..120 {
        if let Ok(info) = mgr.get_session(&sess.session_id)
            && info.state == SessionState::Running
            && info.ssh_conn_epoch > epoch1
        {
            epoch2 = info.ssh_conn_epoch;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(epoch2 > epoch1, "reconnect must increment ssh_conn_epoch");

    // Batched readdir on /big (560 files) returns 512 entries with truncated=true and 0 leaked handles!
    let r_big = mgr
        .complete_session_path(&sess.session_id, "/big", false, 512, 2000)
        .await
        .unwrap();
    assert!(!r_big.fallback_to_shell);
    assert_eq!(r_big.ssh_conn_epoch, epoch2);
    assert_eq!(r_big.entries.len(), 512);
    assert!(r_big.truncated);
    assert_eq!(shared.open_dir_handles.load(Ordering::SeqCst), 0);
    assert!(shared.closed_dir_handles.load(Ordering::SeqCst) >= 1);

    // M2: stat_session_path & read_session_text_preview reuse the SAME Aux SFTP channel (no extra sftp_open_attempts)
    let attempts_before_m2 = shared.sftp_open_attempts.load(Ordering::SeqCst);
    let st_file = mgr
        .stat_session_path(&sess.session_id, "~/readme.txt")
        .await
        .unwrap();
    assert!(st_file.exists);
    assert!(!st_file.is_dir);
    assert_eq!(st_file.resolved_path, "/home/tester/readme.txt");

    let st_missing = mgr
        .stat_session_path(&sess.session_id, "/does/not/exist")
        .await
        .unwrap();
    assert!(!st_missing.exists);

    let prev = mgr
        .read_session_text_preview(&sess.session_id, "~/readme.txt", 2 * 1024 * 1024)
        .await
        .unwrap();
    assert!(prev.read_only);
    assert_eq!(prev.content, "line1\nline2\nline3\n");

    // Binary rejection (NUL bytes)
    let bin_err = mgr
        .read_session_text_preview(&sess.session_id, "~/bin.dat", 2 * 1024 * 1024)
        .await
        .unwrap_err();
    assert!(
        matches!(bin_err, FlipError::InvalidArgument(ref m) if m.contains("Binary")),
        "expected binary rejection, got {bin_err:?}"
    );

    // >2 MiB rejection
    let huge_err = mgr
        .read_session_text_preview(&sess.session_id, "~/huge.txt", 2 * 1024 * 1024)
        .await
        .unwrap_err();
    assert!(
        matches!(huge_err, FlipError::InvalidArgument(ref m) if m.contains("too large")),
        "expected size rejection, got {huge_err:?}"
    );

    assert_eq!(
        shared.sftp_open_attempts.load(Ordering::SeqCst),
        attempts_before_m2
    );

    // Slow readdir timeout cancellation -> RawHandleGuard Drop MUST asynchronously send SFTP close()!
    let closed_before = shared.closed_dir_handles.load(Ordering::SeqCst);
    shared.slow_readdir_ms.store(400, Ordering::SeqCst);
    let r_timeout = mgr
        .complete_session_path(&sess.session_id, "/big", false, 512, 100)
        .await
        .unwrap();
    assert!(r_timeout.fallback_to_shell);
    for _ in 0..40 {
        if shared.open_dir_handles.load(Ordering::SeqCst) == 0
            && shared.closed_dir_handles.load(Ordering::SeqCst) > closed_before
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        shared.open_dir_handles.load(Ordering::SeqCst),
        0,
        "RawHandleGuard Drop must close remote dir handle after timeout cancellation"
    );
    assert!(shared.closed_dir_handles.load(Ordering::SeqCst) > closed_before);

    let _ = mgr.close_session(&sess.session_id);
}

// =========================================================================
// Test 3 (M2 P1-04): MaxSessions=2 yield Aux SFTP + MaxSessions=1 explicit fallback refusal
// =========================================================================

#[tokio::test]
async fn m2_max_sessions_2_yield_aux_sftp_and_max_sessions_1_fallback_refusal() {
    let tmp = TempDirGuard::new("sftp-yield");
    let paths = FlipPaths::from_data_dir(tmp.0.join("data"));
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    let shared_max2 = MockSshSftpShared::new();
    shared_max2.max_sessions.store(2, Ordering::SeqCst);
    let port_max2 = spawn_mock_ssh_sftp_server(&tmp.0, "max2", Arc::clone(&shared_max2)).await;

    let shared_max1 = MockSshSftpShared::new();
    shared_max1.max_sessions.store(1, Ordering::SeqCst);
    let port_max1 = spawn_mock_ssh_sftp_server(&tmp.0, "max1", Arc::clone(&shared_max1)).await;

    let host_max2_id = save_mock_host(&store, "mock-max2", port_max2, HostProtectionMode::Standard);
    let host_max1_id = save_mock_host(&store, "mock-max1", port_max1, HostProtectionMode::Standard);

    let sess_mgr = Arc::new(SessionManager::new());
    auto_accept_host_key_prompt(&sess_mgr);
    let sftp_mgr = SftpManager::new();

    // --- Case A: MaxSessions=2 ---
    let req2 = ssh_req_for_host(&host_max2_id);
    let s2 = sess_mgr
        .create_ssh_session(Arc::clone(&store), req2.clone())
        .unwrap();
    wait_for_ssh_running(&sess_mgr, &s2.session_id).await;

    // Trigger Aux SFTP on channel #2
    let ac = sess_mgr
        .complete_session_path(&s2.session_id, "/home/tester", false, 64, 3000)
        .await
        .unwrap();
    assert!(!ac.fallback_to_shell);
    assert!(!ac.entries.is_empty());

    let (handle2, _, _) = sess_mgr
        .get_ssh_handle_with_epoch(&s2.session_id)
        .expect("live handle");

    // Without yielding Aux SFTP, channel #3 is rejected by MaxSessions=2 -> SFTP_REUSE_FALLBACK_REQUIRED
    let err_before_yield = sftp_mgr
        .open_sftp_session_with_options(
            Arc::clone(&store),
            req2.clone(),
            Some(Arc::clone(&handle2)),
            None,
            false,
            sess_mgr.make_prompt_requester(s2.session_id.clone()),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_before_yield, FlipError::PolicyDenied { ref code, .. } if code == "SFTP_REUSE_FALLBACK_REQUIRED"),
        "expected SFTP_REUSE_FALLBACK_REQUIRED before yielding Aux SFTP, got {err_before_yield:?}"
    );

    // Yield Aux SFTP -> frees channel #2!
    sess_mgr.release_aux_sftp(&s2.session_id).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let opened_after_yield = sftp_mgr
        .open_sftp_session_with_options(
            Arc::clone(&store),
            req2,
            Some(Arc::clone(&handle2)),
            None,
            false,
            sess_mgr.make_prompt_requester(s2.session_id.clone()),
        )
        .await
        .expect("opening inline SFTP after yielding Aux SFTP must succeed on channel #2");
    assert!(
        !opened_after_yield.used_independent_fallback,
        "must reuse existing SSH transport without independent fallback"
    );
    let _ = sftp_mgr.close_sftp_session(&opened_after_yield.sftp_id);
    let _ = sess_mgr.close_session(&s2.session_id);

    // --- Case B: MaxSessions=1 ---
    let req1 = ssh_req_for_host(&host_max1_id);
    let s1 = sess_mgr
        .create_ssh_session(Arc::clone(&store), req1.clone())
        .unwrap();
    wait_for_ssh_running(&sess_mgr, &s1.session_id).await;

    let (handle1, _, _) = sess_mgr
        .get_ssh_handle_with_epoch(&s1.session_id)
        .expect("live handle");

    // allow_independent_fallback = false MUST refuse silently opening a second SSH connection
    let err_max1 = sftp_mgr
        .open_sftp_session_with_options(
            Arc::clone(&store),
            req1.clone(),
            Some(Arc::clone(&handle1)),
            None,
            false,
            sess_mgr.make_prompt_requester(s1.session_id.clone()),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_max1, FlipError::PolicyDenied { ref code, .. } if code == "SFTP_REUSE_FALLBACK_REQUIRED"),
        "expected SFTP_REUSE_FALLBACK_REQUIRED on MaxSessions=1, got {err_max1:?}"
    );

    // Mismatched expected_identity_hash MUST block independent fallback
    let err_mismatch = sftp_mgr
        .open_sftp_session_with_options(
            Arc::clone(&store),
            req1.clone(),
            Some(Arc::clone(&handle1)),
            Some("deadbeef-wrong-identity-hash".into()),
            true,
            sess_mgr.make_prompt_requester(s1.session_id.clone()),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_mismatch, FlipError::PolicyDenied { ref code, .. } if code == "SFTP_IDENTITY_MISMATCH"),
        "expected SFTP_IDENTITY_MISMATCH, got {err_mismatch:?}"
    );

    // Explicit user-confirmed allow_independent_fallback = true succeeds on a fresh connection
    let opened_fallback = sftp_mgr
        .open_sftp_session_with_options(
            Arc::clone(&store),
            req1,
            Some(Arc::clone(&handle1)),
            None,
            true,
            sess_mgr.make_prompt_requester(s1.session_id.clone()),
        )
        .await
        .expect("explicitly confirmed independent fallback must succeed");
    assert!(opened_fallback.used_independent_fallback);

    let _ = sftp_mgr.close_sftp_session(&opened_fallback.sftp_id);
    let _ = sess_mgr.close_session(&s1.session_id);
}

// =========================================================================
// Test 4 (M2 P1-03 + Local Safety): send_terminal_cd guards, validate_local_file_open_safe,
//                                   and read_local_text_preview_file
// =========================================================================

#[tokio::test]
async fn m2_safe_send_terminal_cd_and_local_file_open_and_preview_guards() {
    let tmp = TempDirGuard::new("cd-and-local-safe");
    let paths = FlipPaths::from_data_dir(tmp.0.join("data"));
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let mgr = Arc::new(SessionManager::new());
    auto_accept_host_key_prompt(&mgr);

    let shared = MockSshSftpShared::new();
    // Do NOT send OSC 133;A in banner yet so we can assert pre-idle rejection
    *shared.initial_shell_banner.lock().unwrap() = b"plain-prompt$ ".to_vec();
    let port = spawn_mock_ssh_sftp_server(&tmp.0, "cd", Arc::clone(&shared)).await;

    // 1) StrictReadonly host blocks send_terminal_cd
    let ro_host = save_mock_host(&store, "ro-host", port, HostProtectionMode::StrictReadonly);
    let ro_sess = mgr
        .create_ssh_session(Arc::clone(&store), ssh_req_for_host(&ro_host))
        .unwrap();
    wait_for_ssh_running(&mgr, &ro_sess.session_id).await;
    let err_ro = mgr
        .send_terminal_cd(&ro_sess.session_id, "/tmp")
        .unwrap_err();
    assert!(
        matches!(err_ro, FlipError::PolicyDenied { ref code, .. } if code == "HOST_STRICT_READONLY_DENIED"),
        "expected HOST_STRICT_READONLY_DENIED, got {err_ro:?}"
    );
    let _ = mgr.close_session(&ro_sess.session_id);

    // 2) Guarded host blocks until temporarily unlocked, then enforces idle prompt, alt screen & quoting
    let g_host = save_mock_host(&store, "guarded-host", port, HostProtectionMode::Guarded);
    let g_sess = mgr
        .create_ssh_session(Arc::clone(&store), ssh_req_for_host(&g_host))
        .unwrap();
    wait_for_ssh_running(&mgr, &g_sess.session_id).await;

    // Control characters rejected before anything else
    assert!(matches!(
        mgr.send_terminal_cd(&g_sess.session_id, ""),
        Err(FlipError::InvalidArgument(_))
    ));
    assert!(matches!(
        mgr.send_terminal_cd(&g_sess.session_id, "/tmp\nrm -rf /"),
        Err(FlipError::InvalidArgument(_))
    ));
    assert!(matches!(
        mgr.send_terminal_cd(&g_sess.session_id, "/tmp\x1b[31m"),
        Err(FlipError::InvalidArgument(_))
    ));

    // Un-unlocked Guarded rejected
    let err_guarded = mgr
        .send_terminal_cd(&g_sess.session_id, "/tmp")
        .unwrap_err();
    assert!(
        matches!(err_guarded, FlipError::PolicyDenied { ref code, .. } if code == "HOST_PROTECTED_DENIED"),
        "expected HOST_PROTECTED_DENIED, got {err_guarded:?}"
    );

    // Unlock Guarded session -> still rejected because OSC 133;A hasn't arrived yet!
    mgr.grant_temp_unlock(&g_sess.session_id, 600).unwrap();
    let err_not_idle = mgr
        .send_terminal_cd(&g_sess.session_id, "/tmp")
        .unwrap_err();
    assert!(
        matches!(err_not_idle, FlipError::PolicyDenied { ref code, .. } if code == "TERMINAL_CD_NOT_IDLE"),
        "expected TERMINAL_CD_NOT_IDLE before OSC 133;A, got {err_not_idle:?}"
    );

    // Emit OSC 133;A (idle shell prompt ready) and wait briefly for SessionManager reader loop to parse it
    shared.send_shell_output(b"\x1b]133;A\x07$ ");
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Clear recorded PTY bytes and send safe POSIX single-quoted cd with space + single quote
    shared.pty_received.lock().unwrap().clear();
    mgr.send_terminal_cd(&g_sess.session_id, "/tmp/my 'dir'")
        .expect("idle unlocked prompt must allow safe send_terminal_cd");
    tokio::time::sleep(Duration::from_millis(80)).await;
    let sent = String::from_utf8_lossy(&shared.pty_received.lock().unwrap()).to_string();
    assert_eq!(sent, "cd -- '/tmp/my '\\''dir'\\'''\n");

    // Emit fresh prompt, then type dirty uncommitted input without Enter -> send_terminal_cd blocked!
    shared.send_shell_output(b"\x1b]133;A\x07$ ");
    tokio::time::sleep(Duration::from_millis(60)).await;
    mgr.send_input(&g_sess.session_id, b"echo hello".to_vec())
        .unwrap();
    let err_dirty = mgr
        .send_terminal_cd(&g_sess.session_id, "/tmp")
        .unwrap_err();
    assert!(
        matches!(err_dirty, FlipError::PolicyDenied { ref code, .. } if code == "TERMINAL_CD_NOT_IDLE"),
        "dirty prompt must block send_terminal_cd, got {err_dirty:?}"
    );

    // Emit fresh prompt then enter alternate screen (\x1b[?1049h) -> send_terminal_cd blocked!
    shared.send_shell_output(b"\x1b]133;A\x07\x1b[?1049h");
    tokio::time::sleep(Duration::from_millis(80)).await;
    let err_alt = mgr
        .send_terminal_cd(&g_sess.session_id, "/tmp")
        .unwrap_err();
    assert!(
        matches!(err_alt, FlipError::PolicyDenied { ref code, .. } if code == "TERMINAL_CD_NOT_IDLE"),
        "alt screen must block send_terminal_cd, got {err_alt:?}"
    );
    let _ = mgr.close_session(&g_sess.session_id);

    // 3) Local file open safety checks (`validate_local_file_open_safe`) & local preview checks
    let safe_txt = tmp.0.join("report.txt");
    fs::write(&safe_txt, "hello\nworld\n").unwrap();
    let canon = validate_local_file_open_safe(safe_txt.to_str().unwrap()).unwrap();
    assert_eq!(canon, fs::canonicalize(&safe_txt).unwrap());

    let sh_file = tmp.0.join("deploy.sh");
    fs::write(&sh_file, "#!/bin/sh\necho hi\n").unwrap();
    assert!(matches!(
        validate_local_file_open_safe(sh_file.to_str().unwrap()),
        Err(FlipError::PolicyDenied { ref code, .. }) if code == "LOCAL_OPEN_EXECUTABLE_BLOCKED"
    ));

    let exec_bin = tmp.0.join("plain_name_exec");
    fs::write(&exec_bin, "binary").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&exec_bin, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            validate_local_file_open_safe(exec_bin.to_str().unwrap()),
            Err(FlipError::PolicyDenied { ref code, .. }) if code == "LOCAL_OPEN_EXECUTABLE_BLOCKED"
        ));

        // Benign-looking symlink pointing to dangerous .sh script MUST be blocked via canonicalize!
        let sneaky_link = tmp.0.join("harmless.txt");
        std::os::unix::fs::symlink(&sh_file, &sneaky_link).unwrap();
        assert!(matches!(
            validate_local_file_open_safe(sneaky_link.to_str().unwrap()),
            Err(FlipError::PolicyDenied { ref code, .. }) if code == "LOCAL_OPEN_EXECUTABLE_BLOCKED"
        ));
    }

    // Local text preview checks
    let lp = read_local_text_preview_file(safe_txt.to_str().unwrap(), 2 * 1024 * 1024).unwrap();
    assert!(lp.read_only);
    assert_eq!(lp.content, "hello\nworld\n");

    let local_bin = tmp.0.join("blob.bin");
    fs::write(&local_bin, [0u8, 1, 2, 3]).unwrap();
    assert!(matches!(
        read_local_text_preview_file(local_bin.to_str().unwrap(), 2 * 1024 * 1024),
        Err(FlipError::InvalidArgument(_))
    ));
}

// =========================================================================
// Test 5 (M2 P1-05): Ephemeral Loopback Port Forward:
//   - Loopback-only host validation & normalization
//   - Two sibling SSH sessions on same host isolated by (session_id, ssh_conn_epoch, host, port)
//   - Stopping session A's forward NEVER disconnects session A's borrowed SSH handle
//     and leaves session B's forward alive
//   - Excluded from `list_states()` and `suspend_rules_for_host()`
//   - Stale-epoch reaper stops previous epoch rules cleanly
// =========================================================================

#[tokio::test]
async fn m2_ephemeral_loopback_forward_borrowed_handle_isolation_and_reaper() {
    // 1) Host normalization & loopback-only enforcement
    assert_eq!(
        normalize_ephemeral_remote_loopback_host("localhost").unwrap(),
        "127.0.0.1"
    );
    assert_eq!(
        normalize_ephemeral_remote_loopback_host("0.0.0.0").unwrap(),
        "127.0.0.1"
    );
    assert_eq!(
        normalize_ephemeral_remote_loopback_host("127.0.0.1").unwrap(),
        "127.0.0.1"
    );
    assert_eq!(
        normalize_ephemeral_remote_loopback_host("[::1]").unwrap(),
        "::1"
    );
    assert_eq!(
        normalize_ephemeral_remote_loopback_host("::").unwrap(),
        "::1"
    );
    assert!(normalize_ephemeral_remote_loopback_host("10.0.0.5").is_err());
    assert!(normalize_ephemeral_remote_loopback_host("example.com").is_err());

    // 2) Local TCP echo service + Embedded russh server supporting direct-tcpip
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let mut resp = b"ECHO:".to_vec();
                    resp.extend_from_slice(&buf[..n]);
                    let _ = sock.write_all(&resp).await;
                }
            });
        }
    });

    let tmp = TempDirGuard::new("ephemeral-pf");
    let paths = FlipPaths::from_data_dir(tmp.0.join("data"));
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let shared = MockSshSftpShared::new();
    let port = spawn_mock_ssh_sftp_server(&tmp.0, "pf", Arc::clone(&shared)).await;
    let host_id = save_mock_host(&store, "mock-pf", port, HostProtectionMode::Standard);

    let sess_mgr = Arc::new(SessionManager::new());
    auto_accept_host_key_prompt(&sess_mgr);
    let pf_mgr = PortForwardManager::new();

    // Open TWO sibling SSH sessions on the SAME host
    let req = ssh_req_for_host(&host_id);
    let sess_a = sess_mgr
        .create_ssh_session(Arc::clone(&store), req.clone())
        .unwrap();
    let sess_b = sess_mgr
        .create_ssh_session(Arc::clone(&store), req)
        .unwrap();
    wait_for_ssh_running(&sess_mgr, &sess_a.session_id).await;
    wait_for_ssh_running(&sess_mgr, &sess_b.session_id).await;

    let (handle_a, epoch_a, _) = sess_mgr
        .get_ssh_handle_with_epoch(&sess_a.session_id)
        .unwrap();
    let (handle_b, epoch_b, _) = sess_mgr
        .get_ssh_handle_with_epoch(&sess_b.session_id)
        .unwrap();

    // Concurrent double-click check: `127.0.0.1` and `localhost` racing in parallel must deduplicate to 1 forward!
    let (res_a1, res_a2) = tokio::join!(
        pf_mgr.start_ephemeral_local_forward(
            sess_a.session_id.clone(),
            epoch_a,
            Some(host_id.clone()),
            Arc::clone(&handle_a),
            "127.0.0.1",
            echo_port,
        ),
        pf_mgr.start_ephemeral_local_forward(
            sess_a.session_id.clone(),
            epoch_a,
            Some(host_id.clone()),
            Arc::clone(&handle_a),
            "localhost",
            echo_port,
        )
    );
    let fw_a1 = res_a1.unwrap();
    let fw_a2 = res_a2.unwrap();
    assert_eq!(fw_a1.rule_id, fw_a2.rule_id);
    assert_eq!(fw_a1.local_port, fw_a2.local_port);
    assert_eq!(
        pf_mgr
            .list_ephemeral_forwards_for_session(&sess_a.session_id)
            .len(),
        1
    );

    // Sibling session B gets its own isolated ephemeral rule & port!
    let fw_b = pf_mgr
        .start_ephemeral_local_forward(
            sess_b.session_id.clone(),
            epoch_b,
            Some(host_id.clone()),
            Arc::clone(&handle_b),
            "localhost",
            echo_port,
        )
        .await
        .unwrap();
    assert_ne!(fw_a1.rule_id, fw_b.rule_id);
    assert_ne!(fw_a1.local_port, fw_b.local_port);

    // Verify end-to-end TCP forwarding through both tunnels
    async fn probe_echo(port: u16, msg: &[u8]) -> Vec<u8> {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(msg).await.unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        buf[..n].to_vec()
    }
    assert_eq!(
        probe_echo(fw_a1.local_port, b"PING_A").await,
        b"ECHO:PING_A"
    );
    assert_eq!(probe_echo(fw_b.local_port, b"PING_B").await, b"ECHO:PING_B");

    // Excluded from persistent `list_states()` and `suspend_rules_for_host()`
    assert!(pf_mgr.list_states().is_empty());
    let suspended = pf_mgr
        .suspend_rules_for_host(&host_id, "test suspend")
        .await;
    assert!(suspended.is_empty());
    assert_eq!(
        pf_mgr
            .list_ephemeral_forwards_for_session(&sess_a.session_id)
            .len(),
        1
    );
    assert_eq!(
        pf_mgr
            .list_ephemeral_forwards_for_session(&sess_b.session_id)
            .len(),
        1
    );

    // Stopping session A's ephemeral forwards MUST NOT disconnect handle_a and MUST leave session B alive!
    let stopped_a = pf_mgr
        .stop_ephemeral_rules_for_session(&sess_a.session_id, "session A closed")
        .await;
    assert_eq!(stopped_a.len(), 1);
    assert!(
        pf_mgr
            .list_ephemeral_forwards_for_session(&sess_a.session_id)
            .is_empty()
    );
    assert!(
        !handle_a.is_closed(),
        "Stopping borrowed ephemeral PF MUST NEVER disconnect the terminal's SSH handle!"
    );
    assert!(
        TcpStream::connect(("127.0.0.1", fw_a1.local_port))
            .await
            .is_err()
    );
    assert_eq!(
        probe_echo(fw_b.local_port, b"STILL_ALIVE").await,
        b"ECHO:STILL_ALIVE"
    );

    // Stale-epoch reaper cleans up session B's forward when epoch advances, again without closing handle_b!
    let stopped_b = pf_mgr
        .stop_ephemeral_rules_for_session_stale_epochs(
            &sess_b.session_id,
            epoch_b + 1,
            "epoch rotated",
        )
        .await;
    assert_eq!(stopped_b.len(), 1);
    assert!(
        pf_mgr
            .list_ephemeral_forwards_for_session(&sess_b.session_id)
            .is_empty()
    );
    assert!(!handle_b.is_closed());
    assert!(
        TcpStream::connect(("127.0.0.1", fw_b.local_port))
            .await
            .is_err()
    );

    echo_task.abort();
    let _ = sess_mgr.close_session(&sess_a.session_id);
    let _ = sess_mgr.close_session(&sess_b.session_id);
}
