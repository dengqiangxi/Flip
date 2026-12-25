use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flip_core::keychain::InMemoryKeychain;
use flip_core::mcp::control::{McpApprovalDecision, McpApprovalKind, McpRuntime};
use flip_core::mcp::proxy::FlipMcpProxy;
use flip_core::paths::FlipPaths;
use flip_core::pf::PortForwardManager;
use flip_core::session::{SessionManager, SessionState};
use flip_core::sftp::{
    DEFAULT_EDITOR_MAX_BYTES, MAX_SAFE_INTEGRITY_BYTES, SftpManager, WriteRemoteTextResult,
};
use flip_core::ssh::types::{AuthPromptKind, AuthPromptResponse, SshConnectRequest};
use flip_core::store::entities::{GroupInput, HostEnvironment, HostInput, SshConfigData};
use flip_core::store::{Store, new_uuid_v7};
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, ClientCapabilities, ClientConfig, Implementation};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use russh_sftp::client::SftpSession;
use russh_sftp::extensions;
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, SftpString,
    Status, StatusCode, Version,
};
use russh_sftp::server::Handler as SftpHandler;
use tokio::net::TcpListener;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = PathBuf::from(format!("/tmp/fl-{prefix}-{}", new_uuid_v7()));
        let _ = std::fs::create_dir_all(&p);
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// =========================================================================
// Fault-Injecting Wire-Level Mock SFTP Server
// =========================================================================

#[derive(Debug, Clone)]
enum MockNode {
    File {
        data: Vec<u8>,
        mode: u32,
        mtime: u32,
    },
    Dir {
        mode: u32,
        mtime: u32,
    },
    Symlink {
        target: String,
    },
}

impl MockNode {
    fn to_attrs(&self) -> FileAttributes {
        match self {
            MockNode::File { data, mode, mtime } => FileAttributes {
                size: Some(data.len() as u64),
                uid: Some(1000),
                user: None,
                gid: Some(1000),
                group: None,
                permissions: Some(0o100000 | (*mode & 0o7777)),
                atime: Some(*mtime),
                mtime: Some(*mtime),
            },
            MockNode::Dir { mode, mtime } => FileAttributes {
                size: Some(0),
                uid: Some(1000),
                user: None,
                gid: Some(1000),
                group: None,
                permissions: Some(0o040000 | (*mode & 0o7777)),
                atime: Some(*mtime),
                mtime: Some(*mtime),
            },
            MockNode::Symlink { target } => FileAttributes {
                size: Some(target.len() as u64),
                uid: Some(1000),
                user: None,
                gid: Some(1000),
                group: None,
                permissions: Some(0o120777),
                atime: Some(1_700_000_000),
                mtime: Some(1_700_000_000),
            },
        }
    }
}

#[derive(Debug, Clone)]
struct MockFs {
    nodes: BTreeMap<String, MockNode>,
    clock: u32,
    advertise_posix_rename: bool,
    unreadable_paths: Vec<String>,
    /// Mutate target path once when any `.flip-tmp-` file is closed (triggers Checkpoint 3)
    mutate_on_temp_close: Option<(String, Vec<u8>)>,
    /// Mutate target path once immediately after `posix_rename` succeeds (triggers Checkpoint 4)
    mutate_after_posix_rename: Option<(String, Vec<u8>)>,
}

impl MockFs {
    fn new() -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "/etc".into(),
            MockNode::Dir {
                mode: 0o755,
                mtime: 1_700_000_000,
            },
        );
        Self {
            nodes,
            clock: 1_700_000_010,
            advertise_posix_rename: true,
            unreadable_paths: Vec::new(),
            mutate_on_temp_close: None,
            mutate_after_posix_rename: None,
        }
    }

    fn tick(&mut self) -> u32 {
        self.clock += 1;
        self.clock
    }

    fn put_file(&mut self, path: &str, data: &[u8], mode: u32) {
        let mtime = self.tick();
        self.nodes.insert(
            path.to_string(),
            MockNode::File {
                data: data.to_vec(),
                mode,
                mtime,
            },
        );
    }

    fn put_symlink(&mut self, path: &str, target: &str) {
        self.nodes.insert(
            path.to_string(),
            MockNode::Symlink {
                target: target.to_string(),
            },
        );
    }

    fn get_file_bytes(&self, path: &str) -> Option<Vec<u8>> {
        match self.nodes.get(path) {
            Some(MockNode::File { data, .. }) => Some(data.clone()),
            _ => None,
        }
    }

    fn resolve(&self, path: &str) -> String {
        let mut cur = path.to_string();
        for _ in 0..8 {
            if let Some(MockNode::Symlink { target }) = self.nodes.get(&cur) {
                cur = target.clone();
            } else {
                break;
            }
        }
        cur
    }
}

struct MockSftpHandler {
    fs: Arc<Mutex<MockFs>>,
    next_id: u64,
    handles: HashMap<SftpHandle, (String, bool, Option<Vec<File>>)>,
}

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: String::new(),
        language_tag: String::new(),
    }
}

fn parse_two_strings(data: &[u8]) -> Option<(String, String)> {
    if data.len() < 4 {
        return None;
    }
    let l1 = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let rest = data.get(4..)?;
    if rest.len() < l1 + 4 {
        return None;
    }
    let s1 = String::from_utf8_lossy(&rest[..l1]).to_string();
    let rest2 = &rest[l1..];
    let l2 = u32::from_be_bytes([rest2[0], rest2[1], rest2[2], rest2[3]]) as usize;
    let s2 = String::from_utf8_lossy(rest2.get(4..4 + l2)?).to_string();
    Some((s1, s2))
}

impl SftpHandler for MockSftpHandler {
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
        if self.fs.lock().unwrap().advertise_posix_rename {
            exts.insert(extensions::POSIX_RENAME.to_string(), "1".to_string());
        }
        Ok(Version {
            version,
            extensions: exts,
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let st = self.fs.lock().unwrap();
        let node = st
            .nodes
            .get(&path.to_string())
            .ok_or(StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: node.to_attrs(),
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let st = self.fs.lock().unwrap();
        let resolved = st.resolve(&path.to_string());
        let node = st.nodes.get(&resolved).ok_or(StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: node.to_attrs(),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let path = self
            .handles
            .get(&handle)
            .map(|(p, _, _)| p.clone())
            .ok_or(StatusCode::Failure)?;
        self.stat(id, SftpString::from(path)).await
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let mut st = self.fs.lock().unwrap();
        let resolved = st.resolve(&path.to_string());
        let node = st.nodes.get_mut(&resolved).ok_or(StatusCode::NoSuchFile)?;
        if let MockNode::File { mode, .. } = node
            && let Some(p) = attrs.permissions
        {
            *mode = p & 0o7777;
        }
        Ok(ok_status(id))
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let st = self.fs.lock().unwrap();
        let resolved = st.resolve(&path.to_string());
        Ok(Name {
            id,
            files: vec![File::dummy(resolved)],
        })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let raw = filename.to_string();
        let is_write = pflags.contains(OpenFlags::WRITE) || pflags.contains(OpenFlags::CREATE);
        let resolved = {
            let mut st = self.fs.lock().unwrap();
            let resolved = st.resolve(&raw);
            if !is_write
                && st
                    .unreadable_paths
                    .iter()
                    .any(|u| u == &resolved || u == &raw)
            {
                return Err(StatusCode::PermissionDenied);
            }
            if is_write {
                if pflags.contains(OpenFlags::EXCLUDE) && st.nodes.contains_key(&resolved) {
                    return Err(StatusCode::Failure);
                }
                let mode = attrs.permissions.map(|p| p & 0o7777).unwrap_or(0o600);
                let mtime = st.tick();
                if pflags.contains(OpenFlags::TRUNCATE) || !st.nodes.contains_key(&resolved) {
                    st.nodes.insert(
                        resolved.clone(),
                        MockNode::File {
                            data: Vec::new(),
                            mode,
                            mtime,
                        },
                    );
                }
            } else if !st.nodes.contains_key(&resolved) {
                return Err(StatusCode::NoSuchFile);
            }
            resolved
        };
        self.next_id += 1;
        let h = SftpHandle::from(format!("h{}", self.next_id));
        self.handles.insert(h.clone(), (resolved, is_write, None));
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
        let Some(MockNode::File { data, .. }) = st.nodes.get(&path) else {
            return Err(StatusCode::NoSuchFile);
        };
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
        let (path, _, _) = self
            .handles
            .get(&handle)
            .cloned()
            .ok_or(StatusCode::Failure)?;
        let mut st = self.fs.lock().unwrap();
        let mtime = st.tick();
        let Some(MockNode::File {
            data: buf,
            mtime: fm,
            ..
        }) = st.nodes.get_mut(&path)
        else {
            return Err(StatusCode::NoSuchFile);
        };
        let start = offset as usize;
        if buf.len() < start + data.len() {
            buf.resize(start + data.len(), 0);
        }
        buf[start..start + data.len()].copy_from_slice(&data);
        *fm = mtime;
        Ok(ok_status(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        if let Some((path, is_write, _)) = self.handles.remove(&handle)
            && is_write
            && path.contains(".flip-tmp-")
        {
            let mut st = self.fs.lock().unwrap();
            if let Some((target, mutated)) = st.mutate_on_temp_close.take() {
                st.put_file(&target, &mutated, 0o640);
            }
        }
        Ok(ok_status(id))
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        let mut st = self.fs.lock().unwrap();
        if st.nodes.remove(&filename.to_string()).is_some() {
            Ok(ok_status(id))
        } else {
            Err(StatusCode::NoSuchFile)
        }
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        let mut st = self.fs.lock().unwrap();
        let new_s = newpath.to_string();
        if st.nodes.contains_key(&new_s) {
            return Err(StatusCode::Failure);
        }
        let node = st
            .nodes
            .remove(&oldpath.to_string())
            .ok_or(StatusCode::NoSuchFile)?;
        st.nodes.insert(new_s, node);
        Ok(ok_status(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let dir = path.to_string().trim_end_matches('/').to_string();
        let prefix = if dir.is_empty() {
            "/".to_string()
        } else {
            format!("{dir}/")
        };
        let st = self.fs.lock().unwrap();
        let mut files = Vec::new();
        for (k, node) in &st.nodes {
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
        if request == extensions::POSIX_RENAME {
            let mut st = self.fs.lock().unwrap();
            if !st.advertise_posix_rename {
                return Err(StatusCode::OpUnsupported);
            }
            let (old, new) = parse_two_strings(&data).ok_or(StatusCode::BadMessage)?;
            let node = st.nodes.remove(&old).ok_or(StatusCode::NoSuchFile)?;
            st.nodes.insert(new.clone(), node);
            if let Some((target, corrupted)) = st.mutate_after_posix_rename.take()
                && target == new
            {
                st.put_file(&target, &corrupted, 0o640);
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
    let handler = MockSftpHandler {
        fs,
        next_id: 0,
        handles: HashMap::new(),
    };
    tokio::spawn(async move {
        russh_sftp::server::run(server_io, handler).await;
    });
    let session = SftpSession::new(client_io).await.expect("SftpSession");
    session.set_timeout(2);
    mgr.register_sftp_session(
        session,
        Some(store),
        Some(host_id.to_string()),
        label.to_string(),
        "/etc".into(),
    )
    .sftp_id
}

// =========================================================================
// Mock SSH Server that honors `run_command` wrapper markers & injects V4 edits
// =========================================================================

#[derive(Clone)]
struct VerifyMockConfig {
    exit_code: i32,
    /// Optional hook: mutate a MockFs file right when `verifyCommand` executes (simulates V4 edit before rollback!)
    on_verify_mutate: Option<(Arc<Mutex<MockFs>>, String, Vec<u8>)>,
}

#[derive(Clone)]
struct VerifyMockSshServer {
    cfg: Arc<Mutex<VerifyMockConfig>>,
}

struct VerifyMockSshHandler {
    cfg: Arc<Mutex<VerifyMockConfig>>,
    line_buf: String,
}

impl server::Server for VerifyMockSshServer {
    type Handler = VerifyMockSshHandler;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self::Handler {
        VerifyMockSshHandler {
            cfg: Arc::clone(&self.cfg),
            line_buf: String::new(),
        }
    }
}

impl server::Handler for VerifyMockSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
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
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let text = String::from_utf8_lossy(data);
        self.line_buf.push_str(&text);
        if self.line_buf.contains('\n') || self.line_buf.contains('\r') {
            let line = std::mem::take(&mut self.line_buf);
            // Parse Flip's `run_command_in_session_arc` wrapper:
            //   printf '\n__FS_%s__\n' '<marker_id>'; <cmd>; printf '\n__FE_%s__:%d\n' '<marker_id>' $?
            if let Some(idx) = line.find("__FS_%s__")
                && let Some(after_quote) = line[idx..].find("' '")
            {
                let rest = &line[idx + after_quote + 3..];
                if let Some(end_q) = rest.find('\'') {
                    let marker_id = &rest[..end_q];
                    let (exit_code, hook) = {
                        let mut guard = self.cfg.lock().unwrap();
                        (guard.exit_code, guard.on_verify_mutate.take())
                    };
                    if let Some((fs, target_path, v4_bytes)) = hook {
                        fs.lock().unwrap().put_file(&target_path, &v4_bytes, 0o640);
                    }
                    let output = format!(
                        "\r\n__FS_{marker_id}__\r\nverify_result={exit_code}\r\n__FE_{marker_id}__:{exit_code}\r\n$ "
                    );
                    let _ = session.data(channel, output.into_bytes());
                }
            }
        }
        Ok(())
    }
}

async fn start_verify_ssh_server(dir: &Path, cfg: Arc<Mutex<VerifyMockConfig>>) -> u16 {
    let key_path = dir.join(format!("verify_ed25519_{}", new_uuid_v7()));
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
        let mut srv = VerifyMockSshServer { cfg };
        let _ = srv.run_on_socket(config, &listener).await;
    });
    port
}

async fn connect_verify_ssh(
    sessions: &Arc<SessionManager>,
    store: &Arc<Store>,
    host_id: &str,
) -> String {
    let mut auth_rx = sessions.subscribe_prompts();
    let sessions_auth = Arc::clone(sessions);
    let auth_task = tokio::spawn(async move {
        while let Ok(Ok(req)) = tokio::time::timeout(Duration::from_secs(3), auth_rx.recv()).await {
            match req.kind {
                AuthPromptKind::Fingerprint { .. } | AuthPromptKind::FingerprintChanged { .. } => {
                    let _ = sessions_auth.respond_auth_prompt(
                        &req.request_id,
                        AuthPromptResponse::HostKeyDecision {
                            accept: true,
                            replace_existing: true,
                        },
                    );
                }
                AuthPromptKind::Password { .. } => {
                    let _ = sessions_auth.respond_auth_prompt(
                        &req.request_id,
                        AuthPromptResponse::Password {
                            password: "pw".into(),
                        },
                    );
                }
                _ => {}
            }
        }
    });

    let info = sessions
        .create_ssh_session(
            Arc::clone(store),
            SshConnectRequest {
                host_id: Some(host_id.into()),
                strict_host_key_checking: Some(false),
                auto_reconnect: Some(false),
                enable_shell_integration: false,
                cols: 100,
                rows: 30,
                ..Default::default()
            },
        )
        .expect("create_ssh_session");
    let sid = info.session_id.clone();
    for _ in 0..80 {
        if let Ok(cur) = sessions.get_session(&sid)
            && cur.state == SessionState::Running
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    auth_task.abort();
    assert_eq!(
        sessions.get_session(&sid).unwrap().state,
        SessionState::Running
    );
    sid
}

fn tool_params(name: &str, args: serde_json::Value) -> CallToolRequestParams {
    let mut params = CallToolRequestParams::new(name.to_string());
    if let Some(map) = args.as_object() {
        params = params.with_arguments(map.clone());
    }
    params
}

fn extract_tool_json(res: &rmcp::model::CallToolResult) -> (bool, serde_json::Value) {
    let is_err = res.is_error.unwrap_or(false);
    let txt = res
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.as_str())
        .unwrap_or("{}");
    let val = serde_json::from_str(txt).unwrap_or_else(|_| serde_json::json!({ "raw": txt }));
    (is_err, val)
}

async fn setup_authorized_mcp(
    tmp_dir: &Path,
) -> (
    Arc<Store>,
    Arc<SessionManager>,
    Arc<SftpManager>,
    Arc<McpRuntime>,
    rmcp::service::RunningService<rmcp::RoleClient, ClientConfig>,
    tokio::task::JoinHandle<()>,
) {
    let paths = FlipPaths::from_data_dir(tmp_dir.to_path_buf());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let mut cfg = store.get_settings().unwrap();
    cfg.mcp.server_enabled = true;
    cfg.mcp.approval_policy = "strict".into();
    cfg.mcp.approval_timeout_secs = 10;
    store.save_settings(&cfg).unwrap();

    let sessions = Arc::new(SessionManager::new());
    let sftp = Arc::new(SftpManager::new());
    let pf = Arc::new(PortForwardManager::new());
    let mcp = McpRuntime::new(
        Arc::clone(&store),
        paths.data_dir.clone(),
        Arc::clone(&sessions),
        Arc::clone(&sftp),
        Arc::clone(&pf),
    );
    let _ctrl = mcp.start_control_server().await.unwrap();

    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let proxy = FlipMcpProxy::new_stdio(paths.data_dir.clone());
    let server_task = tokio::spawn(async move {
        let running = proxy.serve(server_io).await.expect("serve");
        let _ = running.waiting().await;
    });
    let client = ClientConfig::new(
        ClientCapabilities::default(),
        Implementation::new("t3-agent", "1.0.0"),
    )
    .serve(client_io)
    .await
    .expect("client connect");

    let all_scopes: Vec<String> = vec![
        "hosts:read",
        "sessions:read",
        "sessions:write",
        "sessions:exec",
        "sftp:read",
        "sftp:write",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    let mut rx = mcp.subscribe_approvals();
    let mcp_a = Arc::clone(&mcp);
    let auth_t = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        mcp_a.respond_approval(
            &req.request_id,
            McpApprovalDecision {
                approved: true,
                granted_scopes: all_scopes,
                allow_session_prefix: None,
                trust_client_for_run: false,
                ..Default::default()
            },
        );
    });
    let r = client
        .call_tool(tool_params("list_hosts", serde_json::json!({})))
        .await
        .unwrap();
    auth_t.await.unwrap();
    assert!(!extract_tool_json(&r).0);

    (store, sessions, sftp, mcp, client, server_task)
}

// =========================================================================
// T3-1: sftp_write_file bounds (>4 MiB / read fail) & 5-point integrity
// =========================================================================

#[tokio::test]
async fn t3_1_sftp_write_file_bounds_and_five_point_integrity() {
    let tmp = TempDirGuard::new("p4-t3-1");
    let (store, _sessions, sftp, mcp, client, server_task) =
        setup_authorized_mcp(&tmp.0.join("data")).await;

    let host = store
        .save_host(&HostInput {
            id: None,
            label: "web-01".into(),
            address: "10.0.0.1".into(),
            port: 22,
            ssh_config: SshConfigData::default(),
            environment: Some(HostEnvironment::Prod),
            ..Default::default()
        })
        .unwrap();

    let fs = Arc::new(Mutex::new(MockFs::new()));
    {
        let mut st = fs.lock().unwrap();
        st.put_file("/etc/huge.conf", &vec![b'A'; 4 * 1024 * 1024 + 128], 0o640);
        st.put_file("/etc/secret.conf", b"top-secret\n", 0o600);
        st.unreadable_paths.push("/etc/secret.conf".into());
        st.put_file("/etc/app.conf", b"version=1\n", 0o640);
        st.put_file("/etc/real.conf", b"real=1\n", 0o640);
        st.put_symlink("/etc/link.conf", "/etc/real.conf");
    }
    let sftp_id = spawn_mock_sftp(
        &sftp,
        Arc::clone(&store),
        &host.id,
        "web-01",
        Arc::clone(&fs),
    )
    .await;

    // A. Existing file > 4 MiB -> HARD BLOCK with FILE_TOO_LARGE_FOR_SAFE_OVERWRITE (no overwrite!)
    let (is_err, body) = extract_tool_json(
        &client
            .call_tool(tool_params(
                "sftp_write_file",
                serde_json::json!({
                    "sftpId": sftp_id,
                    "remotePath": "/etc/huge.conf",
                    "content": "tiny\n"
                }),
            ))
            .await
            .unwrap(),
    );
    assert!(
        is_err && body["code"] == "FILE_TOO_LARGE_FOR_SAFE_OVERWRITE",
        "got {body}"
    );
    assert_eq!(
        fs.lock()
            .unwrap()
            .get_file_bytes("/etc/huge.conf")
            .unwrap()
            .len(),
        4 * 1024 * 1024 + 128
    );

    // B. Existing file that fails read (permission denied) -> HARD BLOCK (NEVER treated as new file!)
    let (is_err, body) = extract_tool_json(
        &client
            .call_tool(tool_params(
                "sftp_write_file",
                serde_json::json!({
                    "sftpId": sftp_id,
                    "remotePath": "/etc/secret.conf",
                    "content": "clobbered\n"
                }),
            ))
            .await
            .unwrap(),
    );
    assert!(
        is_err,
        "unreadable existing file MUST be blocked, got {body}"
    );
    assert_eq!(
        fs.lock()
            .unwrap()
            .get_file_bytes("/etc/secret.conf")
            .unwrap(),
        b"top-secret\n"
    );

    // C. Checkpoint 2: Existing file modified V1 -> V2 while approval is pending -> CONFLICT_MODIFIED_DURING_APPROVAL
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_c = Arc::clone(&mcp);
        let fs_c = Arc::clone(&fs);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            // Concurrent external edit while approval dialog is open
            fs_c.lock()
                .unwrap()
                .put_file("/etc/app.conf", b"version=2-external\n", 0o640);
            mcp_c.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: vec![],
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    ..Default::default()
                },
            );
        });
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "sftp_write_file",
                    serde_json::json!({
                        "sftpId": sftp_id,
                        "remotePath": "/etc/app.conf",
                        "content": "version=3-mcp\n"
                    }),
                ))
                .await
                .unwrap(),
        );
        t.await.unwrap();
        assert!(
            is_err && body["code"] == "CONFLICT_MODIFIED_DURING_APPROVAL",
            "got {body}"
        );
        assert_eq!(
            fs.lock().unwrap().get_file_bytes("/etc/app.conf").unwrap(),
            b"version=2-external\n"
        );
    }

    // D. Checkpoint 2 (New file): Brand-new path created externally during approval -> CONFLICT_MODIFIED_DURING_APPROVAL
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_c = Arc::clone(&mcp);
        let fs_c = Arc::clone(&fs);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            fs_c.lock()
                .unwrap()
                .put_file("/etc/brand-new.conf", b"someone-created-first\n", 0o640);
            mcp_c.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: vec![],
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    ..Default::default()
                },
            );
        });
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "sftp_write_file",
                    serde_json::json!({
                        "sftpId": sftp_id,
                        "remotePath": "/etc/brand-new.conf",
                        "content": "mcp-new\n"
                    }),
                ))
                .await
                .unwrap(),
        );
        t.await.unwrap();
        assert!(
            is_err && body["code"] == "CONFLICT_MODIFIED_DURING_APPROVAL",
            "got {body}"
        );
        assert_eq!(
            fs.lock()
                .unwrap()
                .get_file_bytes("/etc/brand-new.conf")
                .unwrap(),
            b"someone-created-first\n"
        );
    }

    // E. Checkpoint 3: Modified right before posix_rename (when temp file closes) -> CONFLICT_MODIFIED_BEFORE_REPLACE
    {
        fs.lock().unwrap().mutate_on_temp_close = Some((
            "/etc/app.conf".into(),
            b"version=2b-just-before-rename\n".to_vec(),
        ));
        let mut rx = mcp.subscribe_approvals();
        let mcp_c = Arc::clone(&mcp);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            mcp_c.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: vec![],
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    ..Default::default()
                },
            );
        });
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "sftp_write_file",
                    serde_json::json!({
                        "sftpId": sftp_id,
                        "remotePath": "/etc/app.conf",
                        "content": "version=3-mcp\n"
                    }),
                ))
                .await
                .unwrap(),
        );
        t.await.unwrap();
        assert!(
            is_err && body["code"] == "CONFLICT_MODIFIED_BEFORE_REPLACE",
            "got {body}"
        );
        let st = fs.lock().unwrap();
        assert_eq!(
            st.get_file_bytes("/etc/app.conf").unwrap(),
            b"version=2b-just-before-rename\n"
        );
        // Temp file must have been cleaned up with zero residue
        assert!(!st.nodes.keys().any(|k| k.contains(".flip-tmp-")));
    }

    // F. Happy path on symlink: resolves real target, creates hidden .flip-bak.* backup (mode <= 0600), keeps symlink intact
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_c = Arc::clone(&mcp);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            mcp_c.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: vec![],
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    ..Default::default()
                },
            );
        });
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "sftp_write_file",
                    serde_json::json!({
                        "sftpId": sftp_id,
                        "remotePath": "/etc/link.conf",
                        "content": "real=2\n",
                        "backup": true
                    }),
                ))
                .await
                .unwrap(),
        );
        t.await.unwrap();
        assert!(!is_err, "symlink safe write failed: {body}");
        assert_eq!(body["resolvedPath"], "/etc/real.conf");
        let bak = body["backupPath"].as_str().expect("hidden backupPath");
        assert!(bak.contains("/.flip-bak.real.conf."), "got {bak}");
        let st = fs.lock().unwrap();
        assert!(matches!(
            st.nodes.get("/etc/link.conf"),
            Some(MockNode::Symlink { .. })
        ));
        assert_eq!(st.get_file_bytes("/etc/real.conf").unwrap(), b"real=2\n");
        assert_eq!(st.get_file_bytes(bak).unwrap(), b"real=1\n");
    }

    // G. Checkpoint 4: Post-replace SHA-256 mismatch -> SFTP_POST_WRITE_VERIFY_FAILED
    {
        fs.lock().unwrap().mutate_after_posix_rename =
            Some(("/etc/real.conf".into(), b"corrupted-by-disk\n".to_vec()));
        let mut rx = mcp.subscribe_approvals();
        let mcp_c = Arc::clone(&mcp);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            mcp_c.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: vec![],
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    ..Default::default()
                },
            );
        });
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "sftp_write_file",
                    serde_json::json!({
                        "sftpId": sftp_id,
                        "remotePath": "/etc/real.conf",
                        "content": "real=3\n",
                        "backup": false
                    }),
                ))
                .await
                .unwrap(),
        );
        t.await.unwrap();
        assert!(
            is_err && body["code"] == "SFTP_POST_WRITE_VERIFY_FAILED",
            "got {body}"
        );
    }

    // H. Oversized new payload > 4 MiB -> hard-blocked with FILE_TOO_LARGE_FOR_SAFE_OVERWRITE
    //    so Checkpoint 4 post-write SHA-256 verification can never be silently skipped.
    {
        let huge_payload = "x".repeat(MAX_SAFE_INTEGRITY_BYTES + 1);
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "sftp_write_file",
                    serde_json::json!({
                        "sftpId": sftp_id,
                        "remotePath": "/etc/new-huge.conf",
                        "content": huge_payload
                    }),
                ))
                .await
                .unwrap(),
        );
        assert!(
            is_err && body["code"] == "FILE_TOO_LARGE_FOR_SAFE_OVERWRITE",
            "expected oversized payload rejection, got {body}"
        );
        assert!(
            fs.lock()
                .unwrap()
                .get_file_bytes("/etc/new-huge.conf")
                .is_none()
        );
    }

    drop(client);
    server_task.abort();
}

// =========================================================================
// T3-2: sftp_patch_file 5-point checks & strict refusal of non-atomic fallback
// =========================================================================

#[tokio::test]
async fn t3_2_sftp_patch_file_integrity_and_forbids_non_atomic_fallback() {
    let tmp = TempDirGuard::new("p4-t3-2");
    let (store, _sessions, sftp, mcp, client, server_task) =
        setup_authorized_mcp(&tmp.0.join("data")).await;

    let dev_host = store
        .save_host(&HostInput {
            id: None,
            label: "dev-patch-01".into(),
            address: "10.0.0.2".into(),
            port: 22,
            ssh_config: SshConfigData::default(),
            environment: Some(HostEnvironment::Dev),
            ..Default::default()
        })
        .unwrap();

    // Even on a DEV host, MCP MUST strictly refuse non-atomic fallback when posix_rename is unsupported!
    let fs_no_posix = Arc::new(Mutex::new(MockFs::new()));
    {
        let mut st = fs_no_posix.lock().unwrap();
        st.advertise_posix_rename = false;
        st.put_file("/etc/nginx.conf", b"worker_processes 2;\n", 0o644);
    }
    let sftp_no_posix = spawn_mock_sftp(
        &sftp,
        Arc::clone(&store),
        &dev_host.id,
        "dev-patch-01",
        Arc::clone(&fs_no_posix),
    )
    .await;

    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_c = Arc::clone(&mcp);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            mcp_c.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: vec![],
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    ..Default::default()
                },
            );
        });
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "sftp_patch_file",
                    serde_json::json!({
                        "sftpId": sftp_no_posix,
                        "remotePath": "/etc/nginx.conf",
                        "oldText": "worker_processes 2;",
                        "newText": "worker_processes 4;"
                    }),
                ))
                .await
                .unwrap(),
        );
        t.await.unwrap();
        assert!(
            is_err && body["code"] == "SFTP_NON_ATOMIC_FORBIDDEN",
            "got {body}"
        );
        assert_eq!(
            fs_no_posix
                .lock()
                .unwrap()
                .get_file_bytes("/etc/nginx.conf")
                .unwrap(),
            b"worker_processes 2;\n"
        );
    }

    // Now test atomic server: clean patch succeeds with hidden backup, and mid-approval conflict is caught
    let fs_ok = Arc::new(Mutex::new(MockFs::new()));
    fs_ok
        .lock()
        .unwrap()
        .put_file("/etc/nginx.conf", b"worker_processes 2;\n", 0o640);
    let sftp_ok = spawn_mock_sftp(
        &sftp,
        Arc::clone(&store),
        &dev_host.id,
        "dev-patch-01",
        Arc::clone(&fs_ok),
    )
    .await;

    // Approval conflict
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_c = Arc::clone(&mcp);
        let fs_c = Arc::clone(&fs_ok);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            fs_c.lock()
                .unwrap()
                .put_file("/etc/nginx.conf", b"worker_processes 8;\n", 0o640);
            mcp_c.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: vec![],
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    ..Default::default()
                },
            );
        });
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "sftp_patch_file",
                    serde_json::json!({
                        "sftpId": sftp_ok,
                        "remotePath": "/etc/nginx.conf",
                        "oldText": "worker_processes 2;",
                        "newText": "worker_processes 4;"
                    }),
                ))
                .await
                .unwrap(),
        );
        t.await.unwrap();
        assert!(
            is_err && body["code"] == "CONFLICT_MODIFIED_DURING_APPROVAL",
            "got {body}"
        );
        assert_eq!(
            fs_ok
                .lock()
                .unwrap()
                .get_file_bytes("/etc/nginx.conf")
                .unwrap(),
            b"worker_processes 8;\n"
        );
    }

    // Empty edits array rejected before touching remote target or opening approval modal
    {
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "sftp_patch_file",
                    serde_json::json!({
                        "sftpId": sftp_ok,
                        "remotePath": "/etc/nginx.conf",
                        "edits": []
                    }),
                ))
                .await
                .unwrap(),
        );
        assert!(is_err && body["code"] == "INVALID_ARGUMENT", "got {body}");
    }

    // Patch expanding file beyond 4 MiB rejected with FILE_TOO_LARGE_FOR_SAFE_OVERWRITE
    {
        let huge_replacement = "y".repeat(MAX_SAFE_INTEGRITY_BYTES + 16);
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "sftp_patch_file",
                    serde_json::json!({
                        "sftpId": sftp_ok,
                        "remotePath": "/etc/nginx.conf",
                        "oldText": "worker_processes 8;",
                        "newText": huge_replacement
                    }),
                ))
                .await
                .unwrap(),
        );
        assert!(
            is_err && body["code"] == "FILE_TOO_LARGE_FOR_SAFE_OVERWRITE",
            "expected oversized patch rejection, got {body}"
        );
    }

    drop(client);
    server_task.abort();
}

// =========================================================================
// T3-3: broadcast_sftp_patch — abortOnPrecheckFail, ALL distinct Diff groups,
//       canary failFast + single-host rollback, & Checkpoint 5 rollback_aborted_conflict
// =========================================================================

#[tokio::test]
async fn t3_3_broadcast_sftp_patch_multi_diff_precheck_and_rollback_conflict() {
    let tmp = TempDirGuard::new("p4-t3-3");
    let (store, sessions, sftp, mcp, client, server_task) =
        setup_authorized_mcp(&tmp.0.join("data")).await;

    let verify_cfg_1 = Arc::new(Mutex::new(VerifyMockConfig {
        exit_code: 0,
        on_verify_mutate: None,
    }));
    let verify_cfg_2 = Arc::new(Mutex::new(VerifyMockConfig {
        exit_code: 0,
        on_verify_mutate: None,
    }));
    let verify_cfg_3 = Arc::new(Mutex::new(VerifyMockConfig {
        exit_code: 0,
        on_verify_mutate: None,
    }));
    let port1 = start_verify_ssh_server(&tmp.0, Arc::clone(&verify_cfg_1)).await;
    let port2 = start_verify_ssh_server(&tmp.0, Arc::clone(&verify_cfg_2)).await;
    let port3 = start_verify_ssh_server(&tmp.0, Arc::clone(&verify_cfg_3)).await;

    let grp = store
        .save_group(&GroupInput {
            id: None,
            label: "web-cluster".into(),
            parent_group_id: None,
            ssh_config: SshConfigData::default(),
            environment: Some(HostEnvironment::Prod),
            protection_mode: None,
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
        })
        .unwrap();

    let mut hosts = Vec::new();
    for (label, port) in [("node-1", port1), ("node-2", port2), ("node-3", port3)] {
        let h = store
            .save_host(&HostInput {
                id: None,
                label: label.into(),
                address: "127.0.0.1".into(),
                port,
                group_id: Some(grp.id.clone()),
                ssh_config: SshConfigData {
                    username: Some("ops".into()),
                    ..Default::default()
                },
                password: Some("pw".into()),
                ..Default::default()
            })
            .unwrap();
        hosts.push(h);
    }

    // Open live SSH sessions (used by verifyCommand) and live mock SFTP sessions
    let sid1 = connect_verify_ssh(&sessions, &store, &hosts[0].id).await;
    let sid2 = connect_verify_ssh(&sessions, &store, &hosts[1].id).await;
    let sid3 = connect_verify_ssh(&sessions, &store, &hosts[2].id).await;

    let fs1 = Arc::new(Mutex::new(MockFs::new()));
    let fs2 = Arc::new(Mutex::new(MockFs::new()));
    let fs3 = Arc::new(Mutex::new(MockFs::new()));
    fs1.lock().unwrap().put_file(
        "/etc/nginx.conf",
        b"server_name web;\nkeepalive_timeout 30;\n",
        0o640,
    );
    fs2.lock().unwrap().put_file(
        "/etc/nginx.conf",
        b"server_name web;\nkeepalive_timeout 30;\n",
        0o640,
    );
    // Node 3 initially fails pre-check (does not contain keepalive_timeout 30;)
    fs3.lock().unwrap().put_file(
        "/etc/nginx.conf",
        b"server_name edge;\nkeepalive_timeout 999;\n",
        0o640,
    );

    let _sftp1 = spawn_mock_sftp(
        &sftp,
        Arc::clone(&store),
        &hosts[0].id,
        "node-1",
        Arc::clone(&fs1),
    )
    .await;
    let _sftp2 = spawn_mock_sftp(
        &sftp,
        Arc::clone(&store),
        &hosts[1].id,
        "node-2",
        Arc::clone(&fs2),
    )
    .await;
    let _sftp3 = spawn_mock_sftp(
        &sftp,
        Arc::clone(&store),
        &hosts[2].id,
        "node-3",
        Arc::clone(&fs3),
    )
    .await;

    // A. Default abortOnPrecheckFail=true aborts ENTIRE cluster before approval when node-3 fails precheck
    {
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "broadcast_sftp_patch",
                    serde_json::json!({
                        "group": "web-cluster",
                        "remotePath": "/etc/nginx.conf",
                        "oldText": "keepalive_timeout 30;",
                        "newText": "keepalive_timeout 65;"
                    }),
                ))
                .await
                .unwrap(),
        );
        assert!(
            is_err && body["code"] == "PRECHECK_FAILED",
            "expected PRECHECK_FAILED, got {body}"
        );
        // Zero hosts modified!
        assert_eq!(
            fs1.lock()
                .unwrap()
                .get_file_bytes("/etc/nginx.conf")
                .unwrap(),
            b"server_name web;\nkeepalive_timeout 30;\n"
        );
    }

    // A2. Explicit abortOnPrecheckFail=false proceeds on ready subset and reports partial_success
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_c = Arc::clone(&mcp);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            mcp_c.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: vec![],
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    ..Default::default()
                },
            );
        });
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "broadcast_sftp_patch",
                    serde_json::json!({
                        "group": "web-cluster",
                        "remotePath": "/etc/nginx.conf",
                        "oldText": "keepalive_timeout 30;",
                        "newText": "keepalive_timeout 45;",
                        "abortOnPrecheckFail": false,
                        "strategy": "parallel",
                        "backup": false
                    }),
                ))
                .await
                .unwrap(),
        );
        t.await.unwrap();
        assert!(
            !is_err,
            "partial_success broadcast returned RPC err: {body}"
        );
        assert_eq!(body["rolloutStatus"], "partial_success", "got {body}");
        assert_eq!(body["summary"]["succeeded"], 2);
        assert_eq!(body["summary"]["precheckFailed"], 1);
        assert_eq!(body["failedHosts"].as_array().unwrap().len(), 1);
        // Reset node-1 & node-2 back to 30 for step B
        fs1.lock().unwrap().put_file(
            "/etc/nginx.conf",
            b"server_name web;\nkeepalive_timeout 30;\n",
            0o640,
        );
        fs2.lock().unwrap().put_file(
            "/etc/nginx.conf",
            b"server_name web;\nkeepalive_timeout 30;\n",
            0o640,
        );
    }

    // B. Multi-Diff Grouping: give node-3 different surrounding context so there are 2 distinct Diff groups!
    fs3.lock().unwrap().put_file(
        "/etc/nginx.conf",
        b"server_name canary-edge;\nkeepalive_timeout 30;\n",
        0o640,
    );
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_c = Arc::clone(&mcp);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            match req.detail {
                McpApprovalKind::ToolConfirm {
                    summary,
                    is_prod_target,
                    ..
                } => {
                    assert!(is_prod_target);
                    assert!(
                        summary.contains("2 distinct diff group(s)"),
                        "expected multi-diff header in summary:\n{summary}"
                    );
                    assert!(
                        summary.contains("=== Diff Group 1/2")
                            && summary.contains("=== Diff Group 2/2"),
                        "expected ALL distinct diff groups in summary:\n{summary}"
                    );
                    assert!(
                        summary.contains("node-1")
                            && summary.contains("node-2")
                            && summary.contains("node-3"),
                        "expected all host labels grouped in summary:\n{summary}"
                    );
                    assert!(
                        summary.contains("server_name web;")
                            && summary.contains("server_name canary-edge;"),
                        "expected BOTH distinct diff hunks in approval card:\n{summary}"
                    );
                }
                other => panic!("expected ToolConfirm, got {other:?}"),
            }
            mcp_c.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: vec![],
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    ..Default::default()
                },
            );
        });
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "broadcast_sftp_patch",
                    serde_json::json!({
                        "group": "web-cluster",
                        "remotePath": "/etc/nginx.conf",
                        "oldText": "keepalive_timeout 30;",
                        "newText": "keepalive_timeout 65;",
                        "strategy": "serial",
                        "backup": true
                    }),
                ))
                .await
                .unwrap(),
        );
        t.await.unwrap();
        assert!(!is_err, "multi-diff broadcast patch failed: {body}");
        assert_eq!(body["rolloutStatus"], "completed");
        assert_eq!(body["distinctDiffGroups"], 2);
        assert_eq!(body["summary"]["succeeded"], 3);
        assert_eq!(
            fs3.lock()
                .unwrap()
                .get_file_bytes("/etc/nginx.conf")
                .unwrap(),
            b"server_name canary-edge;\nkeepalive_timeout 65;\n"
        );
    }

    // C. Canary verifyCommand fails (exit 1) -> clean atomic single-host rollback + aborted_remaining_hosts
    verify_cfg_1.lock().unwrap().exit_code = 1;
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_c = Arc::clone(&mcp);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            mcp_c.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: vec![],
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    ..Default::default()
                },
            );
        });
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "broadcast_sftp_patch",
                    serde_json::json!({
                        "group": "web-cluster",
                        "remotePath": "/etc/nginx.conf",
                        "oldText": "keepalive_timeout 65;",
                        "newText": "keepalive_timeout BAD_CONFIG;",
                        "strategy": "canary",
                        "failFast": true,
                        "verifyCommand": "nginx -t",
                        "rollbackOnVerifyFail": true
                    }),
                ))
                .await
                .unwrap(),
        );
        t.await.unwrap();
        assert!(!is_err, "canary patch call returned RPC err: {body}");
        assert_eq!(
            body["rolloutStatus"], "aborted_remaining_hosts",
            "got {body}"
        );
        assert_eq!(body["summary"]["rolledBackSingleHost"], 1);
        assert_eq!(body["summary"]["abortedRemainingHosts"], 2);
        assert_eq!(body["results"][0]["status"], "rolled_back_single_host");
        assert_eq!(body["results"][0]["rolledBack"], true);
        // node-1 cleanly rolled back to keepalive_timeout 65; and node-2/node-3 untouched!
        assert_eq!(
            fs1.lock()
                .unwrap()
                .get_file_bytes("/etc/nginx.conf")
                .unwrap(),
            b"server_name web;\nkeepalive_timeout 65;\n"
        );
        assert_eq!(
            fs2.lock()
                .unwrap()
                .get_file_bytes("/etc/nginx.conf")
                .unwrap(),
            b"server_name web;\nkeepalive_timeout 65;\n"
        );
    }

    // D. Checkpoint 5 (Rollback Conflict): While verifyCommand runs on node-1, another operator modifies
    //    /etc/nginx.conf to V4 -> verify fails -> rollback MUST ABORT (`rollback_aborted_conflict`) & preserve V4!
    {
        let mut vc = verify_cfg_1.lock().unwrap();
        vc.exit_code = 1;
        vc.on_verify_mutate = Some((
            Arc::clone(&fs1),
            "/etc/nginx.conf".into(),
            b"server_name web;\n# V4_EXTERNAL_OPERATOR_HOTFIX\nkeepalive_timeout 120;\n".to_vec(),
        ));
    }
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_c = Arc::clone(&mcp);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            mcp_c.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: vec![],
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    ..Default::default()
                },
            );
        });
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "broadcast_sftp_patch",
                    serde_json::json!({
                        "group": "web-cluster",
                        "remotePath": "/etc/nginx.conf",
                        "oldText": "keepalive_timeout 65;",
                        "newText": "keepalive_timeout V3_PATCHED;",
                        "strategy": "canary",
                        "failFast": true,
                        "verifyCommand": "nginx -t",
                        "rollbackOnVerifyFail": true
                    }),
                ))
                .await
                .unwrap(),
        );
        t.await.unwrap();
        assert!(!is_err, "rollback conflict test RPC err: {body}");
        assert_eq!(
            body["rolloutStatus"], "rollback_aborted_conflict",
            "got {body}"
        );
        assert_eq!(body["summary"]["rollbackAbortedConflict"], 1);
        assert_eq!(body["results"][0]["status"], "rollback_aborted_conflict");
        assert_eq!(body["results"][0]["rolledBack"], false);
        assert_eq!(body["results"][0]["rollbackAbortedConflict"], true);
        assert!(body["results"][0]["backupPath"].as_str().is_some());
        // CRITICAL: V4 external hotfix was NOT clobbered by rollback!
        assert_eq!(
            fs1.lock()
                .unwrap()
                .get_file_bytes("/etc/nginx.conf")
                .unwrap(),
            b"server_name web;\n# V4_EXTERNAL_OPERATOR_HOTFIX\nkeepalive_timeout 120;\n"
        );
    }

    // E. Checkpoint 5 when external V4 edit grows remote file > 4 MiB -> MUST still report
    //    `rollback_aborted_conflict` (not `rollback_failed`) and preserve the oversized V4 file!
    fs1.lock().unwrap().put_file(
        "/etc/nginx.conf",
        b"server_name web;\nkeepalive_timeout 65;\n",
        0o640,
    );
    let huge_v4 = vec![b'V'; MAX_SAFE_INTEGRITY_BYTES + 128];
    {
        let mut vc = verify_cfg_1.lock().unwrap();
        vc.exit_code = 1;
        vc.on_verify_mutate = Some((Arc::clone(&fs1), "/etc/nginx.conf".into(), huge_v4.clone()));
    }
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_c = Arc::clone(&mcp);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            mcp_c.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: vec![],
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    ..Default::default()
                },
            );
        });
        let (is_err, body) = extract_tool_json(
            &client
                .call_tool(tool_params(
                    "broadcast_sftp_patch",
                    serde_json::json!({
                        "group": "web-cluster",
                        "remotePath": "/etc/nginx.conf",
                        "oldText": "keepalive_timeout 65;",
                        "newText": "keepalive_timeout V3_PATCHED_2;",
                        "strategy": "canary",
                        "failFast": true,
                        "verifyCommand": "nginx -t",
                        "rollbackOnVerifyFail": true
                    }),
                ))
                .await
                .unwrap(),
        );
        t.await.unwrap();
        assert!(!is_err, "oversized rollback conflict test RPC err: {body}");
        assert_eq!(
            body["rolloutStatus"], "rollback_aborted_conflict",
            "got {body}"
        );
        assert_eq!(body["results"][0]["status"], "rollback_aborted_conflict");
        assert_eq!(body["results"][0]["rollbackAbortedConflict"], true);
        assert_eq!(
            fs1.lock()
                .unwrap()
                .get_file_bytes("/etc/nginx.conf")
                .unwrap()
                .len(),
            huge_v4.len()
        );
    }

    let _ = sessions.close_session(&sid1);
    let _ = sessions.close_session(&sid2);
    let _ = sessions.close_session(&sid3);
    drop(client);
    server_task.abort();
}

// =========================================================================
// T3-4: Remote Editor Auto-Hidden Backup for PROD & UNKNOWN (max 5 rotation)
// =========================================================================

#[tokio::test]
async fn t3_4_editor_auto_hidden_backup_prod_and_unknown_with_rotation() {
    let tmp = TempDirGuard::new("p4-t3-4");
    let paths = FlipPaths::from_data_dir(tmp.0.join("data"));
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let sftp = Arc::new(SftpManager::new());

    // Default settings: auto_backup_on_edit = "prod_and_unknown", max_remote_backups_per_file = 5
    let settings = store.get_settings().unwrap();
    assert_eq!(settings.sftp.auto_backup_on_edit, "prod_and_unknown");
    assert_eq!(settings.sftp.max_remote_backups_per_file, 5);

    for (label, env, expect_backup) in [
        ("ed-prod", Some(HostEnvironment::Prod), true),
        ("ed-unknown", None, true),
        ("ed-staging", Some(HostEnvironment::Staging), false),
        ("ed-dev", Some(HostEnvironment::Dev), false),
    ] {
        let h = store
            .save_host(&HostInput {
                id: None,
                label: label.into(),
                address: "10.0.0.9".into(),
                port: 22,
                ssh_config: SshConfigData::default(),
                environment: env,
                ..Default::default()
            })
            .unwrap();
        let fs = Arc::new(Mutex::new(MockFs::new()));
        fs.lock()
            .unwrap()
            .put_file("/etc/cfg.toml", b"v=0\n", 0o640);
        let sid = spawn_mock_sftp(&sftp, Arc::clone(&store), &h.id, label, Arc::clone(&fs)).await;

        let mut last_mtime;
        let mut last_size;
        let mut last_sha;
        let initial = sftp
            .read_remote_text_file(&sid, "/etc/cfg.toml", DEFAULT_EDITOR_MAX_BYTES)
            .await
            .unwrap();
        last_mtime = initial.original_mtime;
        last_size = initial.original_size;
        last_sha = initial.original_sha256;

        let rounds = if env == Some(HostEnvironment::Prod) {
            7
        } else {
            1
        };
        for i in 1..=rounds {
            let res = sftp
                .write_remote_text_file_with_options(
                    &sid,
                    "/etc/cfg.toml",
                    &format!("v={i}\n"),
                    last_mtime,
                    Some(last_size),
                    last_sha.as_deref(),
                    false,
                    false,
                    false,
                )
                .await
                .unwrap();
            match res {
                WriteRemoteTextResult::Saved {
                    new_mtime,
                    new_size,
                    new_sha256,
                    backup_path,
                    ..
                } => {
                    assert_eq!(
                        backup_path.is_some(),
                        expect_backup,
                        "host {label} (env={env:?}) backup expectation mismatch"
                    );
                    if let Some(ref bp) = backup_path {
                        assert!(bp.contains("/.flip-bak.cfg.toml."), "got {bp}");
                    }
                    last_mtime = new_mtime;
                    last_size = new_size;
                    last_sha = new_sha256;
                }
                WriteRemoteTextResult::Conflict { .. } => panic!("unexpected conflict on {label}"),
            }
        }

        let st = fs.lock().unwrap();
        let bak_count = st
            .nodes
            .keys()
            .filter(|k| k.starts_with("/etc/.flip-bak.cfg.toml."))
            .count();
        if env == Some(HostEnvironment::Prod) {
            assert_eq!(bak_count, 5, "PROD editor backups must rotate to max 5");
        } else if expect_backup {
            assert_eq!(bak_count, 1);
        } else {
            assert_eq!(bak_count, 0);
        }
    }
}
