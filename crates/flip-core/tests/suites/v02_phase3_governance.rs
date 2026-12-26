use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

use flip_core::bundle::{
    ExportOptions, ImportStrategy, bundle_contains_prod_inventory, export_bundle,
    import_bundle_for_sync, import_bundle_with_options, preview_import_bundle,
};
use flip_core::error::FlipError;
use flip_core::keychain::InMemoryKeychain;
use flip_core::mcp::control::{McpApprovalDecision, McpApprovalKind, McpRuntime};
use flip_core::mcp::proxy::FlipMcpProxy;
use flip_core::mcp::store::{McpClientPolicy, ProdAccessPolicy};
use flip_core::paths::FlipPaths;
use flip_core::pf::PortForwardManager;
use flip_core::pty::LocalPtyOptions;
use flip_core::session::{AutomatedInputOrigin, SessionInputActor, SessionManager, SessionState};
use flip_core::sftp::{SftpManager, SftpSafeWriteOptions, SftpWriteCaller};
use flip_core::shell_integration::osc::{CommandBlock, CommandSource};
use flip_core::ssh::types::{AuthPromptKind, AuthPromptResponse, SshConnectRequest};
use flip_core::store::entities::{
    GroupInput, HostEnvironment, HostGovernanceUpdateItem, HostInput, HostProtectionMode,
    PortForwardRuleRecord, SnippetInput, SshConfigData,
};
use flip_core::store::{Store, new_uuid_v7};
use rmcp::ServiceExt;
use rmcp::model::{
    CallToolRequestParams, ClientCapabilities, ClientConfig, Implementation,
    ReadResourceRequestParams, ResourceContents,
};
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

// =========================================================================
// Minimal in-process Mock SSH Server (fast, deterministic, captures input)
// =========================================================================

#[derive(Clone)]
struct MockSshServer {
    received: Arc<Mutex<Vec<u8>>>,
}

struct MockSshHandler {
    received: Arc<Mutex<Vec<u8>>>,
}

impl server::Server for MockSshServer {
    type Handler = MockSshHandler;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self::Handler {
        MockSshHandler {
            received: Arc::clone(&self.received),
        }
    }
}

impl server::Handler for MockSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "tester" && password == "testpw" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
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

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        let _ = session.data(channel, b"MOCK_SSH_READY\r\n".to_vec());
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.received.lock().unwrap().extend_from_slice(data);
        let mut reply = b"ECHO:".to_vec();
        reply.extend_from_slice(data);
        let _ = session.data(channel, reply);
        Ok(())
    }
}

async fn start_mock_ssh_server(dir: &Path) -> (u16, Arc<Mutex<Vec<u8>>>) {
    let key_path = dir.join("mock_host_ed25519");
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

    let received = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_recv = Arc::clone(&received);
    tokio::spawn(async move {
        let mut srv = MockSshServer { received: srv_recv };
        let _ = srv.run_on_socket(config, &listener).await;
    });
    (port, received)
}

async fn connect_mock_ssh(
    sessions: &Arc<SessionManager>,
    store: &Arc<Store>,
    host_id: &str,
) -> String {
    let mut auth_rx = sessions.subscribe_prompts();
    let sessions_auth = Arc::clone(sessions);
    let auth_task = tokio::spawn(async move {
        while let Ok(req) = tokio::time::timeout(Duration::from_secs(3), auth_rx.recv()).await {
            let Ok(req) = req else {
                break;
            };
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
                            password: "testpw".into(),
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
                quick_connect: None,
                address: None,
                port: None,
                username: None,
                password: None,
                ssh_key_id: None,
                identities_only: None,
                agent_forwarding: None,
                strict_host_key_checking: Some(false),
                host_key_alias: None,
                proxy: None,
                proxy_password: None,
                proxy_command: None,
                keepalive_interval_secs: None,
                keepalive_count_max: None,
                auto_reconnect: Some(false),
                enable_shell_integration: false,
                private_mode: false,
                cols: 80,
                rows: 24,
                system_known_hosts_override: None,
                agent_sock_override: None,
                tmux_attach: None,
            },
        )
        .expect("create_ssh_session");

    let sid = info.session_id.clone();
    for _ in 0..80 {
        if let Ok(cur) = sessions.get_session(&sid) {
            if cur.state == SessionState::Running {
                break;
            }
            if cur.state == SessionState::Failed || cur.state == SessionState::Closed {
                panic!("mock SSH session failed: {:?}", cur.error);
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    auth_task.abort();
    assert_eq!(
        sessions.get_session(&sid).unwrap().state,
        SessionState::Running
    );
    sid
}

fn err_code(err: &FlipError) -> String {
    err.to_payload().code
}

// =========================================================================
// Minimal in-memory Mock SFTP Server (for protection & MCP policy tests)
// =========================================================================

#[derive(Default)]
struct SimpleMockSftpFs {
    files: BTreeMap<String, Vec<u8>>,
}

struct SimpleMockSftpHandler {
    fs: Arc<Mutex<SimpleMockSftpFs>>,
    next_id: u64,
    handles: HashMap<SftpHandle, (String, bool)>,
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

impl SftpHandler for SimpleMockSftpHandler {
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
        exts.insert(extensions::POSIX_RENAME.to_string(), "1".to_string());
        Ok(Version {
            version,
            extensions: exts,
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let p = path.to_string();
        let st = self.fs.lock().unwrap();
        if p == "/etc" || p == "/" {
            return Ok(Attrs {
                id,
                attrs: FileAttributes {
                    size: Some(0),
                    uid: Some(1000),
                    user: None,
                    gid: Some(1000),
                    group: None,
                    permissions: Some(0o040755),
                    atime: Some(1_700_000_000),
                    mtime: Some(1_700_000_000),
                },
            });
        }
        let data = st.files.get(&p).ok_or(StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: FileAttributes {
                size: Some(data.len() as u64),
                uid: Some(1000),
                user: None,
                gid: Some(1000),
                group: None,
                permissions: Some(0o100644),
                atime: Some(1_700_000_000),
                mtime: Some(1_700_000_000),
            },
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let (path, _) = self
            .handles
            .get(&handle)
            .cloned()
            .ok_or(StatusCode::Failure)?;
        self.stat(id, SftpString::from(path)).await
    }

    async fn setstat(
        &mut self,
        id: u32,
        _path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Ok(ok_status(id))
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        Ok(Name {
            id,
            files: vec![File::dummy(path.to_string())],
        })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let p = filename.to_string();
        let is_write = pflags.contains(OpenFlags::WRITE) || pflags.contains(OpenFlags::CREATE);
        {
            let mut st = self.fs.lock().unwrap();
            if is_write {
                if pflags.contains(OpenFlags::TRUNCATE) || !st.files.contains_key(&p) {
                    st.files.insert(p.clone(), Vec::new());
                }
            } else if !st.files.contains_key(&p) {
                return Err(StatusCode::NoSuchFile);
            }
        }
        self.next_id += 1;
        let h = SftpHandle::from(format!("h{}", self.next_id));
        self.handles.insert(h.clone(), (p, is_write));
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
        let buf = st.files.entry(path).or_default();
        let start = offset as usize;
        if buf.len() < start + data.len() {
            buf.resize(start + data.len(), 0);
        }
        buf[start..start + data.len()].copy_from_slice(&data);
        Ok(ok_status(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.handles.remove(&handle);
        Ok(ok_status(id))
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        let mut st = self.fs.lock().unwrap();
        st.files.remove(&filename.to_string());
        Ok(ok_status(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        self.next_id += 1;
        let h = SftpHandle::from(format!("d{}", self.next_id));
        self.handles.insert(h.clone(), (path.to_string(), false));
        Ok(Handle { id, handle: h })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let Some((dir, already)) = self.handles.get_mut(&handle) else {
            return Err(StatusCode::Failure);
        };
        if *already {
            return Err(StatusCode::Eof);
        }
        *already = true;
        let prefix = format!("{}/", dir.trim_end_matches('/'));
        let st = self.fs.lock().unwrap();
        let files: Vec<File> = st
            .files
            .iter()
            .filter_map(|(k, v)| {
                let name = k.strip_prefix(&prefix)?;
                if name.contains('/') {
                    return None;
                }
                Some(File::new(
                    name,
                    FileAttributes {
                        size: Some(v.len() as u64),
                        uid: Some(1000),
                        user: None,
                        gid: Some(1000),
                        group: None,
                        permissions: Some(0o100644),
                        atime: Some(1_700_000_000),
                        mtime: Some(1_700_000_000),
                    },
                ))
            })
            .collect();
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
            let (old, new) = parse_two_strings(&data).ok_or(StatusCode::BadMessage)?;
            let mut st = self.fs.lock().unwrap();
            let bytes = st.files.remove(&old).ok_or(StatusCode::NoSuchFile)?;
            st.files.insert(new, bytes);
            return Ok(Packet::Status(ok_status(id)));
        }
        Err(StatusCode::OpUnsupported)
    }
}

async fn spawn_simple_mock_sftp(
    mgr: &SftpManager,
    store: Arc<Store>,
    host_id: &str,
    label: &str,
    fs: Arc<Mutex<SimpleMockSftpFs>>,
) -> String {
    let (client_io, server_io) = tokio::io::duplex(128 * 1024);
    let handler = SimpleMockSftpHandler {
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

fn rewrite_flip_bundle_json<F>(bundle_path: &Path, mut mutate: F)
where
    F: FnMut(&str, &mut serde_json::Value),
{
    let raw_file = std::fs::File::open(bundle_path).unwrap();
    let mut archive = zip::ZipArchive::new(raw_file).unwrap();
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut manifest: serde_json::Value = serde_json::Value::Null;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).unwrap();
        let name = entry.name().unwrap().into_owned();
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).unwrap();
        if name == "manifest.json" {
            manifest = serde_json::from_slice(&buf).unwrap();
        } else {
            if name.ends_with(".json")
                && let Ok(mut parsed) = serde_json::from_slice::<serde_json::Value>(&buf)
            {
                mutate(&name, &mut parsed);
                buf = serde_json::to_vec_pretty(&parsed).unwrap();
            }
            entries.insert(name, buf);
        }
    }
    let checksums = manifest["checksums"].as_object_mut().unwrap();
    checksums.clear();
    for (name, bytes) in &entries {
        let hex = HEXLOWER.encode(&Sha256::digest(bytes));
        checksums.insert(name.clone(), serde_json::Value::String(hex));
    }
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
    let out_file = std::fs::File::create(bundle_path).unwrap();
    let mut writer = zip::ZipWriter::new(out_file);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    writer.start_file("manifest.json", opts).unwrap();
    writer.write_all(&manifest_bytes).unwrap();
    for (name, bytes) in &entries {
        writer.start_file(name, opts).unwrap();
        writer.write_all(bytes).unwrap();
    }
    writer.finish().unwrap();
}

// =========================================================================
// T1: Bundle (.flip) & E2EE Sync Governance Guards
// =========================================================================

#[test]
fn t1_bundle_and_sync_governance_guards() {
    let tmp = TempDirGuard::new("p3-t1");
    let paths_a = FlipPaths::from_data_dir(tmp.0.join("store-a"));
    let store_a = Arc::new(Store::open(&paths_a, Arc::new(InMemoryKeychain::default())).unwrap());

    let prod_group = store_a
        .save_group(&GroupInput {
            id: None,
            label: "prod-core".into(),
            parent_group_id: None,
            ssh_config: SshConfigData::default(),
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Guarded),
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
        })
        .unwrap();

    let prod_host = store_a
        .save_host(&HostInput {
            id: None,
            label: "pay-db-01".into(),
            address: "10.10.0.10".into(),
            port: 22,
            group_id: Some(prod_group.id.clone()),
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some("ops".into()),
                ..Default::default()
            },
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::StrictReadonly),
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec!["pay".into()],
            ..Default::default()
        })
        .unwrap();

    let inherited_host = store_a
        .save_host(&HostInput {
            id: None,
            label: "pay-worker-01".into(),
            address: "10.10.0.11".into(),
            port: 22,
            group_id: Some(prod_group.id.clone()),
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some("ops".into()),
                ..Default::default()
            },
            environment: None,
            protection_mode: None,
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(inherited_host.effective_environment, HostEnvironment::Prod);
    assert_eq!(
        inherited_host.effective_protection_mode,
        HostProtectionMode::Guarded
    );

    // 1. Simulate legacy v0.1 .flip zip archive (data/groups.json & data/hosts.json without governance keys)
    let legacy_path = tmp.0.join("legacy-v01.flip");
    export_bundle(
        &store_a,
        &paths_a.data_dir,
        &legacy_path,
        &ExportOptions {
            with_secrets: false,
            include_history: false,
            include_logs: false,
            plaintext_json: false,
        },
        None,
    )
    .unwrap();
    rewrite_flip_bundle_json(&legacy_path, |name, val| {
        if (name == "data/groups.json" || name == "data/hosts.json")
            && let Some(arr) = val.as_array_mut()
        {
            for obj in arr {
                if let Some(m) = obj.as_object_mut() {
                    m.remove("environment");
                    m.remove("protectionMode");
                    m.remove("effectiveEnvironment");
                    m.remove("effectiveProtectionMode");
                }
            }
        }
    });

    // Legacy bundle imported via Skip / Merge / Replace must NEVER wipe local governance
    for strategy in [
        ImportStrategy::Skip,
        ImportStrategy::Merge,
        ImportStrategy::Replace,
    ] {
        let preview = preview_import_bundle(&store_a, &legacy_path, strategy, None).unwrap();
        assert!(
            !preview.requires_governance_downgrade_confirm,
            "legacy v0.1 bundle under {strategy:?} must not trigger downgrade or wipe fields: {:?}",
            preview.governance_downgrades
        );
        import_bundle_with_options(
            &store_a,
            &paths_a.data_dir,
            &legacy_path,
            strategy,
            None,
            false,
        )
        .unwrap();
        let reloaded_group = store_a
            .list_groups()
            .unwrap()
            .into_iter()
            .find(|g| g.id == prod_group.id)
            .unwrap();
        let reloaded_host = store_a.get_host(&prod_host.id).unwrap();
        let reloaded_inh = store_a.get_host(&inherited_host.id).unwrap();
        assert_eq!(reloaded_group.environment, Some(HostEnvironment::Prod));
        assert_eq!(
            reloaded_group.protection_mode,
            Some(HostProtectionMode::Guarded)
        );
        assert_eq!(reloaded_host.environment, Some(HostEnvironment::Prod));
        assert_eq!(
            reloaded_host.protection_mode,
            Some(HostProtectionMode::StrictReadonly)
        );
        assert_eq!(reloaded_inh.effective_environment, HostEnvironment::Prod);
        assert_eq!(
            reloaded_inh.effective_protection_mode,
            HostProtectionMode::Guarded
        );
    }

    // 2. v0.2 .flip bundle with explicit downgrade + re-parenting downgrade under Replace
    let downgrade_path = tmp.0.join("downgrade-v02.flip");
    export_bundle(
        &store_a,
        &paths_a.data_dir,
        &downgrade_path,
        &ExportOptions {
            with_secrets: false,
            include_history: false,
            include_logs: false,
            plaintext_json: false,
        },
        None,
    )
    .unwrap();
    rewrite_flip_bundle_json(&downgrade_path, |name, val| {
        if name == "data/groups.json" {
            for g in val.as_array_mut().unwrap() {
                g["environment"] = serde_json::json!("dev");
                g["protectionMode"] = serde_json::json!("standard");
            }
        } else if name == "data/hosts.json" {
            for h in val.as_array_mut().unwrap() {
                if h["label"] == "pay-db-01" {
                    h["environment"] = serde_json::json!("staging");
                    h["protectionMode"] = serde_json::json!("guarded");
                } else if h["label"] == "pay-worker-01" {
                    // Re-parenting out of prod-core while leaving explicit env null
                    h["groupId"] = serde_json::Value::Null;
                }
            }
        }
    });

    let dg_preview =
        preview_import_bundle(&store_a, &downgrade_path, ImportStrategy::Replace, None).unwrap();
    assert!(dg_preview.requires_governance_downgrade_confirm);
    assert!(
        dg_preview.governance_downgrades.len() >= 3,
        "expected group + explicit host + re-parented host downgrades, got {:?}",
        dg_preview.governance_downgrades
    );

    // Unconfirmed Replace must FAIL with GOVERNANCE_DOWNGRADE_CONFIRM_REQUIRED and not mutate DB
    let err = import_bundle_with_options(
        &store_a,
        &paths_a.data_dir,
        &downgrade_path,
        ImportStrategy::Replace,
        None,
        false,
    )
    .unwrap_err();
    assert_eq!(err_code(&err), "GOVERNANCE_DOWNGRADE_CONFIRM_REQUIRED");
    assert_eq!(
        store_a.get_host(&prod_host.id).unwrap().environment,
        Some(HostEnvironment::Prod)
    );

    // Explicitly confirmed Replace succeeds
    import_bundle_with_options(
        &store_a,
        &paths_a.data_dir,
        &downgrade_path,
        ImportStrategy::Replace,
        None,
        true,
    )
    .unwrap();
    assert_eq!(
        store_a.get_host(&prod_host.id).unwrap().environment,
        Some(HostEnvironment::Staging)
    );
    assert_eq!(
        store_a.get_host(&prod_host.id).unwrap().protection_mode,
        Some(HostProtectionMode::Guarded)
    );

    // 3. Bidirectional sync conflict keeps strictest governance max(local, remote)
    let paths_1 = FlipPaths::from_data_dir(tmp.0.join("sync-1"));
    let paths_2 = FlipPaths::from_data_dir(tmp.0.join("sync-2"));
    let store_1 = Arc::new(Store::open(&paths_1, Arc::new(InMemoryKeychain::default())).unwrap());
    let store_2 = Arc::new(Store::open(&paths_2, Arc::new(InMemoryKeychain::default())).unwrap());

    let h1 = store_1
        .save_host(&HostInput {
            id: None,
            label: "sync-node".into(),
            address: "10.20.0.5".into(),
            port: 22,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some("syncuser".into()),
                ..Default::default()
            },
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Standard),
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();
    let h2 = store_2
        .save_host(&HostInput {
            id: None,
            label: "sync-node".into(),
            address: "10.20.0.5".into(),
            port: 22,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some("syncuser".into()),
                ..Default::default()
            },
            environment: Some(HostEnvironment::Dev),
            protection_mode: Some(HostProtectionMode::StrictReadonly),
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();

    let bundle_from_1 = tmp.0.join("sync-from-1.flip");
    let bundle_from_2 = tmp.0.join("sync-from-2.flip");
    export_bundle(
        &store_1,
        &paths_1.data_dir,
        &bundle_from_1,
        &ExportOptions {
            with_secrets: false,
            include_history: false,
            include_logs: false,
            plaintext_json: false,
        },
        Some("sync-pass-123"),
    )
    .unwrap();
    export_bundle(
        &store_2,
        &paths_2.data_dir,
        &bundle_from_2,
        &ExportOptions {
            with_secrets: false,
            include_history: false,
            include_logs: false,
            plaintext_json: false,
        },
        Some("sync-pass-123"),
    )
    .unwrap();

    // Pull store_2 -> store_1
    let res1 = import_bundle_for_sync(
        &store_1,
        &paths_1.data_dir,
        &bundle_from_2,
        Some("sync-pass-123"),
    )
    .unwrap();
    assert!(
        res1.preview
            .warnings
            .iter()
            .any(|w| w.contains("sync governance conflict")),
        "expected sync conflict warning: {:?}",
        res1.preview.warnings
    );
    let after1 = store_1.get_host(&h1.id).unwrap();
    assert_eq!(after1.environment, Some(HostEnvironment::Prod));
    assert_eq!(
        after1.protection_mode,
        Some(HostProtectionMode::StrictReadonly)
    );

    // Pull store_1 -> store_2
    let res2 = import_bundle_for_sync(
        &store_2,
        &paths_2.data_dir,
        &bundle_from_1,
        Some("sync-pass-123"),
    )
    .unwrap();
    assert!(
        res2.preview
            .warnings
            .iter()
            .any(|w| w.contains("sync governance conflict"))
    );
    let after2 = store_2.get_host(&h2.id).unwrap();
    assert_eq!(after2.environment, Some(HostEnvironment::Prod));
    assert_eq!(
        after2.protection_mode,
        Some(HostProtectionMode::StrictReadonly)
    );

    // 4. Verify `bundle_contains_prod_inventory` inspects explicit PROD hosts/groups accurately
    assert!(bundle_contains_prod_inventory(&bundle_from_1, Some("sync-pass-123")).unwrap());
    assert!(!bundle_contains_prod_inventory(&bundle_from_2, Some("sync-pass-123")).unwrap());
}

// =========================================================================
// T4 (Part 1): Dual Protection Modes, Startup Snippet Guard & Temp Unlock
// =========================================================================

#[tokio::test]
async fn t4_dual_protection_modes_and_subject_scoped_temp_unlock() {
    let tmp = TempDirGuard::new("p3-prot");
    let (ssh_port, received) = start_mock_ssh_server(&tmp.0).await;
    let paths = FlipPaths::from_data_dir(tmp.0.join("data"));
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    let startup = store
        .save_snippet(&SnippetInput {
            id: None,
            label: "startup-check".into(),
            script: "STARTUP_SNIPPET_SENTINEL".into(),
            folder: None,
            confirm_before_run: false,
            tags: vec![],
        })
        .unwrap();

    let guarded_host = store
        .save_host(&HostInput {
            id: None,
            label: "guarded-prod".into(),
            address: "127.0.0.1".into(),
            port: ssh_port,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some("tester".into()),
                startup_snippet_id: Some(startup.id.clone()),
                ..Default::default()
            },
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Guarded),
            password: Some("testpw".into()),
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();

    let strict_host = store
        .save_host(&HostInput {
            id: None,
            label: "strict-prod".into(),
            address: "127.0.0.1".into(),
            port: ssh_port,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some("tester".into()),
                startup_snippet_id: Some(startup.id.clone()),
                ..Default::default()
            },
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::StrictReadonly),
            password: Some("testpw".into()),
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();

    let sessions = Arc::new(SessionManager::new());
    sessions
        .configure_shell_integration(Arc::clone(&store), &paths.data_dir)
        .unwrap();
    let guarded_sid = connect_mock_ssh(&sessions, &store, &guarded_host.id).await;
    let strict_sid = connect_mock_ssh(&sessions, &store, &strict_host.id).await;

    // Wait briefly beyond the startup snippet window and verify startup snippet was skipped
    tokio::time::sleep(Duration::from_millis(650)).await;
    {
        let raw = String::from_utf8_lossy(&received.lock().unwrap()).into_owned();
        assert!(
            !raw.contains("STARTUP_SNIPPET_SENTINEL"),
            "startup snippet MUST NOT fire on Guarded/StrictReadonly hosts! got: {raw}"
        );
    }
    let guarded_logs = sessions.get_connection_logs(&guarded_sid).unwrap();
    assert!(
        guarded_logs.iter().any(|l| l.level == "warn"
            && l.message.contains("Startup snippet")
            && l.message.contains("skipped")),
        "expected warning log for skipped startup snippet: {guarded_logs:?}"
    );

    // 1. Guarded mode: HumanGui allowed, AutomatedGui & McpClient blocked
    sessions
        .send_input(&guarded_sid, b"HUMAN_GUARDED_OK\r".to_vec())
        .expect("Guarded mode must allow human GUI typing");
    let auto_err = sessions
        .dispatch_automated_input(
            std::slice::from_ref(&guarded_sid),
            b"AUTO_BLOCKED\r",
            AutomatedInputOrigin::BatchCommand,
            Some("AUTO_BLOCKED"),
        )
        .unwrap_err();
    assert_eq!(err_code(&auto_err), "HOST_PROTECTED_DENIED");
    let mcp_err = sessions
        .send_input_with_actor(
            &guarded_sid,
            b"MCP_BLOCKED\r".to_vec(),
            SessionInputActor::McpClient,
        )
        .unwrap_err();
    assert_eq!(err_code(&mcp_err), "HOST_PROTECTED_DENIED");

    // 2. StrictReadonly mode: HumanGui, AutomatedGui & McpClient ALL hard-blocked
    let human_strict_err = sessions
        .send_input(&strict_sid, b"HUMAN_STRICT_BLOCKED\r".to_vec())
        .unwrap_err();
    assert_eq!(err_code(&human_strict_err), "HOST_STRICT_READONLY_DENIED");
    let auto_strict_err = sessions
        .dispatch_automated_input(
            std::slice::from_ref(&strict_sid),
            b"AUTO_STRICT_BLOCKED\r",
            AutomatedInputOrigin::Snippet,
            None,
        )
        .unwrap_err();
    assert_eq!(err_code(&auto_strict_err), "HOST_STRICT_READONLY_DENIED");
    let mcp_strict_err = sessions
        .send_input_with_actor(
            &strict_sid,
            b"MCP_STRICT_BLOCKED\r".to_vec(),
            SessionInputActor::McpClient,
        )
        .unwrap_err();
    assert_eq!(err_code(&mcp_strict_err), "HOST_STRICT_READONLY_DENIED");

    // 3. Subject-scoped temporary unlock (`human_gui` only — NEVER unlocks MCP!)
    let unlock_st = sessions.grant_temp_unlock(&strict_sid, 900).unwrap();
    assert_eq!(unlock_st.subject, "human_gui");
    assert!(unlock_st.remaining_secs > 0);
    assert!(sessions.get_temp_unlock_status(&strict_sid).is_some());

    // Now HumanGui & AutomatedGui succeed on strict_sid
    sessions
        .send_input(&strict_sid, b"HUMAN_STRICT_UNLOCKED\r".to_vec())
        .expect("HumanGui unlocked");
    let auto_res = sessions
        .dispatch_automated_input(
            std::slice::from_ref(&strict_sid),
            b"AUTO_STRICT_UNLOCKED\r",
            AutomatedInputOrigin::BatchCommand,
            Some("AUTO_STRICT_UNLOCKED"),
        )
        .expect("AutomatedGui unlocked for human_gui");
    assert_eq!(auto_res.ok_session_ids, vec![strict_sid.clone()]);

    // CRITICAL: McpClient STILL DENIED while human_gui unlock is active!
    let mcp_still_denied = sessions
        .send_input_with_actor(
            &strict_sid,
            b"MCP_STILL_DENIED\r".to_vec(),
            SessionInputActor::McpClient,
        )
        .unwrap_err();
    assert_eq!(err_code(&mcp_still_denied), "HOST_STRICT_READONLY_DENIED");

    // Revoking immediately re-locks HumanGui
    sessions.revoke_temp_unlock(&strict_sid).unwrap();
    assert!(sessions.get_temp_unlock_status(&strict_sid).is_none());
    let relocked = sessions
        .send_input(&strict_sid, b"AFTER_RELOCK\r".to_vec())
        .unwrap_err();
    assert_eq!(err_code(&relocked), "HOST_STRICT_READONLY_DENIED");

    // 3b. Live protection changes apply to the very next keystroke even though
    //     `check_input_protection` serves protection from an in-memory cache.
    let epoch_before = store.governance_epoch();
    store
        .batch_update_host_governance(&[HostGovernanceUpdateItem {
            host_id: strict_host.id.clone(),
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Standard),
        }])
        .unwrap();
    assert!(
        store.governance_epoch() > epoch_before,
        "host write must bump governance epoch"
    );
    sessions
        .send_input(&strict_sid, b"HUMAN_AFTER_DOWNGRADE\r".to_vec())
        .expect("downgrade to Standard must apply immediately");
    store
        .batch_update_host_governance(&[HostGovernanceUpdateItem {
            host_id: strict_host.id.clone(),
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::StrictReadonly),
        }])
        .unwrap();
    let relocked_by_write = sessions
        .send_input(&strict_sid, b"HUMAN_AFTER_UPGRADE\r".to_vec())
        .unwrap_err();
    assert_eq!(err_code(&relocked_by_write), "HOST_STRICT_READONLY_DENIED");
    // Keystrokes themselves never touch hosts/groups, so they never invalidate the cache.
    let epoch_stable = store.governance_epoch();
    sessions
        .send_input(&guarded_sid, b"HUMAN_GUARDED_AGAIN\r".to_vec())
        .unwrap();
    assert_eq!(store.governance_epoch(), epoch_stable);

    // 4. SFTP protection + subject-scoped SFTP temp unlock
    let sftp_mgr = Arc::new(SftpManager::new());
    let fs = Arc::new(Mutex::new(SimpleMockSftpFs::default()));
    fs.lock()
        .unwrap()
        .files
        .insert("/etc/app.conf".into(), b"v1\n".to_vec());
    let guarded_sftp = spawn_simple_mock_sftp(
        &sftp_mgr,
        Arc::clone(&store),
        &guarded_host.id,
        "guarded-prod",
        Arc::clone(&fs),
    )
    .await;

    let gui_sftp_err = sftp_mgr
        .safe_write_remote_bytes(
            &guarded_sftp,
            "/etc/app.conf",
            b"v2-gui\n",
            SftpSafeWriteOptions {
                caller: SftpWriteCaller::InteractiveGui,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_code(&gui_sftp_err), "HOST_PROTECTED_DENIED");

    let mcp_sftp_err = sftp_mgr
        .safe_write_remote_bytes(
            &guarded_sftp,
            "/etc/app.conf",
            b"v2-mcp\n",
            SftpSafeWriteOptions {
                caller: SftpWriteCaller::McpTool,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_code(&mcp_sftp_err), "HOST_PROTECTED_DENIED");

    // Grant human_gui temp unlock on SFTP session: GUI write succeeds, MCP write STILL denied!
    let sftp_unlock = sftp_mgr.grant_temp_unlock(&guarded_sftp, 900).unwrap();
    assert_eq!(sftp_unlock.subject, "human_gui");
    sftp_mgr
        .safe_write_remote_bytes(
            &guarded_sftp,
            "/etc/app.conf",
            b"v2-gui-unlocked\n",
            SftpSafeWriteOptions {
                caller: SftpWriteCaller::InteractiveGui,
                ..Default::default()
            },
        )
        .await
        .expect("GUI SFTP write allowed while human_gui unlocked");

    let mcp_sftp_still_denied = sftp_mgr
        .safe_write_remote_bytes(
            &guarded_sftp,
            "/etc/app.conf",
            b"v2-mcp-still-denied\n",
            SftpSafeWriteOptions {
                caller: SftpWriteCaller::McpTool,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err_code(&mcp_sftp_still_denied), "HOST_PROTECTED_DENIED");

    // Verify no blocked payloads ever reached the mock SSH server
    tokio::time::sleep(Duration::from_millis(80)).await;
    let final_raw = String::from_utf8_lossy(&received.lock().unwrap()).into_owned();
    assert!(final_raw.contains("HUMAN_GUARDED_OK"));
    assert!(final_raw.contains("HUMAN_STRICT_UNLOCKED"));
    assert!(!final_raw.contains("AUTO_BLOCKED"));
    assert!(!final_raw.contains("MCP_BLOCKED"));
    assert!(!final_raw.contains("HUMAN_STRICT_BLOCKED"));
    assert!(!final_raw.contains("MCP_STILL_DENIED"));
    assert!(!final_raw.contains("AFTER_RELOCK"));

    let _ = sessions.close_session(&guarded_sid);
    let _ = sessions.close_session(&strict_sid);
}

// =========================================================================
// T4 (Part 2): MCP Full-Entry Matrix, PROD Deny/Readonly/Approve,
// Historical Env Isolation, & Post-Approval TOCTOU Re-check
// =========================================================================

#[tokio::test]
async fn t4_mcp_full_entry_prod_policies_history_isolation_and_toctou() {
    let tmp = TempDirGuard::new("p3-mcp");
    let (ssh_port, received) = start_mock_ssh_server(&tmp.0).await;
    let paths = FlipPaths::from_data_dir(tmp.0.join("data"));
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    // Enable MCP server + config tools
    let mut cfg = store.get_settings().unwrap();
    cfg.mcp.server_enabled = true;
    cfg.mcp.expose_config_tools = true;
    cfg.mcp.approval_policy = "auto".into();
    cfg.mcp.approval_timeout_secs = 10;
    store.save_settings(&cfg).unwrap();

    // Seed groups and hosts
    let prod_group = store
        .save_group(&GroupInput {
            id: None,
            label: "prod-group".into(),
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
    let dev_group = store
        .save_group(&GroupInput {
            id: None,
            label: "dev-group".into(),
            parent_group_id: None,
            ssh_config: SshConfigData::default(),
            environment: Some(HostEnvironment::Dev),
            protection_mode: None,
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
        })
        .unwrap();

    let prod_host = store
        .save_host(&HostInput {
            id: None,
            label: "prod-web-01".into(),
            address: "127.0.0.1".into(),
            port: ssh_port,
            group_id: Some(prod_group.id.clone()),
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some("tester".into()),
                ..Default::default()
            },
            environment: None, // inherits Prod from prod-group
            protection_mode: None,
            password: Some("testpw".into()),
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec!["web".into()],
            ..Default::default()
        })
        .unwrap();
    let guarded_prod_host = store
        .save_host(&HostInput {
            id: None,
            label: "prod-guarded-01".into(),
            address: "127.0.0.1".into(),
            port: ssh_port,
            group_id: Some(prod_group.id.clone()),
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some("tester".into()),
                ..Default::default()
            },
            environment: None,
            protection_mode: Some(HostProtectionMode::Guarded),
            password: Some("testpw".into()),
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();
    let dev_host = store
        .save_host(&HostInput {
            id: None,
            label: "dev-app-01".into(),
            address: "127.0.0.1".into(),
            port: ssh_port,
            group_id: Some(dev_group.id.clone()),
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some("tester".into()),
                ..Default::default()
            },
            environment: Some(HostEnvironment::Dev),
            protection_mode: Some(HostProtectionMode::Standard),
            password: Some("testpw".into()),
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec!["dev".into()],
            ..Default::default()
        })
        .unwrap();

    // Demoted host: starts as PROD, generates history & session_log, then changed to DEV!
    let mut demoted_host = store
        .save_host(&HostInput {
            id: None,
            label: "demoted-box".into(),
            address: "10.99.0.1".into(),
            port: 22,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData::default(),
            environment: Some(HostEnvironment::Prod),
            protection_mode: None,
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();

    // Seed command_history rows:
    // - dev_host command (env="dev")
    // - prod_host command (env="prod")
    // - demoted_host command while PROD (env="prod")
    // - legacy NULL-env command on a deleted host_id (fail-closed!)
    let seed_hist = |cmd: &str, hid: Option<&str>, cwd: &str, env_snap: Option<&str>| {
        let blk = CommandBlock {
            id: new_uuid_v7(),
            block_seq: 1,
            session_id: "seed-sess".into(),
            host_id: hid.map(String::from),
            command: cmd.into(),
            command_source: CommandSource::Osc1337,
            cwd: cwd.into(),
            exit_code: Some(0),
            started_at: "2026-12-20T00:00:00Z".into(),
            ended_at: Some("2026-12-20T00:00:01Z".into()),
            duration_ms: 10,
            shell: Some("bash".into()),
            secret_filtered: false,
            ..Default::default()
        };
        store.record_command_block_with_env(&blk, env_snap).unwrap();
    };
    seed_hist(
        "DEV_CMD_VISIBLE_123",
        Some(&dev_host.id),
        "/tmp",
        Some("dev"),
    );
    seed_hist(
        "PROD_CMD_SECRET_999",
        Some(&prod_host.id),
        "/etc",
        Some("prod"),
    );
    seed_hist(
        "DEMOTED_HISTORICAL_PROD_CMD",
        Some(&demoted_host.id),
        "/var",
        Some("prod"),
    );
    seed_hist(
        "LEGACY_DELETED_HOST_NULL_ENV_CMD",
        Some("deleted-host-id-xyz"),
        "/root",
        None,
    );

    // Seed session_logs rows (prod, demoted-prod, legacy NULL SSH, dev)
    let prod_log_id = new_uuid_v7();
    let demoted_log_id = new_uuid_v7();
    let legacy_ssh_log_id = new_uuid_v7();
    let dev_log_id = new_uuid_v7();
    {
        let conn = rusqlite::Connection::open(&paths.db_path).unwrap();
        for (lid, hlabel, hid, env_snap, kind) in [
            (
                &prod_log_id,
                "prod-web-01",
                Some(prod_host.id.as_str()),
                Some("prod"),
                "ssh",
            ),
            (
                &demoted_log_id,
                "demoted-box",
                Some(demoted_host.id.as_str()),
                Some("prod"),
                "ssh",
            ),
            (&legacy_ssh_log_id, "old-mystery-host", None, None, "ssh"),
            (
                &dev_log_id,
                "dev-app-01",
                Some(dev_host.id.as_str()),
                Some("dev"),
                "ssh",
            ),
        ] {
            conn.execute(
                "INSERT INTO session_logs
                    (id, connection_id, host_label, file_name, size, encrypted, key_enc, checksum, command_count, status, started_at, ended_at, session_kind, last_cwd, command_preview, recording_group_id, started_at_ms, host_id, environment)
                 VALUES (?1, ?2, ?3, ?4, 128, 0, NULL, NULL, 1, 'completed', '2026-12-20T00:00:00Z', '2026-12-20T00:01:00Z', ?5, '/tmp', NULL, NULL, 1700000000000, ?6, ?7)",
                rusqlite::params![lid, new_uuid_v7(), hlabel, format!("{lid}.cast"), kind, hid, env_snap],
            )
            .unwrap();
        }
    }

    // Now demote `demoted_host` from PROD -> DEV; historical PROD rows MUST stay hidden from Deny!
    demoted_host = store
        .save_host(&HostInput {
            id: Some(demoted_host.id.clone()),
            label: demoted_host.label.clone(),
            address: demoted_host.address.clone(),
            port: demoted_host.port,
            group_id: Some(dev_group.id.clone()),
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData::default(),
            environment: Some(HostEnvironment::Dev),
            protection_mode: None,
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();

    // Seed PortForward rules on prod_host and dev_host
    let prod_pf = PortForwardRuleRecord {
        id: new_uuid_v7(),
        host_id: prod_host.id.clone(),
        rule_type: "local".into(),
        bind_address: "127.0.0.1".into(),
        local_port: 15432,
        target_host: Some("127.0.0.1".into()),
        target_port: Some(5432),
        enabled: true,
        auto_start: false,
    };
    store.save_port_forward_rule(&prod_pf).unwrap();
    let dev_pf = PortForwardRuleRecord {
        id: new_uuid_v7(),
        host_id: dev_host.id.clone(),
        rule_type: "local".into(),
        bind_address: "127.0.0.1".into(),
        local_port: 15433,
        target_host: Some("127.0.0.1".into()),
        target_port: Some(5432),
        enabled: true,
        auto_start: false,
    };
    store.save_port_forward_rule(&dev_pf).unwrap();

    // Connect live SSH + SFTP + Local sessions
    let sessions = Arc::new(SessionManager::new());
    let prod_sid = connect_mock_ssh(&sessions, &store, &prod_host.id).await;
    let guarded_prod_sid = connect_mock_ssh(&sessions, &store, &guarded_prod_host.id).await;
    let dev_sid = connect_mock_ssh(&sessions, &store, &dev_host.id).await;
    let local_sess = sessions
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            ..Default::default()
        })
        .unwrap();

    let sftp = Arc::new(SftpManager::new());
    let prod_fs = Arc::new(Mutex::new(SimpleMockSftpFs::default()));
    prod_fs
        .lock()
        .unwrap()
        .files
        .insert("/etc/prod.conf".into(), b"prod=1\n".to_vec());
    let dev_fs = Arc::new(Mutex::new(SimpleMockSftpFs::default()));
    dev_fs
        .lock()
        .unwrap()
        .files
        .insert("/etc/dev.conf".into(), b"dev=1\n".to_vec());
    let prod_sftp_id = spawn_simple_mock_sftp(
        &sftp,
        Arc::clone(&store),
        &prod_host.id,
        "prod-web-01",
        prod_fs,
    )
    .await;
    let dev_sftp_id = spawn_simple_mock_sftp(
        &sftp,
        Arc::clone(&store),
        &dev_host.id,
        "dev-app-01",
        dev_fs,
    )
    .await;

    let pf = Arc::new(PortForwardManager::new());
    let mcp = McpRuntime::new(
        Arc::clone(&store),
        paths.data_dir.clone(),
        Arc::clone(&sessions),
        Arc::clone(&sftp),
        Arc::clone(&pf),
    );
    let _ctrl = mcp.start_control_server().await.unwrap();

    // Connect rmcp client over duplex
    let (client_io, server_io) = tokio::io::duplex(128 * 1024);
    let proxy = FlipMcpProxy::new_stdio(paths.data_dir.clone());
    let server_task = tokio::spawn(async move {
        let running = proxy.serve(server_io).await.expect("serve");
        let _ = running.waiting().await;
    });
    let client = ClientConfig::new(
        ClientCapabilities::default(),
        Implementation::new("governance-agent", "1.0.0"),
    )
    .serve(client_io)
    .await
    .expect("client connect");

    // Authorize client with ALL scopes
    let all_scopes: Vec<String> = vec![
        "hosts:read",
        "sessions:read",
        "history:read",
        "logs:read",
        "sessions:write",
        "sessions:exec",
        "sftp:read",
        "sftp:write",
        "pf:write",
        "config:write",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_a = Arc::clone(&mcp);
        let scopes_a = all_scopes.clone();
        let auth_t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                req.detail,
                McpApprovalKind::ClientAuthorize { .. }
            ));
            mcp_a.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: scopes_a,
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
        let (is_err, _) = extract_tool_json(&r);
        assert!(!is_err);
    }

    let client_id = store.list_mcp_clients().unwrap()[0].id.clone();

    // ---------------------------------------------------------------------
    // CASE 1: prod_access = Deny -> ZERO PROD leakage across ALL tools & 6 Resources
    // ---------------------------------------------------------------------
    store
        .update_mcp_client_policy(
            &client_id,
            &McpClientPolicy {
                prod_access: ProdAccessPolicy::Deny,
                ..Default::default()
            },
        )
        .unwrap();

    // 1A. All 6 MCP Resources
    let read_res_text = |uri: &'static str| {
        let c = &client;
        async move {
            let rr = c.read_resource(ReadResourceRequestParams::new(uri)).await;
            rr.map(|r| match &r.contents[0] {
                ResourceContents::TextResourceContents { text, .. } => text.clone(),
                _ => String::new(),
            })
        }
    };

    let hosts_res_txt = read_res_text("flip://hosts").await.unwrap();
    assert!(hosts_res_txt.contains("dev-app-01"));
    assert!(!hosts_res_txt.contains("prod-web-01"));
    assert!(!hosts_res_txt.contains("prod-guarded-01"));

    let groups_res_txt = read_res_text("flip://groups").await.unwrap();
    assert!(groups_res_txt.contains("dev-group"));
    assert!(!groups_res_txt.contains("prod-group"));

    let sessions_res_txt = read_res_text("flip://sessions").await.unwrap();
    assert!(sessions_res_txt.contains(&dev_sid));
    assert!(!sessions_res_txt.contains(&prod_sid));
    assert!(!sessions_res_txt.contains(&guarded_prod_sid));

    let sftp_res_txt = read_res_text("flip://sftp").await.unwrap();
    assert!(sftp_res_txt.contains(&dev_sftp_id));
    assert!(!sftp_res_txt.contains(&prod_sftp_id));

    let pf_res_txt = read_res_text("flip://port-forwards").await.unwrap();
    assert!(pf_res_txt.contains(&dev_pf.id));
    assert!(!pf_res_txt.contains(&prod_pf.id));

    let hist_all_txt = read_res_text("flip://history/all").await.unwrap();
    assert!(hist_all_txt.contains("DEV_CMD_VISIBLE_123"));
    assert!(!hist_all_txt.contains("PROD_CMD_SECRET_999"));
    assert!(
        !hist_all_txt.contains("DEMOTED_HISTORICAL_PROD_CMD"),
        "demoted host's historical PROD command must remain hidden under Deny!"
    );
    assert!(
        !hist_all_txt.contains("LEGACY_DELETED_HOST_NULL_ENV_CMD"),
        "legacy NULL-snapshot deleted host command must fail-closed under Deny!"
    );

    // Targeted PROD history resource must be denied
    let prod_hist_res = client
        .read_resource(ReadResourceRequestParams::new(format!(
            "flip://history/{}",
            prod_host.id
        )))
        .await;
    assert!(
        prod_hist_res.is_err(),
        "flip://history/{{prod_id}} must deny"
    );

    // Targeted demoted host history resource must filter out its historical PROD command
    let demoted_hist_res = client
        .read_resource(ReadResourceRequestParams::new(format!(
            "flip://history/{}",
            demoted_host.id
        )))
        .await
        .unwrap();
    let demoted_hist_txt = match &demoted_hist_res.contents[0] {
        ResourceContents::TextResourceContents { text, .. } => text.clone(),
        _ => String::new(),
    };
    assert!(!demoted_hist_txt.contains("DEMOTED_HISTORICAL_PROD_CMD"));

    // 1B. List tools filter out PROD & unverifiable legacy records
    let (_, list_hosts_val) = extract_tool_json(
        &client
            .call_tool(tool_params("list_hosts", serde_json::json!({})))
            .await
            .unwrap(),
    );
    let lh_s = serde_json::to_string(&list_hosts_val).unwrap();
    assert!(lh_s.contains("dev-app-01") && !lh_s.contains("prod-web-01"));

    let (_, list_groups_val) = extract_tool_json(
        &client
            .call_tool(tool_params("list_groups", serde_json::json!({})))
            .await
            .unwrap(),
    );
    let lg_s = serde_json::to_string(&list_groups_val).unwrap();
    assert!(lg_s.contains("dev-group") && !lg_s.contains("prod-group"));

    let (_, list_sessions_val) = extract_tool_json(
        &client
            .call_tool(tool_params("list_sessions", serde_json::json!({})))
            .await
            .unwrap(),
    );
    let ls_s = serde_json::to_string(&list_sessions_val).unwrap();
    assert!(ls_s.contains(&dev_sid) && !ls_s.contains(&prod_sid));

    let (_, list_sftp_val) = extract_tool_json(
        &client
            .call_tool(tool_params("list_sftp_sessions", serde_json::json!({})))
            .await
            .unwrap(),
    );
    let lsftp_s = serde_json::to_string(&list_sftp_val).unwrap();
    assert!(lsftp_s.contains(&dev_sftp_id) && !lsftp_s.contains(&prod_sftp_id));

    let (_, list_pf_val) = extract_tool_json(
        &client
            .call_tool(tool_params("list_port_forwards", serde_json::json!({})))
            .await
            .unwrap(),
    );
    let lpf_s = serde_json::to_string(&list_pf_val).unwrap();
    assert!(lpf_s.contains(&dev_pf.id) && !lpf_s.contains(&prod_pf.id));

    let (_, list_logs_val) = extract_tool_json(
        &client
            .call_tool(tool_params("list_session_logs", serde_json::json!({})))
            .await
            .unwrap(),
    );
    let llogs_s = serde_json::to_string(&list_logs_val).unwrap();
    assert!(llogs_s.contains(&dev_log_id));
    assert!(!llogs_s.contains(&prod_log_id));
    assert!(!llogs_s.contains(&demoted_log_id));
    assert!(!llogs_s.contains(&legacy_ssh_log_id));

    let (_, hist_search_val) = extract_tool_json(
        &client
            .call_tool(tool_params(
                "search_command_history",
                serde_json::json!({ "limit": 50 }),
            ))
            .await
            .unwrap(),
    );
    let hs_s = serde_json::to_string(&hist_search_val).unwrap();
    assert!(hs_s.contains("DEV_CMD_VISIBLE_123"));
    assert!(!hs_s.contains("PROD_CMD_SECRET_999"));
    assert!(!hs_s.contains("DEMOTED_HISTORICAL_PROD_CMD"));
    assert!(!hs_s.contains("LEGACY_DELETED_HOST_NULL_ENV_CMD"));

    // 1C. Every PROD-targeted tool (including explicit `sessionIds` arrays!) MUST fail with PROD_ACCESS_DENIED
    let deny_calls: Vec<(&str, serde_json::Value)> = vec![
        ("get_host", serde_json::json!({ "hostId": prod_host.id })),
        (
            "read_terminal_output",
            serde_json::json!({ "sessionId": prod_sid }),
        ),
        (
            "get_host_stats",
            serde_json::json!({ "sessionId": prod_sid }),
        ),
        (
            "get_group_stats",
            serde_json::json!({ "sessionIds": [dev_sid, prod_sid] }),
        ),
        (
            "get_group_stats",
            serde_json::json!({ "group": "prod-group" }),
        ),
        (
            "focus_session",
            serde_json::json!({ "sessionId": prod_sid }),
        ),
        (
            "connect_host",
            serde_json::json!({ "hostId": prod_host.id }),
        ),
        (
            "open_group_split",
            serde_json::json!({ "group": "prod-group" }),
        ),
        (
            "close_session",
            serde_json::json!({ "sessionId": prod_sid }),
        ),
        (
            "run_command",
            serde_json::json!({ "sessionId": prod_sid, "command": "ls" }),
        ),
        (
            "broadcast_command",
            serde_json::json!({ "sessionIds": [dev_sid, prod_sid], "command": "echo x" }),
        ),
        (
            "broadcast_command",
            serde_json::json!({ "group": "prod-group", "command": "echo x" }),
        ),
        (
            "send_input",
            serde_json::json!({ "sessionId": prod_sid, "data": "ls\r" }),
        ),
        (
            "resize_session",
            serde_json::json!({ "sessionId": prod_sid, "cols": 100, "rows": 30 }),
        ),
        ("open_sftp", serde_json::json!({ "hostId": prod_host.id })),
        ("close_sftp", serde_json::json!({ "sftpId": prod_sftp_id })),
        (
            "sftp_list",
            serde_json::json!({ "sftpId": prod_sftp_id, "path": "/etc" }),
        ),
        (
            "sftp_read_file",
            serde_json::json!({ "sftpId": prod_sftp_id, "remotePath": "/etc/prod.conf" }),
        ),
        (
            "sftp_write_file",
            serde_json::json!({ "sftpId": prod_sftp_id, "remotePath": "/etc/prod.conf", "content": "x" }),
        ),
        (
            "sftp_patch_file",
            serde_json::json!({ "sftpId": prod_sftp_id, "remotePath": "/etc/prod.conf", "oldText": "prod=1", "newText": "prod=2" }),
        ),
        (
            "broadcast_sftp_patch",
            serde_json::json!({ "group": "prod-group", "remotePath": "/etc/prod.conf", "oldText": "prod=1", "newText": "prod=2" }),
        ),
        (
            "start_port_forward",
            serde_json::json!({ "ruleId": prod_pf.id }),
        ),
        (
            "stop_port_forward",
            serde_json::json!({ "ruleId": prod_pf.id }),
        ),
        (
            "read_session_log",
            serde_json::json!({ "logId": prod_log_id }),
        ),
        (
            "read_session_log",
            serde_json::json!({ "logId": legacy_ssh_log_id }),
        ),
        (
            "search_command_history",
            serde_json::json!({ "hostId": prod_host.id }),
        ),
        (
            "export_config",
            serde_json::json!({ "destPath": tmp.0.join("denied.flip").to_str().unwrap() }),
        ),
        (
            "import_config",
            serde_json::json!({ "bundlePath": tmp.0.join("nonexistent-uninspectable.flip").to_str().unwrap() }),
        ),
    ];

    for (tool_name, args) in deny_calls {
        let resp = client
            .call_tool(tool_params(tool_name, args))
            .await
            .unwrap();
        let (is_err, body) = extract_tool_json(&resp);
        assert!(
            is_err && body["code"] == "PROD_ACCESS_DENIED",
            "tool `{tool_name}` under prod_access=Deny expected PROD_ACCESS_DENIED, got is_err={is_err} body={body}"
        );
    }

    // ---------------------------------------------------------------------
    // CASE 2: prod_access = Readonly -> explicit read tools OK; ALL exec/write denied (even `ls`!)
    // ---------------------------------------------------------------------
    store
        .update_mcp_client_policy(
            &client_id,
            &McpClientPolicy {
                prod_access: ProdAccessPolicy::Readonly,
                ..Default::default()
            },
        )
        .unwrap();

    for (tool_name, args) in [
        ("get_host", serde_json::json!({ "hostId": prod_host.id })),
        (
            "read_terminal_output",
            serde_json::json!({ "sessionId": prod_sid }),
        ),
        (
            "sftp_list",
            serde_json::json!({ "sftpId": prod_sftp_id, "path": "/etc" }),
        ),
        (
            "sftp_read_file",
            serde_json::json!({ "sftpId": prod_sftp_id, "remotePath": "/etc/prod.conf" }),
        ),
    ] {
        let resp = client
            .call_tool(tool_params(tool_name, args))
            .await
            .unwrap();
        let (is_err, body) = extract_tool_json(&resp);
        assert!(
            !is_err,
            "read tool `{tool_name}` failed under Readonly: {body}"
        );
    }

    for (tool_name, args) in [
        (
            "run_command",
            serde_json::json!({ "sessionId": prod_sid, "command": "ls" }),
        ),
        (
            "broadcast_command",
            serde_json::json!({ "sessionIds": [prod_sid], "command": "ls" }),
        ),
        (
            "send_input",
            serde_json::json!({ "sessionId": prod_sid, "data": "ls\r" }),
        ),
        (
            "sftp_write_file",
            serde_json::json!({ "sftpId": prod_sftp_id, "remotePath": "/etc/prod.conf", "content": "x" }),
        ),
        (
            "sftp_patch_file",
            serde_json::json!({ "sftpId": prod_sftp_id, "remotePath": "/etc/prod.conf", "oldText": "prod=1", "newText": "prod=2" }),
        ),
        (
            "connect_host",
            serde_json::json!({ "hostId": prod_host.id }),
        ),
        (
            "start_port_forward",
            serde_json::json!({ "ruleId": prod_pf.id }),
        ),
    ] {
        let resp = client
            .call_tool(tool_params(tool_name, args))
            .await
            .unwrap();
        let (is_err, body) = extract_tool_json(&resp);
        assert!(
            is_err && body["code"] == "PROD_ACCESS_DENIED",
            "tool `{tool_name}` under Readonly expected PROD_ACCESS_DENIED, got {body}"
        );
    }

    // ---------------------------------------------------------------------
    // CASE 3: prod_access = Approve + approval_policy = "auto" + trusted_clients
    //         -> PROD STILL forces interactive approval & ignores trust flag!
    //         -> Guarded PROD host STILL denied even if human_gui unlocked!
    // ---------------------------------------------------------------------
    store
        .update_mcp_client_policy(
            &client_id,
            &McpClientPolicy {
                prod_access: ProdAccessPolicy::Approve,
                ..Default::default()
            },
        )
        .unwrap();

    // Guarded host blocked for MCP even after human GUI temp unlock
    sessions.grant_temp_unlock(&guarded_prod_sid, 900).unwrap();
    {
        let resp = client
            .call_tool(tool_params(
                "send_input",
                serde_json::json!({ "sessionId": guarded_prod_sid, "data": "echo nope\r" }),
            ))
            .await
            .unwrap();
        let (is_err, body) = extract_tool_json(&resp);
        assert!(
            is_err && body["code"] == "HOST_PROTECTED_DENIED",
            "expected HOST_PROTECTED_DENIED for MCP on guarded host even with human unlock, got {body}"
        );
    }

    // First run a dev send_input under approval_policy="auto" -> executes without prompting
    {
        let resp = client
            .call_tool(tool_params(
                "send_input",
                serde_json::json!({ "sessionId": dev_sid, "data": "DEV_AUTO_OK\r" }),
            ))
            .await
            .unwrap();
        let (is_err, body) = extract_tool_json(&resp);
        assert!(!is_err, "dev send_input under auto should succeed: {body}");
    }

    // Now run prod send_input TWICE under approval_policy="auto", approving with trust_client_for_run=true
    // BOTH times MUST trigger interactive ToolConfirm with is_prod_target=true & allow_trust_client=false!
    for round in 1..=2 {
        let mut rx = mcp.subscribe_approvals();
        let mcp_c = Arc::clone(&mcp);
        let appr_task = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("PROD must prompt even under auto policy")
                .expect("recv approval");
            match req.detail {
                McpApprovalKind::ToolConfirm {
                    is_prod_target,
                    target_environment,
                    affected_hosts,
                    allow_trust_client,
                    can_allow_session_prefix,
                    ..
                } => {
                    assert!(is_prod_target, "round {round}: is_prod_target must be true");
                    assert_eq!(target_environment.as_deref(), Some("prod"));
                    assert!(
                        affected_hosts
                            .iter()
                            .any(|h| h.contains("prod-web-01") && h.contains("[PROD]")),
                        "expected prod-web-01 [PROD] in affected_hosts: {affected_hosts:?}"
                    );
                    assert!(
                        !allow_trust_client,
                        "round {round}: allow_trust_client must be false"
                    );
                    assert!(
                        !can_allow_session_prefix,
                        "round {round}: can_allow_session_prefix must be false for PROD"
                    );
                }
                other => panic!("expected ToolConfirm, got {other:?}"),
            }
            mcp_c.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: vec![],
                    allow_session_prefix: Some("echo ".into()),
                    trust_client_for_run: true, // MUST BE IGNORED FOR PROD
                    ..Default::default()
                },
            );
        });
        let resp = client
            .call_tool(tool_params(
                "send_input",
                serde_json::json!({ "sessionId": prod_sid, "data": format!("PROD_OK_{round}\r") }),
            ))
            .await
            .unwrap();
        appr_task.await.unwrap();
        let (is_err, body) = extract_tool_json(&resp);
        assert!(!is_err, "PROD approved call round {round} failed: {body}");
    }

    // ---------------------------------------------------------------------
    // CASE 4: Post-Approval TOCTOU Re-check (`POLICY_CHANGED_DURING_APPROVAL`)
    // ---------------------------------------------------------------------
    cfg.mcp.approval_policy = "strict".into();
    store.save_settings(&cfg).unwrap();

    // 4A. Move dev_host into prod_group WHILE approval is pending -> must abort!
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_t = Arc::clone(&mcp);
        let store_t = Arc::clone(&store);
        let dev_host_c = dev_host.clone();
        let prod_gid = prod_group.id.clone();
        let toctou_task = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            // Escalate dev_host into prod-group while approval is waiting
            store_t
                .save_host(&HostInput {
                    id: Some(dev_host_c.id.clone()),
                    label: dev_host_c.label.clone(),
                    address: dev_host_c.address.clone(),
                    port: dev_host_c.port,
                    group_id: Some(prod_gid),
                    ip_version: None,
                    os_name: None,
                    ssh_config: dev_host_c.ssh_config.clone(),
                    environment: None, // now inherits Prod!
                    protection_mode: Some(HostProtectionMode::Standard),
                    password: None,
                    clear_password: false,
                    proxy_password: None,
                    clear_proxy_password: false,
                    tags: vec![],
                    ..Default::default()
                })
                .unwrap();
            mcp_t.respond_approval(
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
        let resp = client
            .call_tool(tool_params(
                "send_input",
                serde_json::json!({ "sessionId": dev_sid, "data": "TOCTOU_ENV_MUST_NOT_RUN\r" }),
            ))
            .await
            .unwrap();
        toctou_task.await.unwrap();
        let (is_err, body) = extract_tool_json(&resp);
        assert!(
            is_err && body["code"] == "POLICY_CHANGED_DURING_APPROVAL",
            "expected POLICY_CHANGED_DURING_APPROVAL after env escalation, got {body}"
        );
    }

    // Restore dev_host to dev_group, then test protection escalation during approval!
    store
        .save_host(&HostInput {
            id: Some(dev_host.id.clone()),
            label: dev_host.label.clone(),
            address: dev_host.address.clone(),
            port: dev_host.port,
            group_id: Some(dev_group.id.clone()),
            ip_version: None,
            os_name: None,
            ssh_config: dev_host.ssh_config.clone(),
            environment: Some(HostEnvironment::Dev),
            protection_mode: Some(HostProtectionMode::Standard),
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();

    // 4B. Escalate protection_mode to StrictReadonly WHILE approval is pending -> must abort!
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_t = Arc::clone(&mcp);
        let store_t = Arc::clone(&store);
        let dev_host_c = dev_host.clone();
        let dev_gid = dev_group.id.clone();
        let toctou_task = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            store_t
                .save_host(&HostInput {
                    id: Some(dev_host_c.id.clone()),
                    label: dev_host_c.label.clone(),
                    address: dev_host_c.address.clone(),
                    port: dev_host_c.port,
                    group_id: Some(dev_gid),
                    ip_version: None,
                    os_name: None,
                    ssh_config: dev_host_c.ssh_config.clone(),
                    environment: Some(HostEnvironment::Dev),
                    protection_mode: Some(HostProtectionMode::StrictReadonly),
                    password: None,
                    clear_password: false,
                    proxy_password: None,
                    clear_proxy_password: false,
                    tags: vec![],
                    ..Default::default()
                })
                .unwrap();
            mcp_t.respond_approval(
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
        let resp = client
            .call_tool(tool_params(
                "send_input",
                serde_json::json!({ "sessionId": dev_sid, "data": "TOCTOU_PROT_MUST_NOT_RUN\r" }),
            ))
            .await
            .unwrap();
        toctou_task.await.unwrap();
        let (is_err, body) = extract_tool_json(&resp);
        assert!(
            is_err && body["code"] == "POLICY_CHANGED_DURING_APPROVAL",
            "expected POLICY_CHANGED_DURING_APPROVAL after protection escalation, got {body}"
        );
    }

    // Verify neither TOCTOU payload ever reached the SSH server
    tokio::time::sleep(Duration::from_millis(80)).await;
    let ssh_log = String::from_utf8_lossy(&received.lock().unwrap()).into_owned();
    assert!(!ssh_log.contains("TOCTOU_ENV_MUST_NOT_RUN"));
    assert!(!ssh_log.contains("TOCTOU_PROT_MUST_NOT_RUN"));
    assert!(ssh_log.contains("PROD_OK_1"));
    assert!(ssh_log.contains("PROD_OK_2"));

    let _ = sessions.close_session(&prod_sid);
    let _ = sessions.close_session(&guarded_prod_sid);
    let _ = sessions.close_session(&dev_sid);
    let _ = sessions.close_session(&local_sess.session_id);
    drop(client);
    server_task.abort();
}
