use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flip_core::cluster::patch::{
    ClusterPatchSpec, ExecutePreparedPatchRequest, ManualRollbackHostStatus,
    PrepareClusterPatchRequest, RollbackInitiator,
};
use flip_core::cluster::{ClusterActor, ClusterExecMode, ClusterStrategy, FrozenTargetSet};
use flip_core::keychain::InMemoryKeychain;
use flip_core::mcp::control::{
    McpApprovalDecision, McpApprovalPriority, McpControlRpcRequest, McpRuntime,
};
use flip_core::mcp::runtime_diff::{PendingRuntimeDiff, RuntimeDiffStore};
use flip_core::mcp::store::McpAuditQueryFilter;
use flip_core::mcp::{
    ALL_MCP_SCOPES, McpCallerIdentity, TextPatchHunk, summarize_tool_params_allowlist,
};
use flip_core::paths::FlipPaths;
use flip_core::pf::PortForwardManager;
use flip_core::session::SessionManager;
use flip_core::sftp::SftpManager;
use flip_core::store::entities::{HostEnvironment, HostInput, HostProtectionMode, SshConfigData};
use flip_core::store::{Store, new_uuid_v7};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, Status,
    StatusCode, Version,
};
use russh_sftp::server::Handler as SftpServerHandler;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("fl-{prefix}-{}", new_uuid_v7()));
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
}

impl MockFs {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            clock: 1_700_000_000,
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
            let mut st = self.fs.lock().unwrap();
            if let Some(node) = st.files.remove(&old) {
                st.files.insert(new, node);
                return Ok(Packet::Status(ok_status(id)));
            }
            return Err(StatusCode::NoSuchFile);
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

fn make_caller(name: &str, fp: &str) -> McpCallerIdentity {
    McpCallerIdentity {
        client_name: name.into(),
        client_version: "1.0.0".into(),
        transport: "stdio".into(),
        executable_path: Some("/usr/local/bin/agent".into()),
        ancestor_chain: vec!["zsh".into()],
        origin: None,
        fingerprint: fp.into(),
    }
}

fn make_host_input(
    label: &str,
    addr: &str,
    env: HostEnvironment,
    prot: HostProtectionMode,
) -> HostInput {
    HostInput {
        label: label.into(),
        address: addr.into(),
        port: 22,
        environment: Some(env),
        protection_mode: Some(prot),
        ssh_config: SshConfigData {
            username: Some("ops".into()),
            ..Default::default()
        },
        ..Default::default()
    }
}

struct M2Fixture {
    _dir: TempDirGuard,
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    sftp: Arc<SftpManager>,
    rt: Arc<McpRuntime>,
    caller: McpCallerIdentity,
    client_id: String,
    dev_host_id: String,
    prod_host_id: String,
}

fn setup_m2_fixture() -> M2Fixture {
    let dir = TempDirGuard::new("v05-m2");
    let paths = FlipPaths::from_data_dir(dir.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let mut cfg = store.get_settings().unwrap();
    cfg.mcp.server_enabled = true;
    cfg.mcp.approval_policy = "strict".into();
    cfg.mcp.approval_timeout_secs = 30;
    store.save_settings(&cfg).unwrap();

    let dev_host = store
        .save_host(&make_host_input(
            "dev-app-01",
            "10.0.1.11",
            HostEnvironment::Dev,
            HostProtectionMode::Standard,
        ))
        .unwrap();
    let prod_host = store
        .save_host(&make_host_input(
            "prod-app-01",
            "10.0.2.11",
            HostEnvironment::Prod,
            HostProtectionMode::Standard,
        ))
        .unwrap();

    let caller = make_caller("m2-agent", "fp-m2-agent");
    let scopes: Vec<String> = ALL_MCP_SCOPES.iter().map(|s| (*s).to_string()).collect();
    let saved = store
        .upsert_mcp_client(&caller.client_name, &caller.fingerprint, &scopes)
        .unwrap();

    let sessions = Arc::new(SessionManager::new());
    let sftp = Arc::new(SftpManager::new());
    let pf = Arc::new(PortForwardManager::new());
    let rt = McpRuntime::new(
        Arc::clone(&store),
        dir.0.clone(),
        Arc::clone(&sessions),
        Arc::clone(&sftp),
        pf,
    );
    M2Fixture {
        _dir: dir,
        store,
        sessions,
        sftp,
        rt,
        caller,
        client_id: saved.id,
        dev_host_id: dev_host.id,
        prod_host_id: prod_host.id,
    }
}

#[tokio::test]
async fn m2_dual_semaphores_out_of_order_approval_deny_all_and_priority() {
    let fx = setup_m2_fixture();
    let mut rx_appr = fx.rt.subscribe_approvals();

    // Spawn 4 pending approvals (equals MAX_GLOBAL_MCP_CONCURRENCY = 4!)
    let mut handles = Vec::new();
    for i in 0..4 {
        let rt_c = Arc::clone(&fx.rt);
        let caller = fx.caller.clone();
        let host_id = if i == 3 {
            fx.prod_host_id.clone()
        } else {
            fx.dev_host_id.clone()
        };
        handles.push(tokio::spawn(async move {
            rt_c.handle_rpc(McpControlRpcRequest {
                caller,
                method: "tools/call".into(),
                params: serde_json::json!({
                    "name": "close_sftp",
                    "arguments": { "sftpId": format!("missing-sftp-{i}") }
                }),
            })
            .await
            // Keep unused host_id out by testing connect_host / open_sftp below
            .ok || !host_id.is_empty()
        }));
    }
    // Wait for those quick non-pending calls to settle, then trigger 4 REAL pending approvals via `open_sftp`
    for h in handles {
        let _ = h.await;
    }

    let mut pending_handles = Vec::new();
    for i in 0..4 {
        let rt_c = Arc::clone(&fx.rt);
        let caller = fx.caller.clone();
        let target_host_id = if i == 2 {
            fx.prod_host_id.clone()
        } else {
            fx.dev_host_id.clone()
        };
        pending_handles.push(tokio::spawn(async move {
            rt_c.handle_rpc(McpControlRpcRequest {
                caller,
                method: "tools/call".into(),
                params: serde_json::json!({
                    "name": "open_sftp",
                    "arguments": { "hostId": target_host_id }
                }),
            })
            .await
        }));
    }

    // Collect all 4 queued requests
    let mut reqs = Vec::new();
    for _ in 0..4 {
        let req = tokio::time::timeout(Duration::from_secs(3), rx_appr.recv())
            .await
            .expect("approval request arrives")
            .unwrap();
        reqs.push(req);
    }

    // Verify monotonic queue_seq + snapshot_version + priority classification (D1)
    let snap = fx.rt.list_pending_approvals();
    assert_eq!(snap.items.len(), 4);
    assert!(
        snap.items
            .windows(2)
            .all(|w| w[0].queue_seq < w[1].queue_seq)
    );
    let high_count = snap
        .items
        .iter()
        .filter(|r| r.priority == McpApprovalPriority::High)
        .count();
    let normal_count = snap
        .items
        .iter()
        .filter(|r| r.priority == McpApprovalPriority::Normal)
        .count();
    assert_eq!(high_count, 1, "PROD request must be High priority");
    assert_eq!(
        normal_count, 3,
        "Dev routine requests must be Normal priority"
    );

    // P2-3: While 4 approvals sit pending, a 5th read-only `list_hosts` call MUST NOT block!
    let ro_resp = tokio::time::timeout(
        Duration::from_secs(2),
        fx.rt.handle_rpc(McpControlRpcRequest {
            caller: fx.caller.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "list_hosts", "arguments": {} }),
        }),
    )
    .await
    .expect("read-only tool must not be starved by 4 pending approvals");
    assert!(ro_resp.ok, "list_hosts failed: {:?}", ro_resp.error_message);

    // Out-of-order response: deny item #2 (index 1) first and verify snapshot_version advances
    let ver_before = snap.snapshot_version;
    let second_id = snap.items[1].request_id.clone();
    assert!(fx.rt.respond_approval(
        &second_id,
        McpApprovalDecision {
            approved: false,
            ..Default::default()
        }
    ));
    let snap_after_one = fx.rt.list_pending_approvals();
    assert_eq!(snap_after_one.items.len(), 3);
    assert!(snap_after_one.snapshot_version > ver_before);
    assert!(
        !snap_after_one
            .items
            .iter()
            .any(|r| r.request_id == second_id)
    );

    // Batch Deny All drains remaining 3 cleanly
    let denied_n = fx.rt.deny_all_pending_approvals();
    assert_eq!(denied_n, 3);
    let snap_empty = fx.rt.list_pending_approvals();
    assert!(snap_empty.items.is_empty());
    assert!(snap_empty.snapshot_version >= snap_after_one.snapshot_version + 3);

    for h in pending_handles {
        let resp = h.await.unwrap();
        assert!(!resp.ok);
        assert_eq!(resp.error_code.as_deref(), Some("USER_DECLINED"));
    }
}

#[tokio::test]
async fn m2_allowlist_audit_redaction_runtime_diff_bounds_and_private_skeleton() {
    let fx = setup_m2_fixture();
    let mut cfg = fx.store.get_settings().unwrap();
    cfg.mcp.approval_policy = "auto".into();
    fx.store.save_settings(&cfg).unwrap();

    // 1. Unit-verify `summarize_tool_params_allowlist` drops raw file/patch/input bodies
    let write_sum = summarize_tool_params_allowlist(
        "sftp_write_file",
        &serde_json::json!({
            "sftpId": "sf-1",
            "remotePath": "/etc/app/secrets.env",
            "content": "DB_PASSWORD=super_raw_secret_value_999\nAPI_KEY=sk-proj-1234567890abcdef1234567890",
            "backup": true
        }),
    );
    assert!(!write_sum.contains("super_raw_secret_value_999"));
    assert!(!write_sum.contains("sk-proj-1234567890"));
    assert!(write_sum.contains("\"contentBytes\""));
    assert!(write_sum.contains("/etc/app/secrets.env"));

    let input_sum = summarize_tool_params_allowlist(
        "send_input",
        &serde_json::json!({
            "sessionId": "sess-1",
            "data": "mysql -uroot -pMyTopSecretPassword!\n"
        }),
    );
    assert!(!input_sum.contains("MyTopSecretPassword"));
    assert!(input_sum.contains("\"byteLen\""));

    let patch_sum = summarize_tool_params_allowlist(
        "broadcast_sftp_patch",
        &serde_json::json!({
            "remotePath": "/etc/nginx/nginx.conf",
            "oldText": "secret_old_token_abc",
            "newText": "secret_new_token_xyz",
            "strategy": "canary"
        }),
    );
    assert!(!patch_sum.contains("secret_old_token_abc"));
    assert!(!patch_sum.contains("secret_new_token_xyz"));
    assert!(patch_sum.contains("\"hunkCount\":1"));

    // 2. RuntimeDiffStore: redaction, 32 KiB entry truncation, FIFO eviction, & private rejection
    let diff_store = RuntimeDiffStore::new(512, 1024, 3);
    assert!(
        !diff_store.insert(
            "priv-1".into(),
            "1".into(),
            PendingRuntimeDiff {
                tool: "sftp_write_file".into(),
                remote_path: "/etc/priv".into(),
                target_label: "priv".into(),
                added_lines: 1,
                removed_lines: 0,
                raw_diff: "+secret".into(),
                rollback_id: None,
            },
            true,
        ),
        "private session diff MUST be refused"
    );
    assert!(diff_store.is_empty());

    assert!(diff_store.insert(
        "a1".into(),
        "1".into(),
        PendingRuntimeDiff {
            tool: "sftp_write_file".into(),
            remote_path: "/etc/app.env".into(),
            target_label: "dev-01".into(),
            added_lines: 2,
            removed_lines: 1,
            raw_diff: format!(
                "+OPENAI_API_KEY=sk-proj-1234567890abcdef1234567890abcdef\n+{}",
                "X".repeat(900)
            ),
            rollback_id: None,
        },
        false,
    ));
    let rec1 = diff_store.get("a1").unwrap();
    assert!(rec1.truncated);
    assert!(
        !rec1.diff_text.contains("sk-proj-1234567890abcdef"),
        "RuntimeDiffStore must redact secrets before storage: {}",
        rec1.diff_text
    );

    for i in 2..=5 {
        diff_store.insert(
            format!("a{i}"),
            format!("{i}"),
            PendingRuntimeDiff {
                tool: "sftp_patch_file".into(),
                remote_path: "/etc/x".into(),
                target_label: "dev".into(),
                added_lines: 1,
                removed_lines: 1,
                raw_diff: format!("-old{i}\n+new{i}"),
                rollback_id: None,
            },
            false,
        );
    }
    assert!(diff_store.len() <= 3, "FIFO entry cap must be enforced");
    assert!(
        diff_store.get("a1").is_none(),
        "oldest entry should be evicted"
    );
    assert!(diff_store.get("a5").is_some(), "newest entry should remain");

    // 3. End-to-end MCP sftp_write_file on NON-PRIVATE vs PRIVATE SFTP session
    let fs = Arc::new(Mutex::new(MockFs::new()));
    fs.lock()
        .unwrap()
        .put("/etc/demo.conf", b"worker_processes 1;\n");
    let sftp_id = spawn_mock_sftp(
        &fx.sftp,
        Arc::clone(&fx.store),
        &fx.dev_host_id,
        "dev-app-01",
        Arc::clone(&fs),
    )
    .await;

    let write_resp = fx
        .rt
        .handle_rpc(McpControlRpcRequest {
            caller: fx.caller.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({
                "name": "sftp_write_file",
                "arguments": {
                    "sftpId": sftp_id,
                    "remotePath": "/etc/demo.conf",
                    "content": "worker_processes 4;\n# token=sk-proj-9876543210abcdef9876543210abcdef\n"
                }
            }),
        })
        .await;
    assert!(
        write_resp.ok,
        "sftp_write_file failed: {:?}",
        write_resp.error_message
    );

    let logs = fx
        .store
        .list_mcp_audit_logs_filtered(&McpAuditQueryFilter {
            tool: Some("sftp_write_file".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(logs.len(), 1);
    let log = &logs[0];
    assert_eq!(log.actor_kind, "mcp");
    assert_eq!(log.execution_outcome, "succeeded");
    assert!(!log.private_session);
    assert!(!log.params_summary.contains("worker_processes 4"));
    assert!(!log.params_summary.contains("sk-proj-9876543210"));
    assert!(log.change_stats.is_some());
    let rt_diff = fx
        .rt
        .runtime_diffs()
        .get(&log.id)
        .expect("non-private sftp_write_file must populate RuntimeDiffStore");
    assert!(
        !rt_diff.diff_text.contains("sk-proj-9876543210"),
        "stored runtime diff must be redacted"
    );

    // Now mark the SFTP session private and run another write -> MUST produce privacy skeleton + ZERO runtime diff!
    fx.sftp.set_session_private_mode(&sftp_id, true).unwrap();
    let priv_resp = fx
        .rt
        .handle_rpc(McpControlRpcRequest {
            caller: fx.caller.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({
                "name": "sftp_write_file",
                "arguments": {
                    "sftpId": sftp_id,
                    "remotePath": "/etc/demo.conf",
                    "content": "worker_processes 8;\n"
                }
            }),
        })
        .await;
    assert!(priv_resp.ok);
    let logs_after = fx
        .store
        .list_mcp_audit_logs_filtered(&McpAuditQueryFilter {
            tool: Some("sftp_write_file".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(logs_after.len(), 2);
    let priv_log = &logs_after[0]; // newest first
    assert!(priv_log.private_session);
    assert_eq!(priv_log.params_summary, "[PRIVATE SESSION REDACTED]");
    assert!(priv_log.target_hosts.is_empty());
    assert!(priv_log.change_stats.is_none());
    assert!(
        fx.rt.runtime_diffs().get(&priv_log.id).is_none(),
        "private session MUST NOT write into RuntimeDiffStore"
    );
}

#[tokio::test]
async fn m2_human_takeover_mcp_rollback_conflict_and_window_isolation() {
    let fx = setup_m2_fixture();
    let mut cfg = fx.store.get_settings().unwrap();
    cfg.mcp.approval_policy = "auto".into();
    fx.store.save_settings(&cfg).unwrap();

    let fs = Arc::new(Mutex::new(MockFs::new()));
    let original = b"listen 80;\nworker_connections 512;\n";
    fs.lock().unwrap().put("/etc/nginx.conf", original);

    let _sftp_id = spawn_mock_sftp(
        &fx.sftp,
        Arc::clone(&fx.store),
        &fx.dev_host_id,
        "dev-app-01",
        Arc::clone(&fs),
    )
    .await;

    // 1. MCP client executes `broadcast_sftp_patch`
    let resp = fx
        .rt
        .handle_rpc(McpControlRpcRequest {
            caller: fx.caller.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({
                "name": "broadcast_sftp_patch",
                "arguments": {
                    "hostIds": [fx.dev_host_id],
                    "remotePath": "/etc/nginx.conf",
                    "oldText": "worker_connections 512;",
                    "newText": "worker_connections 2048;",
                    "strategy": "parallel",
                    "backup": true
                }
            }),
        })
        .await;
    assert!(
        resp.ok,
        "broadcast_sftp_patch failed: {:?}",
        resp.error_message
    );
    let res = resp.result.unwrap();
    let rollback_id = res["rollbackId"]
        .as_str()
        .expect("rollbackId returned")
        .to_string();
    assert_eq!(
        fs.lock().unwrap().get("/etc/nginx.conf").unwrap(),
        b"listen 80;\nworker_connections 2048;\n"
    );

    // Verify audit timeline recorded rollback_id + change_stats + runtime diff
    let patch_logs = fx
        .store
        .list_mcp_audit_logs_filtered(&McpAuditQueryFilter {
            tool: Some("broadcast_sftp_patch".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(patch_logs.len(), 1);
    assert_eq!(
        patch_logs[0].rollback_id.as_deref(),
        Some(rollback_id.as_str())
    );
    assert_eq!(patch_logs[0].execution_outcome, "succeeded");
    assert!(fx.rt.runtime_diffs().get(&patch_logs[0].id).is_some());

    let patches = fx.rt.cluster().patches();
    // Window isolation: GUI window "main" normal list does NOT contain MCP rollback
    assert!(patches.list_rollbacks_for_window("main").is_empty());
    // Dedicated MCP rollback listing DOES contain it with Mcp initiator attribution
    let mcp_rollbacks = patches.list_mcp_rollbacks();
    assert_eq!(mcp_rollbacks.len(), 1);
    assert_eq!(mcp_rollbacks[0].rollback_id, rollback_id);
    assert_eq!(
        mcp_rollbacks[0].initiated_by,
        RollbackInitiator::Mcp {
            client_id: fx.client_id.clone(),
            client_name: "m2-agent".into(),
        }
    );

    // 2. MCP actor MUST be denied takeover rollback (`MCP_TAKEOVER_FORBIDDEN`)
    let mcp_try = patches
        .takeover_mcp_rollback(
            Arc::clone(&fx.store),
            Arc::clone(&fx.sessions),
            Arc::clone(&fx.sftp),
            &rollback_id,
            &ClusterActor::McpClient {
                client_id: fx.client_id.clone(),
                client_name: "m2-agent".into(),
            },
            None,
            None,
            false,
        )
        .await;
    assert!(mcp_try.is_err());
    assert_eq!(
        mcp_try.unwrap_err().to_payload().code,
        "MCP_TAKEOVER_FORBIDDEN"
    );

    // 3. Also create a GUI rollback in window "win-2" and verify window "main" CANNOT touch it
    //    either via `rollback_patch_batch` OR via `takeover_mcp_rollback`!
    let dev_rec = fx.store.get_host(&fx.dev_host_id).unwrap();
    let frozen = Arc::new(FrozenTargetSet::from_hosts(&fx.store, &[dev_rec]).unwrap());
    let gui_prep = patches
        .prepare_cluster_patch(
            Arc::clone(&fx.store),
            Arc::clone(&fx.sessions),
            Arc::clone(&fx.sftp),
            Arc::clone(&frozen),
            PrepareClusterPatchRequest {
                owner_window: "win-2".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "win-2".into(),
                },
                remote_path: "/etc/nginx.conf".into(),
                patch_spec: ClusterPatchSpec::Hunks {
                    hunks: vec![TextPatchHunk {
                        old_text: "worker_connections 2048;".into(),
                        new_text: "worker_connections 4096;".into(),
                        replace_all: false,
                    }],
                },
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                backup: false,
                abort_on_precheck_fail: true,
                verify_command: None,
                verify_exec_mode: ClusterExecMode::ExecOnly,
                verify_timeout_secs: 10,
                rollback_on_verify_fail: false,
                rollback_on_verify_timeout: false,
                display_names: HashMap::new(),
                keep_new_sftp_open: false,
                accept_new_host_keys: false,
            },
        )
        .await
        .unwrap();
    let gui_rep = patches
        .execute_prepared_patch(
            Arc::clone(&fx.store),
            Arc::clone(&fx.sessions),
            Arc::clone(&fx.sftp),
            fx.rt.session_write_locks(),
            ExecutePreparedPatchRequest {
                patch_id: gui_prep.patch_id,
                owner_window: "win-2".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "win-2".into(),
                },
                expected_remote_path: Some("/etc/nginx.conf".into()),
                expected_target_set_hash: Some(gui_prep.target_set_hash),
                allow_without_full_rollback: false,
                task_auth: None,
                total_deadline: None,
            },
        )
        .await
        .unwrap();
    let win2_rb_id = gui_rep.rollback_id.unwrap();
    // Window "main" CANNOT touch "win-2" GUI rollback via takeover!
    assert!(
        patches
            .takeover_mcp_rollback(
                Arc::clone(&fx.store),
                Arc::clone(&fx.sessions),
                Arc::clone(&fx.sftp),
                &win2_rb_id,
                &ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                None,
                None,
                false,
            )
            .await
            .is_err()
    );

    // 4. Third-party edit conflict test: because "win-2" modified `/etc/nginx.conf` to 4096,
    //    taking over the earlier MCP rollback (which expects 2048) MUST abort with `ROLLBACK_ABORTED_CONFLICT`!
    let conflict_rep = patches
        .takeover_mcp_rollback(
            Arc::clone(&fx.store),
            Arc::clone(&fx.sessions),
            Arc::clone(&fx.sftp),
            &rollback_id,
            &ClusterActor::HumanGui {
                owner_window: "main".into(),
            },
            None,
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(conflict_rep.conflicted, 1);
    assert_eq!(conflict_rep.succeeded, 0);
    assert_eq!(
        conflict_rep.results[0].status,
        ManualRollbackHostStatus::RollbackAbortedConflict
    );
    // Remote file remains 4096 (third-party edit preserved!)
    assert_eq!(
        fs.lock().unwrap().get("/etc/nginx.conf").unwrap(),
        b"listen 80;\nworker_connections 4096;\n"
    );

    // 5. Roll back "win-2" first (back to 2048), then Human GUI Takeover MCP Rollback succeeds back to 512!
    let win2_rb = patches
        .rollback_patch_batch(
            Arc::clone(&fx.store),
            Arc::clone(&fx.sessions),
            Arc::clone(&fx.sftp),
            &win2_rb_id,
            "win-2",
            &ClusterActor::HumanGui {
                owner_window: "win-2".into(),
            },
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(win2_rb.succeeded, 1);
    assert_eq!(
        fs.lock().unwrap().get("/etc/nginx.conf").unwrap(),
        b"listen 80;\nworker_connections 2048;\n"
    );

    let ok_takeover = patches
        .takeover_mcp_rollback(
            Arc::clone(&fx.store),
            Arc::clone(&fx.sessions),
            Arc::clone(&fx.sftp),
            &rollback_id,
            &ClusterActor::HumanGui {
                owner_window: "main".into(),
            },
            None,
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(ok_takeover.succeeded, 1);
    assert_eq!(ok_takeover.conflicted, 0);
    assert_eq!(
        ok_takeover.initiated_by,
        Some(RollbackInitiator::Mcp {
            client_id: fx.client_id.clone(),
            client_name: "m2-agent".into(),
        })
    );
    assert_eq!(fs.lock().unwrap().get("/etc/nginx.conf").unwrap(), original);
}
