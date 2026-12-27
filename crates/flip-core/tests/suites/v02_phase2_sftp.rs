use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flip_core::error::FlipError;
use flip_core::keychain::InMemoryKeychain;
use flip_core::paths::FlipPaths;
use flip_core::sftp::{
    DEFAULT_EDITOR_MAX_BYTES, SftpBatchOutcome, SftpConflictCheckItem, SftpConflictPolicy,
    SftpManager, SftpSafeWriteOptions, SftpWriteCaller, SftpWriteEnv, TransferDirection,
    TransferStatus, WriteRemoteTextResult,
};
use flip_core::store::entities::{HostInput, SshConfigData};
use flip_core::store::{Store, new_uuid_v7};
use russh_sftp::client::SftpSession;
use russh_sftp::extensions;
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, SftpString,
    Status, StatusCode, Version,
};
use russh_sftp::server::Handler;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("flip-{prefix}-{}", new_uuid_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone)]
enum MockNode {
    File {
        data: Vec<u8>,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime: u32,
    },
    Dir {
        mode: u32,
        uid: u32,
        gid: u32,
        mtime: u32,
    },
    Symlink {
        target: String,
    },
}

impl MockNode {
    fn to_attrs(&self) -> FileAttributes {
        match self {
            MockNode::File {
                data,
                mode,
                uid,
                gid,
                mtime,
            } => FileAttributes {
                size: Some(data.len() as u64),
                uid: Some(*uid),
                user: None,
                gid: Some(*gid),
                group: None,
                permissions: Some(0o100000 | (*mode & 0o7777)),
                atime: Some(*mtime),
                mtime: Some(*mtime),
            },
            MockNode::Dir {
                mode,
                uid,
                gid,
                mtime,
            } => FileAttributes {
                size: Some(0),
                uid: Some(*uid),
                user: None,
                gid: Some(*gid),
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
struct MockFaults {
    advertise_posix_rename: bool,
    parent_dir_read_only: bool,
    drop_on_posix_rename: bool,
    new_file_uid: u32,
    new_file_gid: u32,
    ignore_chown: bool,
    chunk_delay_ms: u64,
    mutate_on_temp_close: Option<(String, Vec<u8>)>,
    fail_open_paths: Vec<String>,
}

impl Default for MockFaults {
    fn default() -> Self {
        Self {
            advertise_posix_rename: true,
            parent_dir_read_only: false,
            drop_on_posix_rename: false,
            new_file_uid: 1000,
            new_file_gid: 1000,
            ignore_chown: false,
            chunk_delay_ms: 0,
            mutate_on_temp_close: None,
            fail_open_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Default)]
struct MockFsState {
    nodes: BTreeMap<String, MockNode>,
    observed_temp_create_modes: Vec<(String, u32, bool)>, // (path, mode, had_excl)
    clock: u32,
}

impl MockFsState {
    fn new() -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "/".into(),
            MockNode::Dir {
                mode: 0o755,
                uid: 0,
                gid: 0,
                mtime: 1_700_000_000,
            },
        );
        nodes.insert(
            "/etc".into(),
            MockNode::Dir {
                mode: 0o755,
                uid: 0,
                gid: 0,
                mtime: 1_700_000_000,
            },
        );
        Self {
            nodes,
            observed_temp_create_modes: Vec::new(),
            clock: 1_700_000_100,
        }
    }

    fn tick(&mut self) -> u32 {
        self.clock += 1;
        self.clock
    }

    fn resolve_target(&self, path: &str) -> String {
        let mut cur = path.to_string();
        for _ in 0..8 {
            match self.nodes.get(&cur) {
                Some(MockNode::Symlink { target }) => cur = target.clone(),
                _ => break,
            }
        }
        cur
    }
}

struct OpenFileHandle {
    path: String,
    is_write: bool,
    dir_entries: Option<Vec<File>>,
}

struct MockSftpHandler {
    fs: Arc<Mutex<MockFsState>>,
    faults: Arc<Mutex<MockFaults>>,
    next_handle: u64,
    handles: HashMap<SftpHandle, OpenFileHandle>,
    kill_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

fn parse_two_ssh_strings(data: &[u8]) -> Option<(String, String)> {
    if data.len() < 4 {
        return None;
    }
    let len1 = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if data.len() < 4 + len1 + 4 {
        return None;
    }
    let s1 = String::from_utf8(data[4..4 + len1].to_vec()).ok()?;
    let off2 = 4 + len1;
    let len2 =
        u32::from_be_bytes([data[off2], data[off2 + 1], data[off2 + 2], data[off2 + 3]]) as usize;
    if data.len() < off2 + 4 + len2 {
        return None;
    }
    let s2 = String::from_utf8(data[off2 + 4..off2 + 4 + len2].to_vec()).ok()?;
    Some((s1, s2))
}

fn status_ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en-US".into(),
    }
}

impl Handler for MockSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        let mut ext = HashMap::new();
        if self.faults.lock().unwrap().advertise_posix_rename {
            ext.insert(extensions::POSIX_RENAME.to_string(), "1".to_string());
        }
        Ok(Version {
            version: 3,
            extensions: ext,
        })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let path = filename.to_string();
        let faults = self.faults.lock().unwrap().clone();
        if faults.fail_open_paths.iter().any(|p| p == &path) {
            return Err(StatusCode::PermissionDenied);
        }

        let mut st = self.fs.lock().unwrap();
        let is_create = pflags.contains(OpenFlags::CREATE);
        let is_excl = pflags.contains(OpenFlags::EXCLUDE);
        let is_trunc = pflags.contains(OpenFlags::TRUNCATE);
        let is_write = pflags.contains(OpenFlags::WRITE);

        if is_create && is_excl {
            if faults.parent_dir_read_only {
                return Err(StatusCode::PermissionDenied);
            }
            if st.nodes.contains_key(&path) {
                return Err(StatusCode::Failure);
            }
            let mode = attrs.permissions.unwrap_or(0o644) & 0o7777;
            if path.contains(".flip-tmp-") {
                st.observed_temp_create_modes
                    .push((path.clone(), mode, is_excl));
            }
            let mtime = st.tick();
            st.nodes.insert(
                path.clone(),
                MockNode::File {
                    data: Vec::new(),
                    mode,
                    uid: faults.new_file_uid,
                    gid: faults.new_file_gid,
                    mtime,
                },
            );
        } else {
            let resolved = st.resolve_target(&path);
            match st.nodes.get_mut(&resolved) {
                Some(MockNode::File { data, mtime, .. }) => {
                    if is_trunc {
                        data.clear();
                        *mtime += 1;
                    }
                }
                Some(MockNode::Dir { .. }) => return Err(StatusCode::Failure),
                None if is_create => {
                    let mode = attrs.permissions.unwrap_or(0o644) & 0o7777;
                    let mtime = st.tick();
                    st.nodes.insert(
                        resolved.clone(),
                        MockNode::File {
                            data: Vec::new(),
                            mode,
                            uid: faults.new_file_uid,
                            gid: faults.new_file_gid,
                            mtime,
                        },
                    );
                }
                _ => return Err(StatusCode::NoSuchFile),
            }
        }

        self.next_handle += 1;
        let h = SftpHandle::from(format!("h{}", self.next_handle));
        self.handles.insert(
            h.clone(),
            OpenFileHandle {
                path,
                is_write,
                dir_entries: None,
            },
        );
        Ok(Handle { id, handle: h })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        if let Some(open) = self.handles.remove(&handle)
            && open.is_write
            && open.path.contains(".flip-tmp-")
        {
            let mutate = self.faults.lock().unwrap().mutate_on_temp_close.take();
            if let Some((target_path, new_bytes)) = mutate {
                let mut st = self.fs.lock().unwrap();
                let mtime = st.tick();
                if let Some(MockNode::File {
                    data, mtime: mt, ..
                }) = st.nodes.get_mut(&target_path)
                {
                    *data = new_bytes;
                    *mt = mtime;
                }
            }
        }
        Ok(status_ok(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let delay = self.faults.lock().unwrap().chunk_delay_ms;
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        let path = self
            .handles
            .get(&handle)
            .ok_or(StatusCode::Failure)?
            .path
            .clone();
        let st = self.fs.lock().unwrap();
        let resolved = st.resolve_target(&path);
        let Some(MockNode::File { data, .. }) = st.nodes.get(&resolved) else {
            return Err(StatusCode::NoSuchFile);
        };
        let off = offset as usize;
        if off >= data.len() {
            return Err(StatusCode::Eof);
        }
        let end = (off + len as usize).min(data.len());
        Ok(Data {
            id,
            data: data[off..end].to_vec(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let delay = self.faults.lock().unwrap().chunk_delay_ms;
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        let path = self
            .handles
            .get(&handle)
            .ok_or(StatusCode::Failure)?
            .path
            .clone();
        let mut st = self.fs.lock().unwrap();
        let resolved = st.resolve_target(&path);
        let tick = st.tick();
        let Some(MockNode::File {
            data: buf, mtime, ..
        }) = st.nodes.get_mut(&resolved)
        else {
            return Err(StatusCode::NoSuchFile);
        };
        let off = offset as usize;
        let end = off + data.len();
        if buf.len() < end {
            buf.resize(end, 0);
        }
        buf[off..end].copy_from_slice(&data);
        *mtime = tick;
        Ok(status_ok(id))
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
        let resolved = st.resolve_target(&path.to_string());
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
            .ok_or(StatusCode::Failure)?
            .path
            .clone();
        self.stat(id, SftpString::from(path)).await
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let ignore_chown = self.faults.lock().unwrap().ignore_chown;
        let mut st = self.fs.lock().unwrap();
        let resolved = st.resolve_target(&path.to_string());
        let Some(node) = st.nodes.get_mut(&resolved) else {
            return Err(StatusCode::NoSuchFile);
        };
        match node {
            MockNode::File { mode, uid, gid, .. } | MockNode::Dir { mode, uid, gid, .. } => {
                if let Some(p) = attrs.permissions {
                    *mode = p & 0o7777;
                }
                if !ignore_chown {
                    if let Some(u) = attrs.uid {
                        *uid = u;
                    }
                    if let Some(g) = attrs.gid {
                        *gid = g;
                    }
                }
            }
            MockNode::Symlink { .. } => {}
        }
        Ok(status_ok(id))
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let st = self.fs.lock().unwrap();
        let resolved = st.resolve_target(&path.to_string());
        Ok(Name {
            id,
            files: vec![File::dummy(resolved)],
        })
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        let mut st = self.fs.lock().unwrap();
        if st.nodes.remove(&filename.to_string()).is_some() {
            Ok(status_ok(id))
        } else {
            Err(StatusCode::NoSuchFile)
        }
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let mut st = self.fs.lock().unwrap();
        let p = path.to_string();
        if st.nodes.contains_key(&p) {
            return Err(StatusCode::Failure);
        }
        let mtime = st.tick();
        st.nodes.insert(
            p,
            MockNode::Dir {
                mode: 0o755,
                uid: 1000,
                gid: 1000,
                mtime,
            },
        );
        Ok(status_ok(id))
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let dir = path.to_string().trim_end_matches('/').to_string();
        let prefix = if dir.is_empty() {
            "/".to_string()
        } else {
            format!("{dir}/")
        };
        let st = self.fs.lock().unwrap();
        let mut entries = Vec::new();
        for (k, node) in &st.nodes {
            if let Some(rest) = k.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                entries.push(File::new(rest, node.to_attrs()));
            }
        }
        self.next_handle += 1;
        let h = SftpHandle::from(format!("d{}", self.next_handle));
        self.handles.insert(
            h.clone(),
            OpenFileHandle {
                path: dir,
                is_write: false,
                dir_entries: Some(entries),
            },
        );
        Ok(Handle { id, handle: h })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let open = self.handles.get_mut(&handle).ok_or(StatusCode::Failure)?;
        let Some(entries) = open.dir_entries.take() else {
            return Err(StatusCode::Eof);
        };
        if entries.is_empty() {
            return Err(StatusCode::Eof);
        }
        Ok(Name { id, files: entries })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        let mut st = self.fs.lock().unwrap();
        let old = oldpath.to_string();
        let new = newpath.to_string();
        // SFTP v3 rename refuses overwriting an existing destination
        if st.nodes.contains_key(&new) {
            return Err(StatusCode::Failure);
        }
        let Some(node) = st.nodes.remove(&old) else {
            return Err(StatusCode::NoSuchFile);
        };
        st.nodes.insert(new, node);
        Ok(status_ok(id))
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> Result<Packet, Self::Error> {
        if request == extensions::POSIX_RENAME {
            let faults = self.faults.lock().unwrap().clone();
            if faults.drop_on_posix_rename {
                // Drop the connection after receiving posix_rename without replying!
                if let Some(tx) = self.kill_tx.take() {
                    let _ = tx.send(());
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
                return Err(StatusCode::ConnectionLost);
            }
            let Some((old, new)) = parse_two_ssh_strings(&data) else {
                return Err(StatusCode::BadMessage);
            };
            let mut st = self.fs.lock().unwrap();
            let Some(node) = st.nodes.remove(&old) else {
                return Err(StatusCode::NoSuchFile);
            };
            st.nodes.insert(new, node);
            return Ok(Packet::Status(status_ok(id)));
        }
        Err(StatusCode::OpUnsupported)
    }
}

/// Spawn a deterministic wire-level SFTP session connected to `MockSftpHandler` over `tokio::io::duplex`.
async fn spawn_mock_sftp(
    mgr: &SftpManager,
    store: Option<Arc<Store>>,
    host_id: Option<String>,
    fs: Arc<Mutex<MockFsState>>,
    faults: Arc<Mutex<MockFaults>>,
) -> String {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();
    let handler = MockSftpHandler {
        fs,
        faults,
        next_handle: 0,
        handles: HashMap::new(),
        kill_tx: Some(kill_tx),
    };

    // Run server loop with kill switch so `drop_on_posix_rename` closes the stream immediately
    let server_handle = tokio::spawn(async move {
        let inner = tokio::spawn(async move {
            russh_sftp::server::run(server_io, handler).await;
            std::future::pending::<()>().await;
        });
        let _ = kill_rx.await;
        inner.abort();
    });
    // Detach background mock server task; dropped cleanly when session completes.
    drop(server_handle);

    let session = SftpSession::new(client_io).await.expect("SftpSession::new");
    session.set_timeout(2);
    let info = mgr.register_sftp_session(session, store, host_id, "mock".into(), "/etc".into());
    info.sftp_id
}

fn seed_host_with_env(
    store: &Store,
    db_path: &std::path::Path,
    label: &str,
    env: Option<&str>,
) -> String {
    let h = store
        .save_host(&HostInput {
            id: None,
            label: label.into(),
            address: "10.0.0.1".into(),
            port: 22,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData::default(),
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();
    if let Some(e) = env {
        let conn = rusqlite::Connection::open(db_path).unwrap();
        conn.execute(
            "UPDATE hosts SET environment = ?1 WHERE id = ?2",
            rusqlite::params![e, h.id],
        )
        .unwrap();
    }
    h.id
}

#[tokio::test]
async fn t2_1_and_t2_2_cancel_upload_and_download_preserve_originals_with_zero_temp_residue() {
    let tmp = TempDirGuard::new("v02-sftp-cancel");
    let fs = Arc::new(Mutex::new(MockFsState::new()));
    let original_remote = b"ORIGINAL_REMOTE_PRODUCTION_CONFIG_V1".to_vec();
    fs.lock().unwrap().nodes.insert(
        "/etc/app.conf".into(),
        MockNode::File {
            data: original_remote.clone(),
            mode: 0o600,
            uid: 1000,
            gid: 1000,
            mtime: 1_700_000_050,
        },
    );
    // Large remote file (~1.5 MiB) for download cancel
    let big_remote = vec![b'R'; 1536 * 1024];
    fs.lock().unwrap().nodes.insert(
        "/etc/big.bin".into(),
        MockNode::File {
            data: big_remote,
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime: 1_700_000_051,
        },
    );

    let faults = Arc::new(Mutex::new(MockFaults {
        chunk_delay_ms: 40,
        ..Default::default()
    }));

    let mgr = Arc::new(SftpManager::new());
    let sftp_id = spawn_mock_sftp(&mgr, None, None, Arc::clone(&fs), Arc::clone(&faults)).await;

    // 1. Cancel UPLOAD mid-stream -> original remote file MUST remain intact & no `.flip-tmp-*` left!
    let local_upload = tmp.0.join("new_app.conf");
    std::fs::write(&local_upload, vec![b'U'; 1536 * 1024]).unwrap();

    let mut rx = mgr.subscribe_progress();
    let mgr_c = Arc::clone(&mgr);
    let cancel_task = tokio::spawn(async move {
        while let Ok(ev) = rx.recv().await {
            if ev.direction == TransferDirection::Upload && ev.status == TransferStatus::Running {
                tokio::time::sleep(Duration::from_millis(25)).await;
                mgr_c.cancel_transfer(&ev.transfer_id);
                break;
            }
        }
    });

    let up_prog = mgr
        .upload_file(&sftp_id, local_upload.to_str().unwrap(), "/etc/app.conf")
        .await
        .unwrap();
    cancel_task.await.unwrap();
    assert_eq!(up_prog.status, TransferStatus::Cancelled);

    {
        let st = fs.lock().unwrap();
        match st.nodes.get("/etc/app.conf") {
            Some(MockNode::File { data, .. }) => assert_eq!(data, &original_remote),
            other => panic!("original remote file corrupted: {other:?}"),
        }
        assert!(
            !st.nodes.keys().any(|k| k.contains(".flip-tmp-")),
            "cancelled upload leaked temp file: {:?}",
            st.nodes.keys().collect::<Vec<_>>()
        );
    }

    // 2. Cancel DOWNLOAD mid-stream -> original local file MUST remain intact & no `.flip-part-*` left!
    let local_dest = tmp.0.join("big.bin");
    std::fs::write(&local_dest, b"LOCAL_ORIGINAL_IMPORTANT_DATA").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&local_dest, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut rx2 = mgr.subscribe_progress();
    let mgr_c2 = Arc::clone(&mgr);
    let cancel_dl = tokio::spawn(async move {
        while let Ok(ev) = rx2.recv().await {
            if ev.direction == TransferDirection::Download && ev.status == TransferStatus::Running {
                tokio::time::sleep(Duration::from_millis(25)).await;
                mgr_c2.cancel_transfer(&ev.transfer_id);
                break;
            }
        }
    });

    let dl_prog = mgr
        .download_file_exact(&sftp_id, "/etc/big.bin", &local_dest)
        .await
        .unwrap();
    cancel_dl.await.unwrap();
    assert_eq!(dl_prog.status, TransferStatus::Cancelled);
    assert_eq!(
        std::fs::read(&local_dest).unwrap(),
        b"LOCAL_ORIGINAL_IMPORTANT_DATA"
    );
    let leftovers: Vec<_> = std::fs::read_dir(&tmp.0)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".flip-part-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "cancelled download leaked .flip-part-*"
    );

    // 3. Complete download overwrite preserves existing 0600 local permissions
    faults.lock().unwrap().chunk_delay_ms = 0;
    let dl_ok = mgr
        .download_file_exact(&sftp_id, "/etc/app.conf", &local_dest)
        .await
        .unwrap();
    assert_eq!(dl_ok.status, TransferStatus::Completed);
    assert_eq!(std::fs::read(&local_dest).unwrap(), original_remote);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&local_dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "local overwrite must preserve original 0600 mode"
        );
    }
}

#[tokio::test]
async fn t2_3_and_t2_4_non_atomic_policy_by_environment_and_caller_with_local_0600_backup() {
    let tmp = TempDirGuard::new("v02-sftp-non-atomic");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    let host_dev = seed_host_with_env(&store, &paths.db_path, "dev-box", Some("dev"));
    let host_unknown = seed_host_with_env(&store, &paths.db_path, "unknown-box", None);
    let host_prod = seed_host_with_env(&store, &paths.db_path, "prod-box", Some("prod"));

    let mgr = SftpManager::new();
    mgr.set_data_dir(paths.data_dir.clone());

    let fs = Arc::new(Mutex::new(MockFsState::new()));
    fs.lock().unwrap().nodes.insert(
        "/etc/service.conf".into(),
        MockNode::File {
            data: b"OLD_CONF_CONTENT".to_vec(),
            mode: 0o640,
            uid: 1000,
            gid: 1000,
            mtime: 1_700_000_050,
        },
    );
    // Server does NOT advertise posix-rename@openssh.com
    let faults = Arc::new(Mutex::new(MockFaults {
        advertise_posix_rename: false,
        ..Default::default()
    }));

    let sftp_dev = spawn_mock_sftp(
        &mgr,
        Some(Arc::clone(&store)),
        Some(host_dev),
        Arc::clone(&fs),
        Arc::clone(&faults),
    )
    .await;
    let sftp_unknown = spawn_mock_sftp(
        &mgr,
        Some(Arc::clone(&store)),
        Some(host_unknown),
        Arc::clone(&fs),
        Arc::clone(&faults),
    )
    .await;
    let sftp_prod = spawn_mock_sftp(
        &mgr,
        Some(Arc::clone(&store)),
        Some(host_prod),
        Arc::clone(&fs),
        Arc::clone(&faults),
    )
    .await;

    // 1. PROD / Unknown / MCP / Batch MUST be strictly forbidden even with allow_non_atomic_fallback=true
    for (label, sid, caller) in [
        ("prod", sftp_prod.as_str(), SftpWriteCaller::InteractiveGui),
        (
            "unknown",
            sftp_unknown.as_str(),
            SftpWriteCaller::InteractiveGui,
        ),
        ("dev_mcp", sftp_dev.as_str(), SftpWriteCaller::McpTool),
        (
            "dev_batch",
            sftp_dev.as_str(),
            SftpWriteCaller::BatchTransfer,
        ),
    ] {
        let err = mgr
            .safe_write_remote_bytes(
                sid,
                "/etc/service.conf",
                b"NEW_CONF",
                SftpSafeWriteOptions {
                    allow_non_atomic_fallback: true,
                    create_remote_backup: true,
                    max_remote_backups: 5,
                    caller,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        match err {
            FlipError::PolicyDenied { code, .. } => {
                assert_eq!(code, "SFTP_NON_ATOMIC_FORBIDDEN", "case={label}");
            }
            other => panic!("case={label} expected SFTP_NON_ATOMIC_FORBIDDEN, got {other:?}"),
        }
        assert!(
            !fs.lock()
                .unwrap()
                .nodes
                .keys()
                .any(|k| k.contains(".flip-bak.")),
            "rejected non-atomic write must not leave stray remote backup (case={label})"
        );
    }

    // 2. Dev interactive WITHOUT confirmation -> SFTP_ATOMIC_REPLACE_UNSUPPORTED
    let err_unconfirmed = mgr
        .safe_write_remote_bytes(
            &sftp_dev,
            "/etc/service.conf",
            b"NEW_DEV_CONF",
            SftpSafeWriteOptions {
                allow_non_atomic_fallback: false,
                caller: SftpWriteCaller::InteractiveGui,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    match err_unconfirmed {
        FlipError::PolicyDenied { code, .. } => assert_eq!(code, "SFTP_ATOMIC_REPLACE_UNSUPPORTED"),
        other => panic!("expected SFTP_ATOMIC_REPLACE_UNSUPPORTED, got {other:?}"),
    }

    // 3. Dev interactive WITH explicit confirmation -> local 0600 backup created + overwrite succeeds
    let ok = mgr
        .safe_write_remote_bytes(
            &sftp_dev,
            "/etc/service.conf",
            b"NEW_DEV_CONF",
            SftpSafeWriteOptions {
                allow_non_atomic_fallback: true,
                caller: SftpWriteCaller::InteractiveGui,
                verify_after_replace: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(ok.used_non_atomic_fallback);
    let local_bak = PathBuf::from(ok.local_backup_path.expect("local safety backup path"));
    assert_eq!(std::fs::read(&local_bak).unwrap(), b"OLD_CONF_CONTENT");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&local_bak).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "local safety backup must be 0600");
    }

    // 4. Parent dir not writable (PermissionDenied on CREATE|EXCL) on Staging -> SFTP_PARENT_DIR_NOT_WRITABLE
    let fs_ro = Arc::new(Mutex::new(MockFsState::new()));
    fs_ro.lock().unwrap().nodes.insert(
        "/etc/ro.conf".into(),
        MockNode::File {
            data: b"RO_ORIG".to_vec(),
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime: 1_700_000_050,
        },
    );
    let faults_ro = Arc::new(Mutex::new(MockFaults {
        advertise_posix_rename: true,
        parent_dir_read_only: true,
        ..Default::default()
    }));
    let host_staging = seed_host_with_env(&store, &paths.db_path, "staging-box", Some("staging"));
    let sftp_staging = spawn_mock_sftp(
        &mgr,
        Some(Arc::clone(&store)),
        Some(host_staging),
        Arc::clone(&fs_ro),
        Arc::clone(&faults_ro),
    )
    .await;

    let err_ro = mgr
        .safe_write_remote_bytes(
            &sftp_staging,
            "/etc/ro.conf",
            b"RO_UPDATED",
            SftpSafeWriteOptions {
                allow_non_atomic_fallback: false,
                caller: SftpWriteCaller::InteractiveGui,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    match err_ro {
        FlipError::PolicyDenied { code, .. } => assert_eq!(code, "SFTP_PARENT_DIR_NOT_WRITABLE"),
        other => panic!("expected SFTP_PARENT_DIR_NOT_WRITABLE, got {other:?}"),
    }
}

#[tokio::test]
async fn t2_5_disconnect_during_posix_rename_returns_replace_outcome_unknown() {
    let fs = Arc::new(Mutex::new(MockFsState::new()));
    fs.lock().unwrap().nodes.insert(
        "/etc/nginx.conf".into(),
        MockNode::File {
            data: b"NGINX_V1".to_vec(),
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime: 1_700_000_050,
        },
    );
    let faults = Arc::new(Mutex::new(MockFaults {
        advertise_posix_rename: true,
        drop_on_posix_rename: true,
        ..Default::default()
    }));
    let mgr = SftpManager::new();
    let sftp_id = spawn_mock_sftp(&mgr, None, None, Arc::clone(&fs), Arc::clone(&faults)).await;

    let err = mgr
        .safe_write_remote_bytes(
            &sftp_id,
            "/etc/nginx.conf",
            b"NGINX_V2",
            SftpSafeWriteOptions::default(),
        )
        .await
        .unwrap_err();
    match err {
        FlipError::PolicyDenied { code, .. } => assert_eq!(code, "SFTP_REPLACE_OUTCOME_UNKNOWN"),
        other => panic!("expected SFTP_REPLACE_OUTCOME_UNKNOWN, got {other:?}"),
    }
}

#[tokio::test]
async fn t2_6_and_t2_7_permissions_ownership_and_symlink_boundaries() {
    let tmp = TempDirGuard::new("v02-sftp-meta");
    let fs = Arc::new(Mutex::new(MockFsState::new()));
    {
        let mut st = fs.lock().unwrap();
        st.nodes.insert(
            "/etc/secret.conf".into(),
            MockNode::File {
                data: b"SECRET_V1".to_vec(),
                mode: 0o600,
                uid: 1000,
                gid: 1000,
                mtime: 1_700_000_050,
            },
        );
        st.nodes.insert(
            "/etc/owned_by_svc.conf".into(),
            MockNode::File {
                data: b"SVC_V1".to_vec(),
                mode: 0o640,
                uid: 33, // e.g. www-data
                gid: 33,
                mtime: 1_700_000_050,
            },
        );
        st.nodes.insert(
            "/etc/real_target.conf".into(),
            MockNode::File {
                data: b"REAL_V1\n".to_vec(),
                mode: 0o644,
                uid: 1000,
                gid: 1000,
                mtime: 1_700_000_050,
            },
        );
        st.nodes.insert(
            "/etc/link.conf".into(),
            MockNode::Symlink {
                target: "/etc/real_target.conf".into(),
            },
        );
    }

    let faults = Arc::new(Mutex::new(MockFaults {
        advertise_posix_rename: true,
        new_file_uid: 1000,
        new_file_gid: 1000,
        ignore_chown: true, // simulates non-root SSH user unable to chown to uid 33
        ..Default::default()
    }));

    let mgr = SftpManager::new();
    let sftp_id = spawn_mock_sftp(&mgr, None, None, Arc::clone(&fs), Arc::clone(&faults)).await;

    // 1. Atomic write creates temp file with 0600 + EXCLUDE and preserves target 0600 mode
    mgr.safe_write_remote_bytes(
        &sftp_id,
        "/etc/secret.conf",
        b"SECRET_V2",
        SftpSafeWriteOptions {
            verify_after_replace: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    {
        let st = fs.lock().unwrap();
        assert!(
            st.observed_temp_create_modes
                .iter()
                .any(|(_, mode, excl)| *mode == 0o600 && *excl),
            "temp file MUST be created with 0600 + EXCLUDE"
        );
        match st.nodes.get("/etc/secret.conf") {
            Some(MockNode::File { data, mode, .. }) => {
                assert_eq!(data, b"SECRET_V2");
                assert_eq!(*mode, 0o600);
            }
            other => panic!("unexpected node: {other:?}"),
        }
    }

    // 2. Ownership preservation failure blocks by default & on PROD, cleans temp file, preserves original
    let own_err = mgr
        .safe_write_remote_bytes(
            &sftp_id,
            "/etc/owned_by_svc.conf",
            b"SVC_V2",
            SftpSafeWriteOptions {
                environment_override: Some(SftpWriteEnv::Dev),
                allow_ownership_change: false,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    match own_err {
        FlipError::PolicyDenied { code, .. } => assert_eq!(code, "SFTP_OWNERSHIP_PRESERVE_FAILED"),
        other => panic!("expected SFTP_OWNERSHIP_PRESERVE_FAILED, got {other:?}"),
    }
    // PROD rejects even when allow_ownership_change=true!
    let prod_own_err = mgr
        .safe_write_remote_bytes(
            &sftp_id,
            "/etc/owned_by_svc.conf",
            b"SVC_V2",
            SftpSafeWriteOptions {
                environment_override: Some(SftpWriteEnv::Prod),
                allow_ownership_change: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    match prod_own_err {
        FlipError::PolicyDenied { code, .. } => assert_eq!(code, "SFTP_OWNERSHIP_PRESERVE_FAILED"),
        other => panic!("expected SFTP_OWNERSHIP_PRESERVE_FAILED on PROD, got {other:?}"),
    }
    {
        let st = fs.lock().unwrap();
        assert!(!st.nodes.keys().any(|k| k.contains(".flip-tmp-")));
        match st.nodes.get("/etc/owned_by_svc.conf") {
            Some(MockNode::File { data, uid, .. }) => {
                assert_eq!(data, b"SVC_V1");
                assert_eq!(*uid, 33);
            }
            other => panic!("unexpected node: {other:?}"),
        }
    }

    // Dev interactive WITH allow_ownership_change=true succeeds
    mgr.safe_write_remote_bytes(
        &sftp_id,
        "/etc/owned_by_svc.conf",
        b"SVC_V2",
        SftpSafeWriteOptions {
            environment_override: Some(SftpWriteEnv::Dev),
            allow_ownership_change: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // 3. Upload onto remote symlink is DENIED (does not replace symlink or write through it)
    let local_up = tmp.0.join("upload.conf");
    std::fs::write(&local_up, b"UPLOAD_PAYLOAD").unwrap();
    let sym_up_err = mgr
        .upload_file(&sftp_id, local_up.to_str().unwrap(), "/etc/link.conf")
        .await
        .unwrap_err();
    match sym_up_err {
        FlipError::PolicyDenied { code, .. } => assert_eq!(code, "SFTP_SYMLINK_WRITE_DENIED"),
        other => panic!("expected SFTP_SYMLINK_WRITE_DENIED, got {other:?}"),
    }

    // 3b. Download onto local symlink is DENIED (does not follow or clobber symlink)
    #[cfg(unix)]
    {
        let local_real = tmp.0.join("local_real.txt");
        let local_link = tmp.0.join("local_link.txt");
        std::fs::write(&local_real, b"LOCAL_REAL_KEEP").unwrap();
        std::os::unix::fs::symlink(&local_real, &local_link).unwrap();
        let sym_dl_err = mgr
            .download_file_exact(&sftp_id, "/etc/secret.conf", &local_link)
            .await
            .unwrap_err();
        match sym_dl_err {
            FlipError::PolicyDenied { code, .. } => assert_eq!(code, "SFTP_SYMLINK_WRITE_DENIED"),
            other => panic!("expected SFTP_SYMLINK_WRITE_DENIED on local symlink, got {other:?}"),
        }
        assert_eq!(std::fs::read(&local_real).unwrap(), b"LOCAL_REAL_KEEP");
    }

    // 3c. Direct download of remote symlink is DENIED
    let dl_remote_sym_err = mgr
        .download_file_exact(&sftp_id, "/etc/link.conf", &tmp.0.join("sym_dl.conf"))
        .await
        .unwrap_err();
    match dl_remote_sym_err {
        FlipError::PolicyDenied { code, .. } => assert_eq!(code, "SFTP_SYMLINK_WRITE_DENIED"),
        other => {
            panic!("expected SFTP_SYMLINK_WRITE_DENIED on remote symlink download, got {other:?}")
        }
    }

    // 4. Built-in editor on remote symlink resolves via canonicalize, writes real target, keeps symlink intact!
    let doc = mgr
        .read_remote_text_file(&sftp_id, "/etc/link.conf", DEFAULT_EDITOR_MAX_BYTES)
        .await
        .unwrap();
    assert_eq!(doc.resolved_path, "/etc/real_target.conf");
    assert_eq!(doc.content, "REAL_V1\n");
    assert!(doc.original_sha256.is_some());

    let saved = mgr
        .write_remote_text_file_with_options(
            &sftp_id,
            "/etc/link.conf",
            "REAL_V2\n",
            doc.original_mtime,
            Some(doc.original_size),
            doc.original_sha256.as_deref(),
            false,
            false,
            false,
        )
        .await
        .unwrap();
    match saved {
        WriteRemoteTextResult::Saved {
            resolved_path,
            backup_path,
            ..
        } => {
            assert_eq!(resolved_path, "/etc/real_target.conf");
            // Default env is Unknown -> auto-backup is ON by default!
            let bak = backup_path.expect("expected hidden .flip-bak.* backup on Unknown env");
            assert!(bak.contains("/.flip-bak.real_target.conf."));
        }
        other => panic!("expected Saved, got {other:?}"),
    }
    {
        let st = fs.lock().unwrap();
        assert!(
            matches!(
                st.nodes.get("/etc/link.conf"),
                Some(MockNode::Symlink { .. })
            ),
            "symlink itself must remain intact!"
        );
        match st.nodes.get("/etc/real_target.conf") {
            Some(MockNode::File { data, .. }) => assert_eq!(data, b"REAL_V2\n"),
            other => panic!("expected updated real target, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn t2_8_and_t2_9_conflicts_batch_partial_backup_rotation_and_pre_replace_conflict() {
    let tmp = TempDirGuard::new("v02-sftp-batch");
    let fs = Arc::new(Mutex::new(MockFsState::new()));
    fs.lock().unwrap().nodes.insert(
        "/etc/a.txt".into(),
        MockNode::File {
            data: b"EXISTING_A".to_vec(),
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime: 1_700_000_050,
        },
    );
    fs.lock().unwrap().nodes.insert(
        "/etc/rot.conf".into(),
        MockNode::File {
            data: b"V0".to_vec(),
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime: 1_700_000_050,
        },
    );

    let faults = Arc::new(Mutex::new(MockFaults::default()));
    let mgr = SftpManager::new();
    let sftp_id = spawn_mock_sftp(&mgr, None, None, Arc::clone(&fs), Arc::clone(&faults)).await;

    // 1. Conflict precheck + Skip + Rename policies
    let local_a = tmp.0.join("a.txt");
    std::fs::write(&local_a, b"LOCAL_NEW_A").unwrap();
    let conflicts = mgr
        .check_conflicts(
            &sftp_id,
            TransferDirection::Upload,
            &[SftpConflictCheckItem {
                source_path: local_a.display().to_string(),
                dest_dir: "/etc".into(),
            }],
        )
        .await
        .unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].suggested_rename, "a (1).txt");

    let skipped = mgr
        .upload_file_with_options(
            &sftp_id,
            local_a.to_str().unwrap(),
            "/etc/a.txt",
            SftpSafeWriteOptions {
                conflict_policy: SftpConflictPolicy::Skip,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(skipped.status, TransferStatus::Skipped);
    match fs.lock().unwrap().nodes.get("/etc/a.txt") {
        Some(MockNode::File { data, .. }) => assert_eq!(data, b"EXISTING_A"),
        other => panic!("Skip altered original file: {other:?}"),
    }

    let renamed = mgr
        .upload_file_with_options(
            &sftp_id,
            local_a.to_str().unwrap(),
            "/etc/a.txt",
            SftpSafeWriteOptions {
                conflict_policy: SftpConflictPolicy::Rename,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(renamed.status, TransferStatus::Completed);
    assert_eq!(renamed.remote_path, "/etc/a (1).txt");
    assert!(fs.lock().unwrap().nodes.contains_key("/etc/a (1).txt"));

    // 2. Partial batch failure reporting
    let batch_dir = tmp.0.join("bundle");
    std::fs::create_dir_all(&batch_dir).unwrap();
    std::fs::write(batch_dir.join("ok.txt"), b"OK").unwrap();
    // Create a remote symlink at `/etc/bundle/blocked.txt` so batch upload fails on that single file
    fs.lock().unwrap().nodes.insert(
        "/etc/bundle".into(),
        MockNode::Dir {
            mode: 0o755,
            uid: 1000,
            gid: 1000,
            mtime: 1_700_000_050,
        },
    );
    fs.lock().unwrap().nodes.insert(
        "/etc/bundle/blocked.txt".into(),
        MockNode::Symlink {
            target: "/etc/a.txt".into(),
        },
    );
    std::fs::write(batch_dir.join("blocked.txt"), b"NO").unwrap();

    let batch_res = mgr
        .upload_path_with_options(
            &sftp_id,
            batch_dir.to_str().unwrap(),
            "/etc",
            SftpConflictPolicy::Overwrite,
            false,
            false,
        )
        .await
        .unwrap();
    assert_eq!(batch_res.outcome, SftpBatchOutcome::PartialCompleted);
    assert_eq!(batch_res.files_transferred, 1);
    assert_eq!(batch_res.failed_count, 1);
    assert_eq!(batch_res.failures.len(), 1);
    assert_eq!(batch_res.failures[0].path, "/etc/bundle/blocked.txt");

    // 3. Hidden backup rotation keeps at most 5 backups (perm <= orig & 0o600)
    for i in 1..=7 {
        let res = mgr
            .safe_write_remote_bytes(
                &sftp_id,
                "/etc/rot.conf",
                format!("V{i}").as_bytes(),
                SftpSafeWriteOptions {
                    create_remote_backup: true,
                    max_remote_backups: 5,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(res.remote_backup_path.is_some());
    }
    {
        let st = fs.lock().unwrap();
        let baks: Vec<(&String, &MockNode)> = st
            .nodes
            .iter()
            .filter(|(k, _)| k.starts_with("/etc/.flip-bak.rot.conf."))
            .collect();
        assert_eq!(baks.len(), 5, "backup rotation must retain at most 5 files");
        for (_, node) in baks {
            if let MockNode::File { mode, .. } = node {
                assert_eq!(*mode & !0o600, 0, "backup mode must never exceed 0o600");
            }
        }
    }

    // 4. Checkpoint 3: external modification between temp write and posix_rename MUST abort with CONFLICT_MODIFIED_BEFORE_REPLACE
    let doc = mgr
        .read_remote_text_file(&sftp_id, "/etc/rot.conf", DEFAULT_EDITOR_MAX_BYTES)
        .await
        .unwrap();
    faults.lock().unwrap().mutate_on_temp_close =
        Some(("/etc/rot.conf".into(), b"CONCURRENT_OPERATOR_V99".to_vec()));

    let conflict_err = mgr
        .safe_write_remote_bytes(
            &sftp_id,
            "/etc/rot.conf",
            b"MY_STALE_WRITE",
            SftpSafeWriteOptions {
                expected_orig_mtime: doc.original_mtime,
                expected_orig_size: Some(doc.original_size),
                expected_orig_sha256: doc.original_sha256.clone(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    match conflict_err {
        FlipError::PolicyDenied { code, .. } => {
            assert_eq!(code, "CONFLICT_MODIFIED_BEFORE_REPLACE");
        }
        other => panic!("expected CONFLICT_MODIFIED_BEFORE_REPLACE, got {other:?}"),
    }
    {
        let st = fs.lock().unwrap();
        assert!(!st.nodes.keys().any(|k| k.contains(".flip-tmp-")));
        match st.nodes.get("/etc/rot.conf") {
            Some(MockNode::File { data, .. }) => assert_eq!(data, b"CONCURRENT_OPERATOR_V99"),
            other => panic!("external concurrent write was clobbered: {other:?}"),
        }
    }
}

async fn download_fixture(
    len: usize,
    store: Option<Arc<Store>>,
) -> (Arc<SftpManager>, String, Arc<Mutex<MockFsState>>) {
    let fs = Arc::new(Mutex::new(MockFsState::new()));
    fs.lock().unwrap().nodes.insert(
        "/etc/item".into(),
        MockNode::File {
            data: vec![b'R'; len],
            mode: 0o600,
            uid: 1000,
            gid: 1000,
            mtime: 1234,
        },
    );
    let mgr = Arc::new(SftpManager::new());
    let id = spawn_mock_sftp(&mgr, store, None, fs.clone(), Default::default()).await;
    (mgr, id, fs)
}

#[tokio::test]
async fn download_commit_rejects_premature_eof() {
    let (mgr, id, fs) = download_fixture(8192, None).await;
    let dir = TempDirGuard::new("short-read");
    let path = dir.0.join("item");
    std::fs::write(&path, b"original").unwrap();
    let mut progress = mgr.subscribe_progress();
    let shrink = async {
        assert_eq!(
            progress.recv().await.unwrap().status,
            TransferStatus::Running
        );
        let mut state = fs.lock().unwrap();
        let MockNode::File { data, .. } = state.nodes.get_mut("/etc/item").unwrap() else {
            panic!()
        };
        data.truncate(13);
    };
    let (res, ()) = tokio::join!(mgr.download_file_exact(&id, "/etc/item", &path), shrink);
    assert!(res.is_err());
    assert_eq!(std::fs::read(path).unwrap(), b"original");
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
}

#[tokio::test]
async fn download_commit_protects_a_concurrent_writer() {
    let db = TempDirGuard::new("download-db");
    let store = Arc::new(
        Store::open(
            &FlipPaths::from_data_dir(db.0.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap(),
    );
    // Exercise both the ordinary and checkpointed download paths.
    for (len, checkpoint_store) in [(8192, None), (2 * 1024 * 1024, Some(store))] {
        for policy in [
            SftpConflictPolicy::Skip,
            SftpConflictPolicy::Rename,
            SftpConflictPolicy::Overwrite,
        ] {
            let (mgr, id, _fs) = download_fixture(len, checkpoint_store.clone()).await;
            let dir = TempDirGuard::new("late-destination");
            let path = dir.0.join("item");
            let mut progress = mgr.subscribe_progress();
            let create = async {
                assert_eq!(
                    progress.recv().await.unwrap().status,
                    TransferStatus::Running
                );
                std::fs::write(&path, b"local").unwrap();
            };
            let (res, ()) = tokio::join!(
                mgr.download_file_exact_with_options(&id, "/etc/item", &path, policy, false),
                create
            );
            let res = res.unwrap();
            if policy != SftpConflictPolicy::Overwrite {
                assert_eq!(std::fs::read(&path).unwrap(), b"local");
            }
            if policy == SftpConflictPolicy::Skip {
                assert_eq!(res.status, TransferStatus::Skipped);
            } else {
                assert_eq!(std::fs::metadata(res.local_path).unwrap().len(), len as u64);
            }
        }
    }
}

#[tokio::test]
async fn download_commit_keeps_unsaved_external_edits_on_close() {
    let (mgr, id, _fs) = download_fixture(8192, None).await;
    let dir = TempDirGuard::new("edit-close");
    let edit = mgr
        .prepare_remote_edit(&dir.0, &id, "/etc/item", None)
        .await
        .unwrap();
    mgr.start_edit_watcher(edit.edit_id.clone());
    std::fs::write(&edit.local_temp_path, b"important").unwrap();
    assert!(mgr.close_sftp_session(&id).is_err());
    assert_eq!(mgr.list_edits(&id).len(), 1);
    assert!(mgr.list_edits("another-session").is_empty());
    assert_eq!(std::fs::read(&edit.local_temp_path).unwrap(), b"important");
    mgr.discard_remote_edit(&edit.edit_id);
    mgr.close_sftp_session(&id).unwrap();
}

#[tokio::test]
async fn external_edit_large_unchanged_file_closes_without_upload() {
    let (mgr, id, _fs) =
        download_fixture(flip_core::sftp::MAX_SAFE_INTEGRITY_BYTES + 1, None).await;
    let dir = TempDirGuard::new("large-edit");
    let edit = mgr
        .prepare_remote_edit(&dir.0, &id, "/etc/item", None)
        .await
        .unwrap();
    assert!(edit.original_sha256.is_some());
    mgr.close_sftp_session(&id).unwrap();
    assert!(!PathBuf::from(edit.local_temp_path).exists());
}

#[tokio::test]
async fn external_edit_shutdown_preserves_only_non_private_drafts() {
    for private in [false, true] {
        let (mgr, id, _fs) = download_fixture(8192, None).await;
        let dir = TempDirGuard::new("edit-shutdown");
        mgr.set_session_private_mode(&id, private).unwrap();
        let edit = mgr
            .prepare_remote_edit(&dir.0, &id, "/etc/item", None)
            .await
            .unwrap();
        std::fs::write(&edit.local_temp_path, b"pending").unwrap();
        mgr.close_all();
        assert_eq!(PathBuf::from(edit.local_temp_path).exists(), !private);
    }
}
