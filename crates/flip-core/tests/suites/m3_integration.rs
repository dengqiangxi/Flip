use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flip_core::keychain::InMemoryKeychain;
use flip_core::paths::FlipPaths;
use flip_core::pf::{PfRuntimeStatus, PortForwardManager};
use flip_core::pty::LocalPtyOptions;
use flip_core::session::SessionManager;
use flip_core::sftp::{
    DEFAULT_EDITOR_MAX_BYTES, SaveRemoteEditResult, SftpManager, TransferStatus,
    WriteRemoteTextResult,
};
use flip_core::shell_integration::osc::ShellIntegrationStatus;
use flip_core::ssh::types::{AuthPromptKind, AuthPromptResponse, SshConnectRequest};
use flip_core::store::entities::{
    HostInput, KeyStorageMode, PortForwardRuleRecord, SnippetInput, SshConfigData,
    SshKeyImportInput,
};
use flip_core::store::{Store, new_uuid_v7};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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

fn sha256_bytes(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    data_encoding::HEXLOWER.encode(&digest)
}

fn current_user() -> String {
    std::env::var("USER").unwrap_or_else(|_| run_cmd("/usr/bin/id", &["-un"]).trim().to_string())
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
        max_sessions: Option<u32>,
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
        let mut cfg = format!(
            "Port {port}\n\
             ListenAddress 127.0.0.1\n\
             HostKey {}\n\
             AuthorizedKeysFile {}\n\
             PidFile {}\n\
             Subsystem sftp internal-sftp\n\
             UsePAM no\n\
             PasswordAuthentication no\n\
             PubkeyAuthentication yes\n\
             AllowAgentForwarding yes\n\
             AllowTcpForwarding yes\n\
             GatewayPorts yes\n\
             StrictModes no\n\
             MaxStartups 120:30:200\n\
             LogLevel ERROR\n",
            host_key_path.display(),
            auth_keys_path.display(),
            dir.join("sshd.pid").display(),
        );
        if let Some(ms) = max_sessions {
            cfg.push_str(&format!("MaxSessions {ms}\n"));
        }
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

fn setup_test_env(tag: &str) -> (PathBuf, Arc<Store>, String, PathBuf) {
    let base = PathBuf::from(format!("/tmp/fl-m3-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let data_dir = base.join("data");
    let paths = FlipPaths::from_data_dir(data_dir);
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    let client_key_path = base.join("client_ed25519");
    run_cmd(
        "/usr/bin/ssh-keygen",
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            client_key_path.to_str().unwrap(),
        ],
    );
    let client_pub = fs::read_to_string(base.join("client_ed25519.pub")).unwrap();
    (base, store, client_pub, client_key_path)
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

// =========================================================================
// Test 1: SFTP CRUD, 10x concurrent integrity, 10 MiB streaming, External Editor
//         0600 + mtime conflict check, and MaxSessions=1 automatic fallback
// =========================================================================

#[tokio::test]
async fn m3_sftp_full_matrix_concurrency_10mib_editor_conflict_and_max_sessions_1_fallback() {
    let (base, store, client_pub, client_key_path) = setup_test_env("sftp");
    let sshd_normal = OpenSshdInstance::spawn(&base, "sshd-normal", &client_pub, None);
    let sshd_max1 = OpenSshdInstance::spawn(&base, "sshd-max1", &client_pub, Some(1));

    let key = store
        .import_ssh_key(&SshKeyImportInput {
            label: "m3-sftp-key".into(),
            storage_mode: KeyStorageMode::FileRef,
            private_key_path: Some(client_key_path.display().to_string()),
            private_key_pem: None,
            passphrase: None,
        })
        .unwrap();

    let host_normal = store
        .save_host(&HostInput {
            id: None,
            label: "sshd-normal".into(),
            address: "127.0.0.1".into(),
            port: sshd_normal.port,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                ssh_key_id: Some(key.id.clone()),
                identities_only: Some(true),
                strict_host_key_checking: Some(false),
                ..Default::default()
            },
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();

    let host_max1 = store
        .save_host(&HostInput {
            id: None,
            label: "sshd-max1".into(),
            address: "127.0.0.1".into(),
            port: sshd_max1.port,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                ssh_key_id: Some(key.id.clone()),
                identities_only: Some(true),
                strict_host_key_checking: Some(false),
                ..Default::default()
            },
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();

    let sessions = Arc::new(SessionManager::new());
    auto_accept_host_key_prompt(&sessions);
    let sftp = Arc::new(SftpManager::new());

    // 1. Open SFTP on sshd_normal
    let sftp_info = sftp
        .open_sftp_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_normal.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
            None,
            sessions.make_prompt_requester("sftp-normal".into()),
        )
        .await
        .expect("open sftp_normal");
    assert!(!sftp_info.used_independent_fallback);

    let remote_root = base.join("remote-root");
    let local_stage = base.join("local-stage");
    let local_dl = base.join("local-dl");
    fs::create_dir_all(&local_stage).unwrap();
    fs::create_dir_all(&local_dl).unwrap();

    // 2. mkdir, upload, list, posix_rename, chmod, download, delete
    sftp.mkdir(&sftp_info.sftp_id, remote_root.to_str().unwrap())
        .await
        .expect("mkdir remote_root");

    let hello_local = local_stage.join("hello.txt");
    fs::write(&hello_local, b"Hello M3 SFTP!\n").unwrap();
    let hello_remote = remote_root.join("hello.txt");
    let up = sftp
        .upload_file(
            &sftp_info.sftp_id,
            hello_local.to_str().unwrap(),
            hello_remote.to_str().unwrap(),
        )
        .await
        .expect("upload hello");
    assert_eq!(up.status, TransferStatus::Completed);

    let renamed_remote = remote_root.join("hello_renamed.txt");
    sftp.rename(
        &sftp_info.sftp_id,
        hello_remote.to_str().unwrap(),
        renamed_remote.to_str().unwrap(),
    )
    .await
    .expect("posix_rename");

    sftp.chmod(&sftp_info.sftp_id, renamed_remote.to_str().unwrap(), 0o640)
        .await
        .expect("chmod 0640");

    let (_, entries) = sftp
        .list_remote_dir(&sftp_info.sftp_id, remote_root.to_str().unwrap())
        .await
        .expect("list remote");
    let found = entries
        .iter()
        .find(|e| e.name == "hello_renamed.txt")
        .expect("renamed entry visible");
    assert_eq!(found.permissions & 0o777, 0o640);

    let dn = sftp
        .download_file_to_dir(
            &sftp_info.sftp_id,
            renamed_remote.to_str().unwrap(),
            local_dl.to_str().unwrap(),
        )
        .await
        .expect("download renamed");
    assert_eq!(dn.status, TransferStatus::Completed);
    assert_eq!(
        fs::read(local_dl.join("hello_renamed.txt")).unwrap(),
        b"Hello M3 SFTP!\n"
    );

    // 3. 10x concurrent file upload + download integrity
    let mut up_handles = Vec::new();
    let mut expected_hashes = Vec::new();
    for i in 0..10 {
        let payload: Vec<u8> = (0..(64 * 1024))
            .map(|b| ((b * 31 + i * 17) % 251) as u8)
            .collect();
        let hash = sha256_bytes(&payload);
        let lp = local_stage.join(format!("c_{i}.bin"));
        let rp = remote_root.join(format!("c_{i}.bin"));
        fs::write(&lp, &payload).unwrap();
        expected_hashes.push((i, hash, rp.clone()));

        let s = Arc::clone(&sftp);
        let sid = sftp_info.sftp_id.clone();
        up_handles.push(tokio::spawn(async move {
            s.upload_file(&sid, lp.to_str().unwrap(), rp.to_str().unwrap())
                .await
                .expect("concurrent upload")
        }));
    }
    for h in up_handles {
        let p = h.await.unwrap();
        assert_eq!(p.status, TransferStatus::Completed);
    }

    let mut dn_handles = Vec::new();
    for (i, hash, rp) in expected_hashes {
        let s = Arc::clone(&sftp);
        let sid = sftp_info.sftp_id.clone();
        let dl_dir = local_dl.clone();
        dn_handles.push(tokio::spawn(async move {
            let p = s
                .download_file_to_dir(&sid, rp.to_str().unwrap(), dl_dir.to_str().unwrap())
                .await
                .expect("concurrent download");
            assert_eq!(p.status, TransferStatus::Completed);
            let got = fs::read(dl_dir.join(format!("c_{i}.bin"))).unwrap();
            assert_eq!(sha256_bytes(&got), hash, "file c_{i}.bin SHA-256 mismatch");
        }));
    }
    for h in dn_handles {
        h.await.unwrap();
    }

    // 4. 10 MiB streaming upload + download SHA-256 verification
    let mut progress_rx = sftp.subscribe_progress();
    let big_data: Vec<u8> = (0usize..(10 * 1024 * 1024))
        .map(|i| ((i.wrapping_mul(131)) ^ (i >> 8)) as u8)
        .collect();
    let big_hash = sha256_bytes(&big_data);
    let big_local = local_stage.join("big10m.bin");
    let big_remote = remote_root.join("big10m.bin");
    fs::write(&big_local, &big_data).unwrap();

    let up_big = sftp
        .upload_file(
            &sftp_info.sftp_id,
            big_local.to_str().unwrap(),
            big_remote.to_str().unwrap(),
        )
        .await
        .expect("10 MiB upload");
    assert_eq!(up_big.status, TransferStatus::Completed);
    assert_eq!(up_big.bytes_transferred, 10 * 1024 * 1024);

    let dn_big = sftp
        .download_file_to_dir(
            &sftp_info.sftp_id,
            big_remote.to_str().unwrap(),
            local_dl.to_str().unwrap(),
        )
        .await
        .expect("10 MiB download");
    assert_eq!(dn_big.status, TransferStatus::Completed);
    assert_eq!(
        sha256_bytes(&fs::read(local_dl.join("big10m.bin")).unwrap()),
        big_hash,
        "10 MiB round-trip SHA-256 mismatch"
    );
    assert!(
        progress_rx.try_recv().is_ok(),
        "expected SFTP progress events"
    );

    // 5. External editor workflow (0600 temp file + mtime/size conflict check + force overwrite)
    let edit_handle = sftp
        .prepare_remote_edit(
            &base.join("data"),
            &sftp_info.sftp_id,
            renamed_remote.to_str().unwrap(),
            None,
        )
        .await
        .expect("prepare_remote_edit");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&edit_handle.local_temp_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "temp edit file must be 0600");
    }
    fs::write(&edit_handle.local_temp_path, b"Local Edit V1\n").unwrap();
    let res_ok = sftp
        .save_remote_edit(&edit_handle.edit_id, false)
        .await
        .expect("first save");
    assert!(matches!(res_ok, SaveRemoteEditResult::Saved));
    assert_eq!(fs::read(&renamed_remote).unwrap(), b"Local Edit V1\n");

    // Simulate out-of-band remote modification -> must trigger Conflict!
    fs::write(
        &renamed_remote,
        b"External Server Modification V2 (longer)!\n",
    )
    .unwrap();
    fs::write(&edit_handle.local_temp_path, b"Local Edit V2\n").unwrap();
    let res_conflict = sftp
        .save_remote_edit(&edit_handle.edit_id, false)
        .await
        .expect("conflict check");
    assert!(
        matches!(res_conflict, SaveRemoteEditResult::Conflict { .. }),
        "expected Conflict when remote file changed out-of-band, got {res_conflict:?}"
    );
    // Remote file must NOT have been overwritten yet
    assert_eq!(
        fs::read(&renamed_remote).unwrap(),
        b"External Server Modification V2 (longer)!\n"
    );

    // Explicit force overwrite succeeds
    let res_force = sftp
        .save_remote_edit(&edit_handle.edit_id, true)
        .await
        .expect("force save");
    assert!(matches!(res_force, SaveRemoteEditResult::Saved));
    assert_eq!(fs::read(&renamed_remote).unwrap(), b"Local Edit V2\n");

    // 5b. Built-in lightweight text editor (read, binary rejection, optimistic conflict, force overwrite)
    let text_doc = sftp
        .read_remote_text_file(
            &sftp_info.sftp_id,
            renamed_remote.to_str().unwrap(),
            DEFAULT_EDITOR_MAX_BYTES,
        )
        .await
        .expect("read_remote_text_file");
    assert_eq!(text_doc.content, "Local Edit V2\n");
    assert!(!text_doc.lossy_utf8);

    let write_ok = sftp
        .write_remote_text_file(
            &sftp_info.sftp_id,
            renamed_remote.to_str().unwrap(),
            "Inline Editor V3\n",
            text_doc.original_mtime,
            Some(text_doc.original_size),
            false,
        )
        .await
        .expect("write_remote_text_file");
    assert!(matches!(write_ok, WriteRemoteTextResult::Saved { .. }));
    assert_eq!(
        fs::read_to_string(&renamed_remote).unwrap(),
        "Inline Editor V3\n"
    );

    // Stale expected_size must detect conflict
    let write_conflict = sftp
        .write_remote_text_file(
            &sftp_info.sftp_id,
            renamed_remote.to_str().unwrap(),
            "Stale Write\n",
            text_doc.original_mtime,
            Some(1),
            false,
        )
        .await
        .expect("write_remote_text_file conflict");
    assert!(matches!(
        write_conflict,
        WriteRemoteTextResult::Conflict { .. }
    ));

    // Binary file rejection
    let bin_remote = remote_root.join("sample.bin");
    fs::write(&bin_remote, b"ELF\x00\x01\x02binary").unwrap();
    let bin_err = sftp
        .read_remote_text_file(
            &sftp_info.sftp_id,
            bin_remote.to_str().unwrap(),
            DEFAULT_EDITOR_MAX_BYTES,
        )
        .await;
    assert!(
        bin_err.is_err(),
        "binary file with NUL bytes must be rejected by text editor"
    );

    // 5c. Recursive folder upload, recursive folder download, and non-empty recursive delete
    let local_tree = base.join("tree_src");
    fs::create_dir_all(local_tree.join("nested/deep")).unwrap();
    fs::write(local_tree.join("root.txt"), b"root-file").unwrap();
    fs::write(local_tree.join("nested/deep/leaf.txt"), b"deep-leaf").unwrap();

    let up_sum = sftp
        .upload_path(
            &sftp_info.sftp_id,
            local_tree.to_str().unwrap(),
            remote_root.to_str().unwrap(),
        )
        .await
        .expect("recursive upload_path");
    assert_eq!(up_sum.files_transferred, 2);
    assert_eq!(up_sum.dirs_created, 3);
    assert_eq!(
        fs::read_to_string(remote_root.join("tree_src/nested/deep/leaf.txt")).unwrap(),
        "deep-leaf"
    );

    let local_dl_dir = base.join("tree_dl");
    fs::create_dir_all(&local_dl_dir).unwrap();
    let dl_sum = sftp
        .download_path_to_dir(
            &sftp_info.sftp_id,
            remote_root.join("tree_src").to_str().unwrap(),
            local_dl_dir.to_str().unwrap(),
        )
        .await
        .expect("recursive download_path_to_dir");
    assert_eq!(dl_sum.files_transferred, 2);
    assert_eq!(dl_sum.dirs_created, 3);
    assert_eq!(
        fs::read_to_string(local_dl_dir.join("tree_src/nested/deep/leaf.txt")).unwrap(),
        "deep-leaf"
    );

    // Non-empty recursive remote directory delete
    sftp.delete(
        &sftp_info.sftp_id,
        remote_root.join("tree_src").to_str().unwrap(),
        true,
    )
    .await
    .expect("recursive delete non-empty dir");
    assert!(!remote_root.join("tree_src").exists());

    // Security regression: deleting a symlink pointing to a directory MUST unlink ONLY the symlink
    // and NEVER recursively delete the symlink target directory's contents!
    #[cfg(unix)]
    {
        let precious_dir = remote_root.join("precious_target");
        fs::create_dir_all(&precious_dir).unwrap();
        fs::write(precious_dir.join("keep.txt"), b"do-not-wipe").unwrap();
        let sym_link = remote_root.join("link_to_precious");
        std::os::unix::fs::symlink(&precious_dir, &sym_link).unwrap();
        sftp.delete(&sftp_info.sftp_id, sym_link.to_str().unwrap(), true)
            .await
            .expect("delete symlink-to-dir should unlink symlink only");
        assert!(!sym_link.exists(), "symlink itself should be removed");
        assert_eq!(
            fs::read_to_string(precious_dir.join("keep.txt")).unwrap(),
            "do-not-wipe",
            "symlink target contents MUST remain untouched!"
        );
    }

    sftp.discard_remote_edit(&edit_handle.edit_id);
    assert!(!Path::new(&edit_handle.local_temp_path).exists());

    // Delete file test
    sftp.delete(&sftp_info.sftp_id, renamed_remote.to_str().unwrap(), false)
        .await
        .expect("delete remote file");
    assert!(!renamed_remote.exists());

    // 6. MaxSessions=1 SFTP channel reuse -> automatic independent SSH fallback!
    let ssh_sess = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_max1.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .expect("connect ssh_max1");

    // Wait until SSH handle is established
    let mut reuse_handle = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < deadline {
        if let Some(h) = sessions.get_ssh_handle(&ssh_sess.session_id) {
            reuse_handle = Some(h);
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let reuse_handle = reuse_handle.expect("SSH session on MaxSessions=1 sshd did not connect");

    let sftp_max1 = sftp
        .open_sftp_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_max1.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
            Some(reuse_handle),
            sessions.make_prompt_requester("sftp-max1".into()),
        )
        .await
        .expect("SFTP fallback on MaxSessions=1 should succeed");
    assert!(
        sftp_max1.used_independent_fallback,
        "expected automatic independent SSH fallback when sshd has MaxSessions=1"
    );
    assert!(sftp_max1.fallback_reason.is_some());
    let (_, list_max1) = sftp
        .list_remote_dir(&sftp_max1.sftp_id, remote_root.to_str().unwrap())
        .await
        .expect("list_remote_dir via MaxSessions=1 fallback");
    assert!(!list_max1.is_empty());

    // Confirm original interactive SSH shell on MaxSessions=1 is still alive!
    let mut attach = sessions.attach_session(&ssh_sess.session_id).unwrap();
    sessions
        .send_input(
            &ssh_sess.session_id,
            b"printf 'MAX1_ALIVE_%s\\n' OK\n".to_vec(),
        )
        .unwrap();
    let mut acc = String::new();
    let dl2 = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < dl2 {
        if let Ok(Some(c)) =
            tokio::time::timeout(Duration::from_millis(200), attach.receiver.recv()).await
        {
            acc.push_str(&String::from_utf8_lossy(&c.bytes));
            if acc.contains("MAX1_ALIVE_OK") {
                break;
            }
        }
    }
    assert!(
        acc.contains("MAX1_ALIVE_OK"),
        "interactive shell broke: {acc}"
    );

    sftp.close_all();
    sessions.close_all();
    drop(sshd_normal);
    drop(sshd_max1);
    let _ = fs::remove_dir_all(&base);
}

// =========================================================================
// Test 2: Local Shell Integration (zsh, bash, sh, tcsh) + FTS5 History
// =========================================================================

#[tokio::test]
async fn m3_local_shell_integration_zsh_bash_sh_tcsh_and_fts5_history() {
    let (base, store, _, _) = setup_test_env("local-si");
    let mgr = Arc::new(SessionManager::new());
    mgr.configure_shell_integration(Arc::clone(&store), &base.join("data"))
        .expect("configure local integration assets");

    // Helper: test full OSC 133/7/1337 lifecycle on zsh and bash
    let bash_path = if Path::new("/opt/homebrew/bin/bash").is_file() {
        "/opt/homebrew/bin/bash"
    } else {
        "/bin/bash"
    };
    for (label, shell_path) in [("zsh", "/bin/zsh"), ("bash", bash_path)] {
        let marker = format!("M3_LOCAL_{label}_OK");
        let info = mgr
            .create_local_session(LocalPtyOptions {
                shell: Some(shell_path.into()),
                cwd: Some("/tmp".into()),
                cols: 120,
                rows: 30,
                enable_shell_integration: true,
                skip_runtime_shells: false,
                ..Default::default()
            })
            .expect("spawn local shell");

        // Wait until shell integration reports Active
        let mut active = false;
        let dl = tokio::time::Instant::now() + Duration::from_secs(6);
        while tokio::time::Instant::now() < dl {
            if mgr
                .get_session(&info.session_id)
                .unwrap()
                .shell_integration_status
                == ShellIntegrationStatus::Active
            {
                active = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(active, "{label} shell integration did not become Active");

        // Run: normal cmd, non-zero exit cmd (must preserve cwd!), and secret cmd (must redact & skip FTS5!)
        let cmds =
            format!("cd /tmp\necho {marker}\nfalse\nAPI_KEY=sk-secret-999 echo secret_{label}\n");
        mgr.send_input(&info.session_id, cmds.into_bytes()).unwrap();

        let dl2 = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut blocks = Vec::new();
        while tokio::time::Instant::now() < dl2 {
            blocks = mgr.get_command_blocks(&info.session_id).unwrap();
            let done_count = blocks.iter().filter(|b| b.exit_code.is_some()).count();
            if done_count >= 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }

        let echo_blk = blocks
            .iter()
            .find(|b| b.command.contains(&marker))
            .unwrap_or_else(|| panic!("{label}: missing echo block in {blocks:?}"));
        assert_eq!(echo_blk.exit_code, Some(0));

        let false_blk = blocks
            .iter()
            .find(|b| b.command.trim() == "false")
            .unwrap_or_else(|| panic!("{label}: missing false block in {blocks:?}"));
        assert_eq!(false_blk.exit_code, Some(1));

        let cur_cwd = mgr
            .get_session(&info.session_id)
            .unwrap()
            .cwd
            .unwrap_or_default();
        assert!(
            cur_cwd.ends_with("/tmp"),
            "{label}: cwd should be preserved as /tmp after `false`, got {cur_cwd:?}"
        );

        let redacted_blk = blocks
            .iter()
            .find(|b| b.secret_filtered)
            .unwrap_or_else(|| panic!("{label}: expected redacted secret block in {blocks:?}"));
        assert!(!redacted_blk.command.contains("sk-secret-999"));

        // Verify FTS5 command_history indexed normal command and skipped secret
        let found = store
            .search_command_history(Some(&marker), None, 20)
            .unwrap();
        assert!(
            found.iter().any(|h| h.command.contains(&marker)),
            "{label}: FTS5 history missing {marker}"
        );
        let leaked = store
            .search_command_history(Some("sk-secret-999"), None, 20)
            .unwrap();
        assert!(
            leaked.is_empty(),
            "{label}: secret leaked into FTS5 history!"
        );

        mgr.close_session(&info.session_id).unwrap();
    }

    // Verify runtime injection for /bin/sh & /bin/tcsh AND skipRuntimeShells=true
    for sh_path in ["/bin/sh", "/bin/tcsh"] {
        if !Path::new(sh_path).is_file() {
            continue;
        }
        let s_on = mgr
            .create_local_session(LocalPtyOptions {
                shell: Some(sh_path.into()),
                cwd: Some("/tmp".into()),
                enable_shell_integration: true,
                skip_runtime_shells: false,
                ..Default::default()
            })
            .unwrap();
        let mut became_active = false;
        let dl = tokio::time::Instant::now() + Duration::from_secs(4);
        while tokio::time::Instant::now() < dl {
            if mgr
                .get_session(&s_on.session_id)
                .unwrap()
                .shell_integration_status
                == ShellIntegrationStatus::Active
            {
                became_active = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            became_active,
            "{sh_path} runtime integration did not activate"
        );
        mgr.close_session(&s_on.session_id).unwrap();

        let s_skip = mgr
            .create_local_session(LocalPtyOptions {
                shell: Some(sh_path.into()),
                cwd: Some("/tmp".into()),
                enable_shell_integration: true,
                skip_runtime_shells: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            s_skip.shell_integration_status,
            ShellIntegrationStatus::Unsupported
        );
        mgr.close_session(&s_skip.session_id).unwrap();
    }

    let _ = fs::remove_dir_all(&base);
}

// =========================================================================
// Test 3: Remote SSH Shell Integration (MaxSessions=1 + Startup Snippet)
//         AND Bastion / Disabled-Exec 0-Byte Injection Guarantee
// =========================================================================

#[derive(Clone)]
struct MockBastionServer {
    received_shell_bytes: Arc<Mutex<Vec<u8>>>,
}

struct MockBastionHandler {
    received_shell_bytes: Arc<Mutex<Vec<u8>>>,
}

impl server::Server for MockBastionServer {
    type Handler = MockBastionHandler;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self::Handler {
        MockBastionHandler {
            received_shell_bytes: Arc::clone(&self.received_shell_bytes),
        }
    }
}

impl server::Handler for MockBastionHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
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

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Bastion strictly forbids exec!
        session.channel_failure(channel)?;
        let _ = session.close(channel);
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
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"Bastion Menu> Select host [1-3]: ".to_vec())?;
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.received_shell_bytes
            .lock()
            .unwrap()
            .extend_from_slice(data);
        Ok(())
    }
}

#[tokio::test]
async fn m3_remote_ssh_shell_integration_maxsessions1_startup_snippet_and_bastion_zero_bytes() {
    let (base, store, client_pub, client_key_path) = setup_test_env("remote-si");
    let sshd_max1 = OpenSshdInstance::spawn(&base, "sshd-max1", &client_pub, Some(1));

    let key = store
        .import_ssh_key(&SshKeyImportInput {
            label: "m3-remote-si-key".into(),
            storage_mode: KeyStorageMode::FileRef,
            private_key_path: Some(client_key_path.display().to_string()),
            private_key_pem: None,
            passphrase: None,
        })
        .unwrap();

    let snippet = store
        .save_snippet(&SnippetInput {
            id: None,
            label: "startup-banner".into(),
            script: "printf 'M3_STARTUP_%s\\n' RAN".into(),
            folder: None,
            confirm_before_run: false,
            tags: vec!["startup".into()],
        })
        .unwrap();

    let host = store
        .save_host(&HostInput {
            id: None,
            label: "remote-max1".into(),
            address: "127.0.0.1".into(),
            port: sshd_max1.port,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                ssh_key_id: Some(key.id.clone()),
                identities_only: Some(true),
                strict_host_key_checking: Some(false),
                startup_snippet_id: Some(snippet.id.clone()),
                ..Default::default()
            },
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();

    let mgr = Arc::new(SessionManager::new());
    auto_accept_host_key_prompt(&mgr);

    // 1. Real sshd with MaxSessions=1 -> exec-probe-first closes exec BEFORE shell open!
    let ssh_info = mgr
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: true,
                ..Default::default()
            },
        )
        .expect("connect remote max1");
    let mut attach = mgr.attach_session(&ssh_info.session_id).unwrap();

    let mut active = false;
    let mut output_acc = String::new();
    let dl = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < dl {
        if let Ok(Some(chunk)) =
            tokio::time::timeout(Duration::from_millis(120), attach.receiver.recv()).await
        {
            output_acc.push_str(&String::from_utf8_lossy(&chunk.bytes));
        }
        if mgr
            .get_session(&ssh_info.session_id)
            .unwrap()
            .shell_integration_status
            == ShellIntegrationStatus::Active
            && output_acc.contains("M3_STARTUP_RAN")
        {
            active = true;
            break;
        }
    }
    assert!(
        active,
        "remote MaxSessions=1 shell integration or startup snippet failed; status={:?}, out={output_acc}",
        mgr.get_session(&ssh_info.session_id)
            .unwrap()
            .shell_integration_status
    );
    let stripped_out = flip_core::mcp::strip_ansi_and_osc(&output_acc);
    assert!(
        !stripped_out.contains("eval \"$(printf") && !stripped_out.contains("W1sgLXogJF9G"),
        "remote shell integration bootstrap eval leaked into terminal output: {stripped_out}"
    );

    // Execute remote command and confirm CommandBlock + FTS5 history with host_id!
    mgr.send_input(&ssh_info.session_id, b"echo M3_REMOTE_CMD_42\n".to_vec())
        .unwrap();
    let dl2 = tokio::time::Instant::now() + Duration::from_secs(6);
    let mut found_remote_blk = false;
    while tokio::time::Instant::now() < dl2 {
        let blocks = mgr.get_command_blocks(&ssh_info.session_id).unwrap();
        if blocks
            .iter()
            .any(|b| b.command.contains("M3_REMOTE_CMD_42") && b.exit_code == Some(0))
        {
            found_remote_blk = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert!(found_remote_blk, "remote CommandBlock not captured");
    let hist = store
        .search_command_history(Some("M3_REMOTE_CMD_42"), Some(&host.id), 10)
        .unwrap();
    assert!(!hist.is_empty(), "remote command missing from FTS5 history");
    mgr.close_session(&ssh_info.session_id).unwrap();

    // 2. Mock Bastion Server (exec disabled) -> MUST inject EXACTLY 0 bytes & mark Unsupported!
    let bastion_port = pick_free_port();
    let received_shell_bytes = Arc::new(Mutex::new(Vec::<u8>::new()));
    let bastion_key_path = base.join("bastion_host_ed25519");
    run_cmd(
        "/usr/bin/ssh-keygen",
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            bastion_key_path.to_str().unwrap(),
        ],
    );
    let bastion_pem = fs::read_to_string(&bastion_key_path).unwrap();
    let mut server_cfg = russh::server::Config::default();
    server_cfg
        .keys
        .push(russh::keys::PrivateKey::from_openssh(&bastion_pem).unwrap());
    let server_cfg = Arc::new(server_cfg);
    let mut bastion = MockBastionServer {
        received_shell_bytes: Arc::clone(&received_shell_bytes),
    };
    let srv_task = tokio::spawn(async move {
        let _ = bastion
            .run_on_address(server_cfg, ("127.0.0.1", bastion_port))
            .await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let bastion_sess = mgr
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                address: Some("127.0.0.1".into()),
                port: Some(bastion_port),
                username: Some("bastionuser".into()),
                strict_host_key_checking: Some(false),
                enable_shell_integration: true,
                ..Default::default()
            },
        )
        .expect("connect bastion");
    let mut b_attach = mgr.attach_session(&bastion_sess.session_id).unwrap();

    let mut saw_banner = false;
    let dl_b = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < dl_b {
        if let Ok(Some(c)) =
            tokio::time::timeout(Duration::from_millis(150), b_attach.receiver.recv()).await
            && String::from_utf8_lossy(&c.bytes).contains("Bastion Menu>")
        {
            saw_banner = true;
            break;
        }
    }
    assert!(saw_banner, "did not receive bastion menu banner");
    // Wait past bootstrap idle window to be 100% sure nothing is injected late
    tokio::time::sleep(Duration::from_millis(1400)).await;

    assert_eq!(
        mgr.get_session(&bastion_sess.session_id)
            .unwrap()
            .shell_integration_status,
        ShellIntegrationStatus::Unsupported
    );
    let injected = received_shell_bytes.lock().unwrap().clone();
    assert!(
        injected.is_empty(),
        "bastion MUST receive 0 injected bytes, got {:?}",
        String::from_utf8_lossy(&injected)
    );

    mgr.close_all();
    srv_task.abort();
    drop(sshd_max1);
    let _ = fs::remove_dir_all(&base);
}

// =========================================================================
// Test 4: Port Forwarding — Local (-L), Remote (-R), Dynamic SOCKS5 (-D)
//         with RFC 1929 auth + BIND/UDP reject (0x07) + host-disconnect cascade
// =========================================================================

async fn spawn_echo_tcp_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let mut resp = b"ECHO:".to_vec();
                    resp.extend_from_slice(&buf[..n]);
                    let _ = s.write_all(&resp).await;
                }
            });
        }
    });
    (port, h)
}

#[tokio::test]
async fn m3_port_forwarding_local_remote_dynamic_socks5_auth_bind_reject_and_cascade_stop() {
    let (base, store, client_pub, client_key_path) = setup_test_env("pf");
    let sshd = OpenSshdInstance::spawn(&base, "sshd-pf", &client_pub, None);
    let (echo_port, echo_task) = spawn_echo_tcp_server().await;

    let key = store
        .import_ssh_key(&SshKeyImportInput {
            label: "m3-pf-key".into(),
            storage_mode: KeyStorageMode::FileRef,
            private_key_path: Some(client_key_path.display().to_string()),
            private_key_pem: None,
            passphrase: None,
        })
        .unwrap();

    let host = store
        .save_host(&HostInput {
            id: None,
            label: "pf-host".into(),
            address: "127.0.0.1".into(),
            port: sshd.port,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                ssh_key_id: Some(key.id.clone()),
                identities_only: Some(true),
                strict_host_key_checking: Some(false),
                ..Default::default()
            },
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();

    let sessions = Arc::new(SessionManager::new());
    auto_accept_host_key_prompt(&sessions);
    let pf = Arc::new(PortForwardManager::new());

    // 1. Local Forward (-L)
    let local_rule = PortForwardRuleRecord {
        id: new_uuid_v7(),
        host_id: host.id.clone(),
        rule_type: "local".into(),
        bind_address: "127.0.0.1".into(),
        local_port: 0,
        target_host: Some("127.0.0.1".into()),
        target_port: Some(echo_port),
        enabled: true,
        auto_start: false,
    };
    store.save_port_forward_rule(&local_rule).unwrap();
    let local_st = pf
        .start_rule(
            Arc::clone(&store),
            local_rule.clone(),
            None,
            None,
            sessions.make_prompt_requester("pf-l".into()),
        )
        .await
        .expect("start local PF");
    assert_eq!(local_st.status, PfRuntimeStatus::Running);
    assert!(!local_st.non_loopback_warning);
    let lport = local_st.bound_port.unwrap();

    let mut s = TcpStream::connect(("127.0.0.1", lport)).await.unwrap();
    s.write_all(b"M3_LOCAL_PF_PING").await.unwrap();
    let mut rbuf = [0u8; 64];
    let n = s.read(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf[..n], b"ECHO:M3_LOCAL_PF_PING");
    drop(s);

    // 2. Remote Forward (-R)
    let remote_listen_port = pick_free_port();
    let remote_rule = PortForwardRuleRecord {
        id: new_uuid_v7(),
        host_id: host.id.clone(),
        rule_type: "remote".into(),
        bind_address: "127.0.0.1".into(),
        local_port: remote_listen_port,
        target_host: Some("127.0.0.1".into()),
        target_port: Some(echo_port),
        enabled: true,
        auto_start: false,
    };
    store.save_port_forward_rule(&remote_rule).unwrap();
    let remote_st = pf
        .start_rule(
            Arc::clone(&store),
            remote_rule.clone(),
            None,
            None,
            sessions.make_prompt_requester("pf-r".into()),
        )
        .await
        .expect("start remote PF");
    assert_eq!(remote_st.status, PfRuntimeStatus::Running);
    let rport = remote_st.bound_port.unwrap();

    let mut rs = TcpStream::connect(("127.0.0.1", rport)).await.unwrap();
    rs.write_all(b"M3_REMOTE_PF_PING").await.unwrap();
    let n2 = rs.read(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf[..n2], b"ECHO:M3_REMOTE_PF_PING");
    drop(rs);

    // 3. Dynamic SOCKS5 (-D) with RFC 1929 auth + BIND/UDP reject (0x07)
    let dyn_rule = PortForwardRuleRecord {
        id: new_uuid_v7(),
        host_id: host.id.clone(),
        rule_type: "dynamic".into(),
        bind_address: "127.0.0.1".into(),
        local_port: 0,
        target_host: None,
        target_port: None,
        enabled: true,
        auto_start: false,
    };
    store.save_port_forward_rule(&dyn_rule).unwrap();
    let dyn_st = pf
        .start_rule(
            Arc::clone(&store),
            dyn_rule.clone(),
            None,
            Some(("flipuser".into(), "flippass".into())),
            sessions.make_prompt_requester("pf-d".into()),
        )
        .await
        .expect("start dynamic SOCKS5");
    let dport = dyn_st.bound_port.unwrap();

    // 3a. Wrong password MUST be rejected (status 0x01)
    {
        let mut c = TcpStream::connect(("127.0.0.1", dport)).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m = [0u8; 2];
        c.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x02]);
        c.write_all(&[
            0x01, 8, b'f', b'l', b'i', b'p', b'u', b's', b'e', b'r', 3, b'b', b'a', b'd',
        ])
        .await
        .unwrap();
        let mut a = [0u8; 2];
        c.read_exact(&mut a).await.unwrap();
        assert_eq!(a, [0x01, 0x01], "wrong SOCKS5 password must fail");
    }

    // 3b. Valid auth + BIND (0x02) MUST be rejected with 0x07 (Command Not Supported)
    {
        let mut c = TcpStream::connect(("127.0.0.1", dport)).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m = [0u8; 2];
        c.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x02]);
        let mut auth = vec![0x01, 8];
        auth.extend_from_slice(b"flipuser");
        auth.push(8);
        auth.extend_from_slice(b"flippass");
        c.write_all(&auth).await.unwrap();
        let mut a = [0u8; 2];
        c.read_exact(&mut a).await.unwrap();
        assert_eq!(a, [0x01, 0x00]);

        // Send BIND (0x02)
        c.write_all(&[0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(
            rep[1], 0x07,
            "SOCKS5 BIND must return 0x07 Command Not Supported"
        );
    }

    // 3c. Valid auth + CONNECT (0x01) tunnels cleanly to echo server!
    {
        let mut c = TcpStream::connect(("127.0.0.1", dport)).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m = [0u8; 2];
        c.read_exact(&mut m).await.unwrap();
        let mut auth = vec![0x01, 8];
        auth.extend_from_slice(b"flipuser");
        auth.push(8);
        auth.extend_from_slice(b"flippass");
        c.write_all(&auth).await.unwrap();
        let mut a = [0u8; 2];
        c.read_exact(&mut a).await.unwrap();
        assert_eq!(a, [0x01, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo_port.to_be_bytes());
        c.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00, "SOCKS5 CONNECT must succeed");

        c.write_all(b"M3_SOCKS5_PING").await.unwrap();
        let n3 = c.read(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n3], b"ECHO:M3_SOCKS5_PING");
    }

    // 4. Cascade stop on host disconnect
    assert_eq!(pf.list_states().len(), 3);
    pf.stop_rules_for_host(&host.id, "Host SSH session disconnected")
        .await;
    assert!(
        pf.list_states().is_empty(),
        "all PF rules for host must stop"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        TcpStream::connect(("127.0.0.1", lport)).await.is_err(),
        "local PF listener should be closed after cascade stop"
    );

    // Confirm delete_port_forward_rule cleans SQLite
    store.delete_port_forward_rule(&local_rule.id).unwrap();
    assert_eq!(store.list_port_forward_rules().unwrap().len(), 2);

    echo_task.abort();
    drop(sshd);
    let _ = fs::remove_dir_all(&base);
}
