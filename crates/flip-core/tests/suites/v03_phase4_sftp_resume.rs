use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flip_core::keychain::InMemoryKeychain;
use flip_core::paths::FlipPaths;
use flip_core::session::SessionManager;
use flip_core::sftp::{
    RESUME_MIN_COMMIT_BYTES, SftpConflictPolicy, SftpManager, SftpSafeWriteOptions,
    SftpWriteCaller, TransferStatus,
};
use flip_core::ssh::types::{AuthPromptKind, AuthPromptResponse, SshConnectRequest};
use flip_core::store::entities::{
    HostInput, KeyStorageMode, SftpResumeCheckpointRecord, SshConfigData, SshKeyImportInput,
};
use flip_core::store::{Store, new_uuid_v7};
use sha2::{Digest, Sha256};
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

fn sha256_file(path: &Path) -> String {
    let data = fs::read(path).unwrap();
    let d = Sha256::digest(&data);
    data_encoding::HEXLOWER.encode(&d)
}

fn make_deterministic_bytes(size: usize, seed: u8) -> Vec<u8> {
    let mut out = vec![0u8; size];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15 ^ (seed as u64);
    for chunk in out.chunks_mut(8) {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let bytes = state.to_le_bytes();
        let len = chunk.len();
        chunk.copy_from_slice(&bytes[..len]);
    }
    out
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let p = PathBuf::from(format!("/tmp/fl-v3p4-{tag}-{}", new_uuid_v7()));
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
    fn spawn(base_dir: &Path, name: &str, authorized_keys_content: &str) -> Self {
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
        let cfg = format!(
            "Port {port}\n\
             ListenAddress 127.0.0.1\n\
             HostKey {}\n\
             AuthorizedKeysFile {}\n\
             PidFile {}\n\
             Subsystem sftp internal-sftp\n\
             UsePAM no\n\
             PasswordAuthentication no\n\
             PubkeyAuthentication yes\n\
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

/// Fault-injecting TCP proxy that drops a connection mid-transfer once `drop_after_bytes`
/// has been forwarded in either direction (0 = unlimited).
struct TcpFaultProxy {
    listen_port: u16,
    drop_after_bytes: Arc<AtomicU64>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
}

impl TcpFaultProxy {
    async fn start(upstream_port: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_port = listener.local_addr().unwrap().port();
        let drop_after_bytes = Arc::new(AtomicU64::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());

        let limit_ref = Arc::clone(&drop_after_bytes);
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
                let lim = Arc::clone(&limit_ref);
                let sd_c = Arc::clone(&sd_n);
                tokio::spawn(async move {
                    let Ok(upstream) = TcpStream::connect(("127.0.0.1", upstream_port)).await
                    else {
                        return;
                    };
                    let (mut cr, mut cw) = client.into_split();
                    let (mut ur, mut uw) = upstream.into_split();
                    let c2u_bytes = Arc::new(AtomicU64::new(0));
                    let u2c_bytes = Arc::new(AtomicU64::new(0));

                    let lim1 = Arc::clone(&lim);
                    let cnt1 = Arc::clone(&c2u_bytes);
                    let c2u = async move {
                        let mut buf = [0u8; 32 * 1024];
                        loop {
                            let n = cr.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            let cur = cnt1.fetch_add(n as u64, Ordering::AcqRel) + n as u64;
                            let cap = lim1.load(Ordering::Acquire);
                            if cap > 0 && cur >= cap {
                                // Abruptly drop TCP connection mid-transfer!
                                break;
                            }
                            if uw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    };

                    let lim2 = Arc::clone(&lim);
                    let cnt2 = Arc::clone(&u2c_bytes);
                    let u2c = async move {
                        let mut buf = [0u8; 32 * 1024];
                        loop {
                            let n = ur.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            let cur = cnt2.fetch_add(n as u64, Ordering::AcqRel) + n as u64;
                            let cap = lim2.load(Ordering::Acquire);
                            if cap > 0 && cur >= cap {
                                break;
                            }
                            if cw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    };

                    tokio::select! {
                        _ = c2u => {}
                        _ = u2c => {}
                        _ = sd_c.notified() => {}
                    }
                });
            }
        });

        Self {
            listen_port,
            drop_after_bytes,
            shutdown,
            shutdown_notify,
        }
    }

    fn set_drop_after_bytes(&self, bytes: u64) {
        self.drop_after_bytes.store(bytes, Ordering::Release);
    }
}

impl Drop for TcpFaultProxy {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
    }
}

fn setup_sshd_env(tag: &str) -> (TempDirGuard, Arc<Store>, OpenSshdInstance, String) {
    let tmp = TempDirGuard::new(tag);
    let key_path = tmp.0.join("client_ed25519");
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
    let pub_key = fs::read_to_string(tmp.0.join("client_ed25519.pub")).unwrap();
    let sshd = OpenSshdInstance::spawn(&tmp.0, "sshd", &pub_key);
    let paths = FlipPaths::from_data_dir(tmp.0.join("data"));
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let key_rec = store
        .import_ssh_key(&SshKeyImportInput {
            label: "v3-m5-key".into(),
            storage_mode: KeyStorageMode::FileRef,
            private_key_path: Some(key_path.to_string_lossy().into_owned()),
            private_key_pem: None,
            passphrase: None,
        })
        .unwrap();
    (tmp, store, sshd, key_rec.id)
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

// =========================================================================
// V3-T5 (Part 1): 4 MiB Upload & Download Mid-Transfer Network Drop ->
//                 Original Intact + 0600 Part + Checkpoint -> AsyncSeek Resume -> 100% SHA-256
// =========================================================================

#[tokio::test]
async fn v3_t5_resumable_upload_and_download_mid_transfer_drop_and_sha256_integrity() {
    let (tmp, store, sshd, key_id) = setup_sshd_env("resume-e2e");
    let proxy = TcpFaultProxy::start(sshd.port).await;
    let host = store
        .save_host(&HostInput {
            label: "resume-host".into(),
            address: "127.0.0.1".into(),
            port: proxy.listen_port,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                ssh_key_id: Some(key_id),
                identities_only: Some(true),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();

    let sessions = Arc::new(SessionManager::new());
    auto_accept_host_key(&sessions);
    let sftp = Arc::new(SftpManager::new());
    sftp.set_data_dir(tmp.0.join("data"));

    // --- 1. Resumable 4 MiB UPLOAD ---
    let remote_dir = tmp.0.join("remote_upload");
    fs::create_dir_all(&remote_dir).unwrap();
    let remote_target = remote_dir.join("big-release.bin");
    fs::write(&remote_target, b"ORIGINAL_REMOTE_DO_NOT_CORRUPT").unwrap();

    let local_src = tmp.0.join("local-4mib.bin");
    let payload_up = make_deterministic_bytes(4 * 1024 * 1024, 0x42);
    fs::write(&local_src, &payload_up).unwrap();
    let expected_up_sha = sha256_file(&local_src);

    let s1 = sftp
        .open_sftp_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
            None,
            sessions.make_prompt_requester("sftp-up-1".into()),
        )
        .await
        .unwrap();

    // Inject network drop at ~2.5 MiB wire traffic (after >= 256 KiB written!)
    proxy.set_drop_after_bytes(2_500_000);
    let mut prog_rx = sftp.subscribe_progress();
    let up_err = sftp
        .upload_file_with_options(
            &s1.sftp_id,
            local_src.to_str().unwrap(),
            remote_target.to_str().unwrap(),
            SftpSafeWriteOptions {
                caller: SftpWriteCaller::InteractiveGui,
                conflict_policy: SftpConflictPolicy::Overwrite,
                ..Default::default()
            },
        )
        .await;
    assert!(up_err.is_err(), "expected mid-transfer drop failure");

    // Verify original target file was NEVER corrupted
    assert_eq!(
        fs::read(&remote_target).unwrap(),
        b"ORIGINAL_REMOTE_DO_NOT_CORRUPT"
    );

    // Verify checkpoint exists in SQLite with committed >= 256 KiB & 0600 temp file on disk
    let up_ckpts = sftp
        .list_resume_checkpoints(&store, Some(&host.id))
        .unwrap();
    assert_eq!(
        up_ckpts.len(),
        1,
        "expected 1 upload checkpoint: {up_ckpts:?}"
    );
    let up_ckpt = &up_ckpts[0];
    assert_eq!(up_ckpt.direction, "upload");
    assert!(up_ckpt.transferred_bytes >= RESUME_MIN_COMMIT_BYTES);
    assert!(up_ckpt.transferred_bytes < 4 * 1024 * 1024);
    let tmp_meta = fs::symlink_metadata(&up_ckpt.temp_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(tmp_meta.permissions().mode() & 0o777, 0o600);
    }

    // Verify Failed progress event advertised resumable=true & checkpointId
    let mut saw_resumable_fail = false;
    while let Ok(ev) = prog_rx.try_recv() {
        if ev.status == TransferStatus::Failed
            && ev.resumable
            && ev.checkpoint_id.as_deref() == Some(up_ckpt.id.as_str())
        {
            saw_resumable_fail = true;
        }
    }
    assert!(
        saw_resumable_fail,
        "expected resumable Failed progress event"
    );

    // Restore network and resume upload on a fresh SFTP session
    proxy.set_drop_after_bytes(0);
    let s2 = sftp
        .open_sftp_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
            None,
            sessions.make_prompt_requester("sftp-up-2".into()),
        )
        .await
        .unwrap();
    // Verify cross-host / QuickConnect (host_id=None) mismatch is rejected by resume_transfer
    let mut wrong_host_ckpt = up_ckpt.clone();
    wrong_host_ckpt.id = "wrong-host-ckpt".into();
    wrong_host_ckpt.host_id = None;
    store
        .upsert_sftp_resume_checkpoint(&wrong_host_ckpt)
        .unwrap();
    let mismatch_err = sftp
        .resume_transfer(&store, "wrong-host-ckpt", &s2.sftp_id)
        .await;
    assert!(
        mismatch_err.is_err(),
        "resume_transfer MUST reject mismatched host_id (Some vs None)"
    );
    let _ = store.delete_sftp_resume_checkpoint("wrong-host-ckpt");

    let resumed_up = sftp
        .resume_transfer(&store, &up_ckpt.id, &s2.sftp_id)
        .await
        .unwrap();
    assert_eq!(resumed_up.status, TransferStatus::Completed);
    assert_eq!(resumed_up.resumed_from_bytes, up_ckpt.transferred_bytes);
    assert_eq!(resumed_up.bytes_transferred, 4 * 1024 * 1024);
    assert_eq!(sha256_file(&remote_target), expected_up_sha);
    assert!(
        sftp.list_resume_checkpoints(&store, Some(&host.id))
            .unwrap()
            .is_empty(),
        "completed upload must delete checkpoint"
    );
    assert!(!Path::new(&up_ckpt.temp_path).exists());

    // --- 2. Resumable 4 MiB DOWNLOAD ---
    let local_dl_dir = tmp.0.join("local_download");
    fs::create_dir_all(&local_dl_dir).unwrap();
    let local_dl_target = local_dl_dir.join("big-download.bin");
    fs::write(&local_dl_target, b"ORIGINAL_LOCAL_DO_NOT_CORRUPT").unwrap();

    // Reuse `remote_target` (4 MiB file) as remote download source, drop at ~2.5 MiB
    proxy.set_drop_after_bytes(2_500_000);
    let s3 = sftp
        .open_sftp_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
            None,
            sessions.make_prompt_requester("sftp-dn-1".into()),
        )
        .await
        .unwrap();
    let dn_err = sftp
        .download_file_exact_with_options(
            &s3.sftp_id,
            remote_target.to_str().unwrap(),
            &local_dl_target,
            SftpConflictPolicy::Overwrite,
            false,
        )
        .await;
    assert!(dn_err.is_err(), "expected mid-download drop failure");

    // Original local file untouched!
    assert_eq!(
        fs::read(&local_dl_target).unwrap(),
        b"ORIGINAL_LOCAL_DO_NOT_CORRUPT"
    );

    let dn_ckpts = sftp
        .list_resume_checkpoints(&store, Some(&host.id))
        .unwrap();
    assert_eq!(dn_ckpts.len(), 1);
    let dn_ckpt = &dn_ckpts[0];
    assert_eq!(dn_ckpt.direction, "download");
    assert!(dn_ckpt.transferred_bytes >= RESUME_MIN_COMMIT_BYTES);
    let part_meta = fs::symlink_metadata(&dn_ckpt.temp_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(part_meta.permissions().mode() & 0o777, 0o600);
    }

    // Restore network and resume download
    proxy.set_drop_after_bytes(0);
    let s4 = sftp
        .open_sftp_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
            None,
            sessions.make_prompt_requester("sftp-dn-2".into()),
        )
        .await
        .unwrap();
    let resumed_dn = sftp
        .resume_transfer(&store, &dn_ckpt.id, &s4.sftp_id)
        .await
        .unwrap();
    assert_eq!(resumed_dn.status, TransferStatus::Completed);
    assert_eq!(resumed_dn.resumed_from_bytes, dn_ckpt.transferred_bytes);
    assert_eq!(sha256_file(&local_dl_target), expected_up_sha);
    assert!(
        sftp.list_resume_checkpoints(&store, Some(&host.id))
            .unwrap()
            .is_empty()
    );
    assert!(!Path::new(&dn_ckpt.temp_path).exists());

    sftp.close_all();
    sessions.close_all();
}

// =========================================================================
// V3-T5 (Part 2): Anti-Tamper Checks — Source Head/Tail Change, Temp Corruption,
//                 and Temp Symlink Swap MUST Reject Resume & Restart Cleanly from 0
// =========================================================================

#[tokio::test]
async fn v3_t5_anti_tamper_source_temp_and_symlink_swap_force_clean_restart() {
    let (tmp, store, sshd, key_id) = setup_sshd_env("tamper");
    let proxy = TcpFaultProxy::start(sshd.port).await;
    let host = store
        .save_host(&HostInput {
            label: "tamper-host".into(),
            address: "127.0.0.1".into(),
            port: proxy.listen_port,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                ssh_key_id: Some(key_id),
                identities_only: Some(true),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();

    let sessions = Arc::new(SessionManager::new());
    auto_accept_host_key(&sessions);
    let sftp = Arc::new(SftpManager::new());
    sftp.set_data_dir(tmp.0.join("data"));

    let remote_dir = tmp.0.join("remote");
    fs::create_dir_all(&remote_dir).unwrap();
    let local_src = tmp.0.join("src-2mib.bin");
    let mut data = make_deterministic_bytes(2 * 1024 * 1024, 0x77);
    fs::write(&local_src, &data).unwrap();

    // Helper: create a valid mid-transfer upload checkpoint
    let create_upload_ckpt = |remote_name: &str| {
        let sftp = Arc::clone(&sftp);
        let store = Arc::clone(&store);
        let sessions = Arc::clone(&sessions);
        let host_id = host.id.clone();
        let local_src = local_src.clone();
        let remote_target = remote_dir.join(remote_name);
        let drop_ref = Arc::clone(&proxy.drop_after_bytes);
        async move {
            drop_ref.store(1_000_000, Ordering::Release);
            let si = sftp
                .open_sftp_session(
                    Arc::clone(&store),
                    SshConnectRequest {
                        host_id: Some(host_id.clone()),
                        enable_shell_integration: false,
                        ..Default::default()
                    },
                    None,
                    sessions.make_prompt_requester("tamper-up".into()),
                )
                .await
                .unwrap();
            let err = sftp
                .upload_file_with_options(
                    &si.sftp_id,
                    local_src.to_str().unwrap(),
                    remote_target.to_str().unwrap(),
                    SftpSafeWriteOptions::default(),
                )
                .await;
            assert!(err.is_err());
            drop_ref.store(0, Ordering::Release);
            let ckpt = store
                .find_sftp_resume_checkpoint(
                    Some(&host_id),
                    "upload",
                    local_src.to_str().unwrap(),
                    remote_target.to_str().unwrap(),
                )
                .unwrap()
                .expect("expected upload checkpoint");
            (remote_target, ckpt)
        }
    };

    // Case A: Tamper source HEAD byte (while preserving size) -> resume rejected, clean upload from 0
    let (target_a, ckpt_a) = create_upload_ckpt("case-a.bin").await;
    data[128] ^= 0xFF;
    fs::write(&local_src, &data).unwrap();
    let expected_a = sha256_file(&local_src);
    let s_a = sftp
        .open_sftp_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
            None,
            sessions.make_prompt_requester("tamper-a".into()),
        )
        .await
        .unwrap();
    let res_a = sftp
        .resume_transfer(&store, &ckpt_a.id, &s_a.sftp_id)
        .await
        .unwrap();
    assert_eq!(res_a.status, TransferStatus::Completed);
    assert_eq!(
        res_a.resumed_from_bytes, 0,
        "source head tamper MUST reject resume and restart from 0"
    );
    assert_eq!(sha256_file(&target_a), expected_a);

    // Case B: Tamper remote temp part byte -> resume rejected, clean upload from 0
    let (target_b, ckpt_b) = create_upload_ckpt("case-b.bin").await;
    {
        let mut tmp_bytes = fs::read(&ckpt_b.temp_path).unwrap();
        let idx = (ckpt_b.transferred_bytes as usize).saturating_sub(100);
        tmp_bytes[idx] ^= 0xAA;
        fs::write(&ckpt_b.temp_path, &tmp_bytes).unwrap();
    }
    let s_b = sftp
        .open_sftp_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
            None,
            sessions.make_prompt_requester("tamper-b".into()),
        )
        .await
        .unwrap();
    let res_b = sftp
        .resume_transfer(&store, &ckpt_b.id, &s_b.sftp_id)
        .await
        .unwrap();
    assert_eq!(res_b.status, TransferStatus::Completed);
    assert_eq!(
        res_b.resumed_from_bytes, 0,
        "remote temp part tamper MUST reject resume and restart from 0"
    );
    assert_eq!(sha256_file(&target_b), expected_a);

    // Case C: Swap remote temp path with symlink to a victim file -> MUST NOT overwrite victim!
    let (target_c, ckpt_c) = create_upload_ckpt("case-c.bin").await;
    let victim = tmp.0.join("victim-do-not-touch.txt");
    fs::write(&victim, b"SACRED_VICTIM_CONTENT").unwrap();
    fs::remove_file(&ckpt_c.temp_path).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim, &ckpt_c.temp_path).unwrap();

    let s_c = sftp
        .open_sftp_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
            None,
            sessions.make_prompt_requester("tamper-c".into()),
        )
        .await
        .unwrap();
    let res_c = sftp
        .resume_transfer(&store, &ckpt_c.id, &s_c.sftp_id)
        .await
        .unwrap();
    assert_eq!(res_c.status, TransferStatus::Completed);
    assert_eq!(
        res_c.resumed_from_bytes, 0,
        "symlink-swapped temp path MUST reject resume and restart cleanly"
    );
    assert_eq!(fs::read(&victim).unwrap(), b"SACRED_VICTIM_CONTENT");
    assert_eq!(sha256_file(&target_c), expected_a);

    sftp.close_all();
    sessions.close_all();
}

// =========================================================================
// V3-T5 (Part 3): Explicit Cancel, Private Mode / MCP Exclusions, and 7-Day TTL GC
// =========================================================================

#[tokio::test]
async fn v3_t5_cancel_private_mcp_exclusions_and_7day_ttl_gc() {
    let (tmp, store, sshd, key_id) = setup_sshd_env("exclusions");
    let proxy = TcpFaultProxy::start(sshd.port).await;
    let host = store
        .save_host(&HostInput {
            label: "excl-host".into(),
            address: "127.0.0.1".into(),
            port: proxy.listen_port,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                ssh_key_id: Some(key_id),
                identities_only: Some(true),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();

    let sessions = Arc::new(SessionManager::new());
    auto_accept_host_key(&sessions);
    let sftp = Arc::new(SftpManager::new());
    sftp.set_data_dir(tmp.0.join("data"));

    let remote_dir = tmp.0.join("remote");
    fs::create_dir_all(&remote_dir).unwrap();
    let local_src = tmp.0.join("src-3mib.bin");
    fs::write(&local_src, make_deterministic_bytes(3 * 1024 * 1024, 0x99)).unwrap();

    // 1. Private-mode SFTP session drop MUST NOT persist any checkpoint
    proxy.set_drop_after_bytes(1_000_000);
    let s_priv = sftp
        .open_sftp_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                private_mode: true,
                ..Default::default()
            },
            None,
            sessions.make_prompt_requester("priv".into()),
        )
        .await
        .unwrap();
    let priv_res = sftp
        .upload_file_with_options(
            &s_priv.sftp_id,
            local_src.to_str().unwrap(),
            remote_dir.join("priv.bin").to_str().unwrap(),
            SftpSafeWriteOptions::default(),
        )
        .await;
    assert!(priv_res.is_err());
    assert!(
        sftp.list_resume_checkpoints(&store, None)
            .unwrap()
            .is_empty(),
        "private_mode sessions MUST NEVER create resume checkpoints"
    );

    // 2. MCP caller drop MUST NOT persist any checkpoint
    let s_mcp = sftp
        .open_sftp_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
            None,
            sessions.make_prompt_requester("mcp".into()),
        )
        .await
        .unwrap();
    let mcp_res = sftp
        .upload_file_with_options(
            &s_mcp.sftp_id,
            local_src.to_str().unwrap(),
            remote_dir.join("mcp.bin").to_str().unwrap(),
            SftpSafeWriteOptions {
                caller: SftpWriteCaller::McpTool,
                ..Default::default()
            },
        )
        .await;
    assert!(mcp_res.is_err());
    assert!(
        sftp.list_resume_checkpoints(&store, None)
            .unwrap()
            .is_empty(),
        "MCP tool writes MUST NEVER create resume checkpoints"
    );

    // 3. Explicit Cancel mid-upload clears temp file + checkpoint immediately and preserves original target
    proxy.set_drop_after_bytes(0);
    let cancel_target = remote_dir.join("cancel-target.bin");
    fs::write(&cancel_target, b"KEEP_ON_CANCEL").unwrap();
    let big_src = tmp.0.join("src-12mib.bin");
    fs::write(&big_src, make_deterministic_bytes(12 * 1024 * 1024, 0x11)).unwrap();

    let s_cancel = sftp
        .open_sftp_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
            None,
            sessions.make_prompt_requester("cancel".into()),
        )
        .await
        .unwrap();
    let mut rx = sftp.subscribe_progress();
    let sftp_cancel_ref = Arc::clone(&sftp);
    let canceller = tokio::spawn(async move {
        while let Ok(ev) = rx.recv().await {
            if ev.status == TransferStatus::Running && ev.remote_path.ends_with("cancel-target.bin")
            {
                sftp_cancel_ref.cancel_transfer(&ev.transfer_id);
                break;
            }
        }
    });
    let cancel_out = sftp
        .upload_file_with_options(
            &s_cancel.sftp_id,
            big_src.to_str().unwrap(),
            cancel_target.to_str().unwrap(),
            SftpSafeWriteOptions::default(),
        )
        .await
        .unwrap();
    let _ = canceller.await;
    if cancel_out.status == TransferStatus::Cancelled {
        assert!(!cancel_out.resumable);
        assert!(cancel_out.checkpoint_id.is_none());
        assert_eq!(fs::read(&cancel_target).unwrap(), b"KEEP_ON_CANCEL");
    }
    assert!(
        sftp.list_resume_checkpoints(&store, None)
            .unwrap()
            .is_empty(),
        "explicit Cancel must leave zero resume checkpoints"
    );
    let stray_tmps: Vec<_> = fs::read_dir(&remote_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with(".flip-tmp-") && name.ends_with("cancel-target.bin")
        })
        .collect();
    assert!(
        stray_tmps.is_empty(),
        "explicit Cancel must leave zero remote .flip-tmp-*-cancel-target.bin files: {stray_tmps:?}"
    );

    // 4. 7-Day TTL GC cleans expired local `.flip-part-*` and remote `.flip-tmp-*` while keeping active ones
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expired_local_part = tmp.0.join(".old.bin.flip-part-expired");
    fs::write(&expired_local_part, b"stale local part").unwrap();
    let expired_remote_tmp = remote_dir.join(".flip-tmp-expired-old.bin");
    fs::write(&expired_remote_tmp, b"stale remote part").unwrap();
    let fresh_local_part = tmp.0.join(".fresh.bin.flip-part-active");
    fs::write(&fresh_local_part, b"active local part").unwrap();

    let mk_ckpt = |id: &str, dir: &str, temp: &Path, expires: u64| SftpResumeCheckpointRecord {
        id: id.into(),
        host_id: Some(host.id.clone()),
        direction: dir.into(),
        local_path: tmp.0.join("dummy").display().to_string(),
        remote_path: remote_dir.join("dummy").display().to_string(),
        temp_path: temp.display().to_string(),
        source_size: 2 * 1024 * 1024,
        source_mtime: Some(now),
        source_head_sha256: "00".repeat(32),
        transferred_bytes: 512 * 1024,
        tail_window_offset: 512 * 1024 - 65536,
        tail_window_sha256: "11".repeat(32),
        conflict_policy: "overwrite".into(),
        created_at: (now - 1000).to_string(),
        updated_at: (now - 1000).to_string(),
        expires_at: expires.to_string(),
    };

    store
        .upsert_sftp_resume_checkpoint(&mk_ckpt(
            "exp-dn",
            "download",
            &expired_local_part,
            now - 60,
        ))
        .unwrap();
    store
        .upsert_sftp_resume_checkpoint(&mk_ckpt("exp-up", "upload", &expired_remote_tmp, now - 60))
        .unwrap();
    store
        .upsert_sftp_resume_checkpoint(&mk_ckpt(
            "fresh-dn",
            "download",
            &fresh_local_part,
            now + 3600,
        ))
        .unwrap();

    let local_cleaned = SftpManager::gc_expired_local_checkpoints(&store).unwrap();
    assert_eq!(local_cleaned, 1);
    assert!(!expired_local_part.exists());
    assert!(fresh_local_part.exists());

    let remote_cleaned = sftp
        .gc_expired_remote_checkpoints_for_session(&store, &s_cancel.sftp_id)
        .await
        .unwrap();
    assert_eq!(remote_cleaned, 1);
    assert!(!expired_remote_tmp.exists());

    // Only the fresh unexpired checkpoint remains
    let remaining = sftp
        .list_resume_checkpoints(&store, Some(&host.id))
        .unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, "fresh-dn");

    // Discard API deletes both row and staging file
    assert!(
        sftp.discard_resume_checkpoint(&store, "fresh-dn", None)
            .await
            .unwrap()
    );
    assert!(!fresh_local_part.exists());
    assert!(
        sftp.list_resume_checkpoints(&store, None)
            .unwrap()
            .is_empty()
    );

    sftp.close_all();
    sessions.close_all();
}
