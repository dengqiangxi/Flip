use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use flip_core::error::FlipError;
use flip_core::keychain::InMemoryKeychain;
use flip_core::paths::FlipPaths;
use flip_core::pf::{PfRuntimeStatus, PortForwardManager};
use flip_core::pty::LocalPtyOptions;
use flip_core::recording::{
    SessionRecorder, export_asciicast_v3, read_session_log_events, read_session_log_index,
    recordings_dir,
};
use flip_core::session::{SessionManager, SessionState, UI_ACK_CHUNK_BYTES};
use flip_core::sftp::SftpManager;
use flip_core::ssh::types::{AuthPromptResponse, SshConnectRequest};
use flip_core::store::entities::{
    HostInput, KeyStorageMode, PortForwardRuleRecord, SshConfigData, SshKeyImportInput,
};
use flip_core::store::settings::AppSettings;
use flip_core::store::{Store, new_uuid_v7};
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

fn current_user() -> String {
    std::env::var("USER").unwrap_or_else(|_| run_cmd("/usr/bin/id", &["-un"]).trim().to_string())
}

fn sha256_bytes(data: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(&Sha256::digest(data))
}

struct OpenSshdInstance {
    port: u16,
    host_pub_key: String,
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
        let host_pub_key = fs::read_to_string(dir.join("host_ed25519.pub"))
            .unwrap()
            .trim()
            .to_string();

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
             AllowTcpForwarding yes\n\
             StrictModes no\n\
             MaxStartups 120:30:200\n\
             LogLevel ERROR\n",
            host_key_path.display(),
            auth_keys_path.display(),
            dir.join("sshd.pid").display(),
        );
        fs::write(&cfg_path, cfg).unwrap();

        let stderr_file = fs::File::create(dir.join("sshd.log")).unwrap();
        let mut cmd = Command::new("/usr/sbin/sshd");
        cmd.args(["-D", "-e", "-f", cfg_path.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file));
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                cmd.pre_exec(|| {
                    libc::setpgid(0, 0);
                    Ok(())
                });
            }
        }
        let mut child = cmd.spawn().expect("failed to spawn /usr/sbin/sshd");

        for _ in 0..60 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Self {
                    port,
                    host_pub_key,
                    child,
                };
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        let _ = child.kill();
        let _ = child.wait();
        let log = fs::read_to_string(dir.join("sshd.log")).unwrap_or_default();
        panic!("sshd {name} failed to start:\n{log}");
    }

    fn kill_now(&mut self) {
        #[cfg(unix)]
        {
            let root_pid = self.child.id();
            // OpenSSH 10.x forks sshd -> sshd-session [priv] -> sshd-session [user] with setsid().
            // Walk the full descendant tree from `ps -axo pid=,ppid=` and SIGKILL all of them!
            if let Ok(out) = Command::new("/bin/ps")
                .args(["-axo", "pid=,ppid="])
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                let mut pairs: Vec<(u32, u32)> = Vec::new();
                for line in text.lines() {
                    let mut it = line.split_whitespace();
                    if let (Some(p), Some(pp)) = (it.next(), it.next())
                        && let (Ok(pid), Ok(ppid)) = (p.parse::<u32>(), pp.parse::<u32>())
                    {
                        pairs.push((pid, ppid));
                    }
                }
                let mut to_kill = vec![root_pid];
                let mut i = 0;
                while i < to_kill.len() {
                    let cur = to_kill[i];
                    for &(pid, ppid) in &pairs {
                        if ppid == cur && !to_kill.contains(&pid) {
                            to_kill.push(pid);
                        }
                    }
                    i += 1;
                }
                let my_pid = std::process::id();
                for pid in to_kill.into_iter().rev() {
                    if pid != my_pid && pid > 1 {
                        unsafe {
                            libc::kill(pid as libc::pid_t, libc::SIGKILL);
                        }
                    }
                }
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for OpenSshdInstance {
    fn drop(&mut self) {
        self.kill_now();
    }
}

fn gen_client_key(base: &Path, name: &str) -> (PathBuf, String) {
    let p = base.join(name);
    run_cmd(
        "/usr/bin/ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", p.to_str().unwrap()],
    );
    let pub_s = fs::read_to_string(base.join(format!("{name}.pub"))).unwrap();
    (p, pub_s)
}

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

// =========================================================================
// Test 1: 3-Hop Jump Chain (hop1 -> hop2 -> target) with Per-Hop Auth,
//         Logical HostKeyAlias known_hosts, SFTP & PF over Chain,
//         Hop Error Attribution, Cycle Rejection & Mid-Hop Disconnect Cascade
// =========================================================================

#[tokio::test]
async fn m4_3hop_jump_chain_logical_known_hosts_sftp_pf_error_attribution_and_cascade_teardown() {
    let base = PathBuf::from(format!("/tmp/fl-m4-chain-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let paths = FlipPaths::from_data_dir(base.join("data"));
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    // Distinct keypair per hop so per-hop auth is genuinely exercised!
    let (k1_path, k1_pub) = gen_client_key(&base, "client_hop1");
    let (k2_path, k2_pub) = gen_client_key(&base, "client_hop2");
    let (k3_path, k3_pub) = gen_client_key(&base, "client_target");
    let (bad_path, _) = gen_client_key(&base, "client_wrong");

    let sshd1 = OpenSshdInstance::spawn(&base, "sshd-hop1", &k1_pub);
    let mut sshd2 = OpenSshdInstance::spawn(&base, "sshd-hop2", &k2_pub);
    let sshd3 = OpenSshdInstance::spawn(&base, "sshd-target", &k3_pub);
    let (echo_port, echo_task) = spawn_echo_tcp_server().await;

    let import_key = |label: &str, p: &Path| {
        store
            .import_ssh_key(&SshKeyImportInput {
                label: label.into(),
                storage_mode: KeyStorageMode::FileRef,
                private_key_path: Some(p.display().to_string()),
                private_key_pem: None,
                passphrase: None,
            })
            .unwrap()
    };
    let k1 = import_key("k1", &k1_path);
    let k2 = import_key("k2", &k2_path);
    let k3 = import_key("k3", &k3_path);
    let kbad = import_key("kbad", &bad_path);

    let host1 = store
        .save_host(&HostInput {
            id: None,
            label: "bastion-1".into(),
            address: "127.0.0.1".into(),
            port: sshd1.port,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                ssh_key_id: Some(k1.id.clone()),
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

    let host2 = store
        .save_host(&HostInput {
            id: None,
            label: "bastion-2".into(),
            address: "127.0.0.1".into(),
            port: sshd2.port,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                ssh_key_id: Some(k2.id.clone()),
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

    let chain = store
        .save_host_chain(
            None,
            "Two-Bastion Chain",
            &[host1.id.clone(), host2.id.clone()],
        )
        .unwrap();

    // Pre-register target's host key under logical HostKeyAlias with strictHostKeyChecking=TRUE!
    // If Flip mistakenly verified against 127.0.0.1:<ephemeral_tunnel_port>, strict checking would prompt/fail!
    let target_alias = "logical-target-m4.internal";
    let parts: Vec<&str> = sshd3.host_pub_key.split_whitespace().collect();
    store
        .upsert_app_known_host(
            &format!("[{target_alias}]:{}", sshd3.port),
            "",
            parts[0],
            &sshd3.host_pub_key,
            "app",
            true,
        )
        .unwrap();

    let target = store
        .save_host(&HostInput {
            id: None,
            label: "prod-target".into(),
            address: "127.0.0.1".into(),
            port: sshd3.port,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                ssh_key_id: Some(k3.id.clone()),
                identities_only: Some(true),
                strict_host_key_checking: Some(true), // STRICT! Must match logical HostKeyAlias!
                host_key_alias: Some(target_alias.into()),
                host_chain_id: Some(chain.id.clone()),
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
    // Intentionally CANCEL any prompt: proves logical HostKeyAlias matched silently on hop3,
    // and immediately fails interactive fallback when hop2 is given a wrong key in step 5!
    {
        let mut prx = sessions.subscribe_prompts();
        let sm = Arc::clone(&sessions);
        tokio::spawn(async move {
            while let Ok(req) = prx.recv().await {
                let _ = sm.respond_auth_prompt(&req.request_id, AuthPromptResponse::Cancel);
            }
        });
    }

    // 1. Connect 3-hop chain (bastion-1 -> bastion-2 -> prod-target)
    let sess = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(target.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .expect("start 3-hop ssh session");

    let mut attach = sessions.attach_session(&sess.session_id).unwrap();
    let mut connected = false;
    let dl = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < dl {
        let info = sessions.get_session(&sess.session_id).unwrap();
        if info.state == SessionState::Running {
            connected = true;
            break;
        }
        assert_ne!(
            info.state,
            SessionState::Failed,
            "3-hop connect failed unexpectedly: {:?}",
            info.error
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(connected, "3-hop SSH session did not reach Running");

    let logs = sessions.get_connection_logs(&sess.session_id).unwrap();
    assert!(
        logs.iter()
            .any(|l| l.message.contains("ChainReady (3 hops")),
        "expected ChainReady (3 hops) log in {logs:?}"
    );

    sessions
        .send_input(&sess.session_id, b"printf 'HOP3_%s\\n' OK\n".to_vec())
        .unwrap();
    let mut acc = String::new();
    let dl2 = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < dl2 {
        if let Ok(Some(c)) =
            tokio::time::timeout(Duration::from_millis(200), attach.receiver.recv()).await
        {
            acc.push_str(&String::from_utf8_lossy(&c.bytes));
            if acc.contains("HOP3_OK") {
                break;
            }
        }
    }
    assert!(
        acc.contains("HOP3_OK"),
        "3-hop shell command output missing: {acc}"
    );

    // 2. SFTP reusing final-hop connection over 3-hop chain!
    let sftp = Arc::new(SftpManager::new());
    let final_handle = sessions
        .get_ssh_handle(&sess.session_id)
        .expect("final hop handle present");
    let sftp_info = sftp
        .open_sftp_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(target.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
            Some(final_handle),
            sessions.make_prompt_requester("chain-sftp".into()),
        )
        .await
        .expect("SFTP over 3-hop chain");
    assert!(!sftp_info.used_independent_fallback);
    let (_, entries) = sftp
        .list_remote_dir(&sftp_info.sftp_id, base.to_str().unwrap())
        .await
        .expect("SFTP list over 3-hop chain");
    assert!(!entries.is_empty());
    sftp.close_all();

    // 3. Port Forwarding over 3-hop chain!
    let pf = Arc::new(PortForwardManager::new());
    let pf_rule = PortForwardRuleRecord {
        id: new_uuid_v7(),
        host_id: target.id.clone(),
        rule_type: "local".into(),
        bind_address: "127.0.0.1".into(),
        local_port: 0,
        target_host: Some("127.0.0.1".into()),
        target_port: Some(echo_port),
        enabled: true,
        auto_start: false,
    };
    let pf_st = pf
        .start_rule(
            Arc::clone(&store),
            pf_rule,
            None,
            None,
            sessions.make_prompt_requester("chain-pf".into()),
        )
        .await
        .expect("PF over 3-hop chain");
    assert_eq!(pf_st.status, PfRuntimeStatus::Running);
    let mut tcp = TcpStream::connect(("127.0.0.1", pf_st.bound_port.unwrap()))
        .await
        .unwrap();
    tcp.write_all(b"CHAIN_PF_OK").await.unwrap();
    let mut rbuf = [0u8; 64];
    let n = tcp.read(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf[..n], b"ECHO:CHAIN_PF_OK");
    drop(tcp);
    pf.stop_all().await;

    // 4. Intermediate hop disconnect cascade: kill sshd2 -> final session MUST drop/fail cleanly!
    sshd2.kill_now();
    // Send a byte to trigger immediate TCP RST/EOF propagation through dead hop2
    let _ = sessions.send_input(&sess.session_id, b"echo after_kill\n".to_vec());
    let mut cascaded = false;
    let dl_kill = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < dl_kill {
        let st = sessions.get_session(&sess.session_id).unwrap().state;
        if matches!(st, SessionState::Failed | SessionState::Exited) {
            cascaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert!(
        cascaded,
        "killing intermediate hop2 did not cascade-close final session"
    );
    sessions.close_session(&sess.session_id).unwrap();

    // 5. Error attribution to exact hop: restart sshd2 with WRONG key on host2 -> error MUST point to Jump hop 2/3!
    let sshd2_new = OpenSshdInstance::spawn(&base, "sshd-hop2-b", &k2_pub);
    let _ = store
        .save_host(&HostInput {
            id: Some(host2.id.clone()),
            label: "bastion-2".into(),
            address: "127.0.0.1".into(),
            port: sshd2_new.port,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                ssh_key_id: Some(kbad.id.clone()), // WRONG key for hop 2!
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

    let fail_sess = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(target.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .unwrap();
    let mut err_text = String::new();
    let dl_err = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < dl_err {
        let info = sessions.get_session(&fail_sess.session_id).unwrap();
        if info.state == SessionState::Failed {
            err_text = info.error.unwrap_or_default();
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        err_text.contains("Jump hop 2/3") && err_text.contains("bastion-2"),
        "expected error attributed specifically to Jump hop 2/3 (bastion-2), got: {err_text}"
    );

    // 6. Self-hop cycle rejection: chain containing target itself MUST fail with Constraint!
    let cycle_chain = store
        .save_host_chain(None, "Cycle Chain", &[host1.id.clone(), target.id.clone()])
        .unwrap();
    let target_cycle = store
        .save_host(&HostInput {
            id: Some(target.id.clone()),
            label: "prod-target".into(),
            address: "127.0.0.1".into(),
            port: sshd3.port,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some(current_user()),
                ssh_key_id: Some(k3.id.clone()),
                identities_only: Some(true),
                strict_host_key_checking: Some(false),
                host_chain_id: Some(cycle_chain.id.clone()),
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
    let cyc_sess = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(target_cycle.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .unwrap();
    let mut cyc_err = String::new();
    let dl_c = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < dl_c {
        let info = sessions.get_session(&cyc_sess.session_id).unwrap();
        if info.state == SessionState::Failed {
            cyc_err = info.error.unwrap_or_default();
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        cyc_err.to_ascii_lowercase().contains("cycle"),
        "expected cycle rejection error, got: {cyc_err}"
    );

    sessions.close_all();
    echo_task.abort();
    drop(sshd1);
    drop(sshd2_new);
    drop(sshd3);
    let _ = fs::remove_dir_all(&base);
}

// =========================================================================
// Test 2: 10 MiB Encrypted Recording Byte-Exact Playback, O(1) Random Seek,
//         asciicast v3 Export (0600), Truncation Detection & Tamper Rejection
// =========================================================================

#[test]
fn m4_encrypted_recording_10mib_byte_exact_random_seek_truncation_and_asciicast_v3_export() {
    // Verify privacy-first defaults (§6.10)
    let defaults = AppSettings::default();
    assert!(!defaults.recording.enabled, "recording MUST default to OFF");
    assert!(
        !defaults.recording.record_input,
        "input capture MUST default to OFF"
    );
    assert!(defaults.recording.encrypt, "encryption MUST default to ON");

    let dir = PathBuf::from(format!("/tmp/fl-m4-rec10m-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let store = Arc::new(
        Store::open(
            &FlipPaths::from_data_dir(dir.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap(),
    );

    let mut rec = SessionRecorder::start(
        Arc::clone(&store),
        &dir,
        "sess-10m",
        "10m-stress",
        120,
        34,
        true,
        false,
    )
    .unwrap();

    // Stream 10 MiB of deterministic ASCII payload (160 x 64 KiB chunks)
    let mut expected_all = Vec::with_capacity(10 * 1024 * 1024);
    for i in 0..160usize {
        let ch = (b'A' + (i % 26) as u8) as char;
        let line = format!("[CHUNK-{i:03}] {}\n", ch.to_string().repeat(65_520));
        expected_all.extend_from_slice(line.as_bytes());
        rec.record_output(line.as_bytes(), false).unwrap();
    }
    let expected_hash = sha256_bytes(&expected_all);
    let meta = rec.finish(Some(0)).unwrap();
    assert_eq!(meta.status, "completed");

    // 0600 file permissions & zero plaintext in .flipcast
    let cast_file = recordings_dir(&dir).join(&meta.file_name);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&cast_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let raw_enc = fs::read(&cast_file).unwrap();
    assert!(
        !raw_enc.windows(11).any(|w| w == b"[CHUNK-050]"),
        "plaintext chunk leaked into encrypted FLIPCAST1 file!"
    );

    // Byte-exact playback verification across all 10 MiB!
    let full = read_session_log_events(&store, &dir, &meta.id, None, None, None).unwrap();
    assert!(!full.incomplete);
    let mut reconstructed = Vec::with_capacity(expected_all.len());
    for ev in &full.events {
        if ev.kind == "o" {
            reconstructed.extend_from_slice(ev.data.as_bytes());
        }
    }
    assert_eq!(reconstructed.len(), expected_all.len());
    assert_eq!(
        sha256_bytes(&reconstructed),
        expected_hash,
        "10 MiB playback output must match recorded plaintext byte-for-byte!"
    );

    // O(1) random seek via encrypted sidecar index!
    let idx = read_session_log_index(&store, &dir, &meta.id).unwrap();
    let mid_kf = idx
        .entries
        .iter()
        .find(|e| e.kind == "keyframe" && e.frame_seq >= 20)
        .expect("expected mid-stream keyframe in 10 MiB index");
    let seek_slice = read_session_log_events(
        &store,
        &dir,
        &meta.id,
        Some(mid_kf.frame_seq),
        Some(mid_kf.file_offset),
        Some(2),
    )
    .unwrap();
    assert_eq!(seek_slice.from_frame_seq, mid_kf.frame_seq);
    assert!(!seek_slice.events.is_empty());

    // Export standard asciicast v3 `.cast` (0600) and validate every single line!
    let export_path = dir.join("out.cast");
    export_asciicast_v3(&store, &dir, &meta.id, &export_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&export_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let cast_text = fs::read_to_string(&export_path).unwrap();
    let mut lines = cast_text.lines();
    let hdr_val: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(hdr_val["version"], 3);
    assert!(
        hdr_val.get("nonce_prefix").is_none(),
        "exported .cast must strip encryption metadata"
    );
    let mut export_reconstructed = Vec::with_capacity(expected_all.len());
    for l in lines {
        let tup: (f64, String, String) = serde_json::from_str(l).unwrap();
        if tup.1 == "o" {
            export_reconstructed.extend_from_slice(tup.2.as_bytes());
        }
    }
    assert_eq!(sha256_bytes(&export_reconstructed), expected_hash);

    // Clean frame-boundary tail truncation (dropping the final is_final=1 frame) -> MUST flag incomplete=true!
    let trunc_len = mid_kf.file_offset;
    let truncated_bytes = &raw_enc[..trunc_len as usize];
    fs::write(&cast_file, truncated_bytes).unwrap();
    let after_trunc = read_session_log_events(&store, &dir, &meta.id, None, None, None).unwrap();
    assert!(
        after_trunc.incomplete,
        "stream truncated cleanly before is_final=1 frame MUST report incomplete=true"
    );

    // Mid-frame corruption -> MUST return Err(FlipError::Crypto)
    let mut bad_bytes = raw_enc.clone();
    bad_bytes[mid_kf.file_offset as usize + 20] ^= 0x5a;
    fs::write(&cast_file, &bad_bytes).unwrap();
    assert!(matches!(
        read_session_log_events(&store, &dir, &meta.id, None, None, None),
        Err(FlipError::Crypto(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

// =========================================================================
// Test 3: UI Reload Attach Recovery + 100 MiB Zero-Loss Output Stress
// =========================================================================

#[tokio::test]
async fn m4_ui_reload_attach_recovery_and_100mib_output_stress() {
    let mgr = SessionManager::new();
    let info = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 120,
            rows: 34,
            ..Default::default()
        })
        .unwrap();

    // 1. UI reload detach -> background output -> atomic re-attach recovery
    let mut h1 = mgr.attach_session(&info.session_id).unwrap();
    mgr.send_input(
        &info.session_id,
        b"printf 'BEFORE_DETACH_%s\\n' 99\n".to_vec(),
    )
    .unwrap();
    let mut buf1 = String::new();
    let dl1 = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < dl1 {
        if let Ok(Some(c)) =
            tokio::time::timeout(Duration::from_millis(150), h1.receiver.recv()).await
        {
            buf1.push_str(&String::from_utf8_lossy(&c.bytes));
            if buf1.contains("BEFORE_DETACH_99") {
                break;
            }
        }
    }
    assert!(buf1.contains("BEFORE_DETACH_99"));

    // Simulate UI reload: detach, produce output while detached, then re-attach!
    mgr.detach_session(&info.session_id).unwrap();
    drop(h1);
    mgr.send_input(
        &info.session_id,
        b"printf 'WHILE_DETACHED_%s\\n' 100\n".to_vec(),
    )
    .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;

    let mut h2 = mgr.attach_session(&info.session_id).unwrap();
    let snap_text = String::from_utf8_lossy(&h2.snapshot.bytes).to_string();
    assert!(
        snap_text.contains("BEFORE_DETACH_99") && snap_text.contains("WHILE_DETACHED_100"),
        "re-attach snapshot missed pre/during-detach output: {snap_text}"
    );
    mgr.send_input(
        &info.session_id,
        b"printf 'AFTER_REATTACH_%s\\n' 101\n".to_vec(),
    )
    .unwrap();
    let mut buf2 = String::new();
    let dl2 = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < dl2 {
        if let Ok(Some(c)) =
            tokio::time::timeout(Duration::from_millis(150), h2.receiver.recv()).await
        {
            buf2.push_str(&String::from_utf8_lossy(&c.bytes));
            if buf2.contains("AFTER_REATTACH_101") {
                break;
            }
        }
    }
    assert!(buf2.contains("AFTER_REATTACH_101"));

    // 2. 100 MiB zero-loss output stress with ack-driven backpressure (§10 M4)
    let t0 = Instant::now();
    let cmd = b"printf '__S100_%s__\\n' GO; dd if=/dev/zero bs=65536 count=1600 2>/dev/null | tr '\\0' 'Q'; printf '\\n__FLIP_100_%s__\\n' OK\n";
    mgr.send_input(&info.session_id, cmd.to_vec()).unwrap();

    let mut total_q = 0usize;
    let mut saw_start = false;
    let mut saw_end = false;
    let mut unacked = 0usize;
    let mut tail = Vec::<u8>::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);

    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(2), h2.receiver.recv()).await {
            Ok(Some(chunk)) => {
                unacked += chunk.bytes.len();
                if unacked >= UI_ACK_CHUNK_BYTES {
                    mgr.ack_output(&info.session_id, unacked).unwrap();
                    unacked = 0;
                }
                let slice: &[u8] = if !saw_start {
                    tail.extend_from_slice(&chunk.bytes);
                    if let Some(pos) = tail
                        .windows(b"__S100_GO__".len())
                        .position(|w| w == b"__S100_GO__")
                    {
                        saw_start = true;
                        let after = tail[pos + b"__S100_GO__".len()..].to_vec();
                        tail.clear();
                        total_q += after.iter().filter(|&&b| b == b'Q').count();
                        if String::from_utf8_lossy(&after).contains("__FLIP_100_OK__") {
                            saw_end = true;
                            break;
                        }
                        continue;
                    }
                    continue;
                } else {
                    &chunk.bytes
                };
                total_q += slice.iter().filter(|&&b| b == b'Q').count();
                if String::from_utf8_lossy(slice).contains("__FLIP_100_OK__") {
                    saw_end = true;
                    break;
                }
            }
            _ => break,
        }
    }
    if unacked > 0 {
        let _ = mgr.ack_output(&info.session_id, unacked);
    }
    let elapsed = t0.elapsed();
    let mib_s = 100.0 / elapsed.as_secs_f64();
    eprintln!(
        "M4 100 MiB stress: received={total_q} bytes in {:.2}s ({:.1} MiB/s)",
        elapsed.as_secs_f64(),
        mib_s
    );

    mgr.close_session(&info.session_id).unwrap();
    assert!(saw_start, "did not observe 100 MiB start marker");
    assert!(saw_end, "did not observe 100 MiB completion marker");
    assert_eq!(
        total_q,
        1600 * 65536,
        "expected exact 100 MiB zero-loss output"
    );
}
