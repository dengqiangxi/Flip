use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use data_encoding::BASE64;
use flip_core::keychain::InMemoryKeychain;
use flip_core::paths::FlipPaths;
use flip_core::session::{MAX_AUTO_RECONNECT_ATTEMPTS, SessionManager, SessionState};
use flip_core::ssh::types::{
    AuthPromptKind, AuthPromptResponse, ConnectionStage, SshConnectRequest,
};
use flip_core::store::Store;
use flip_core::store::entities::{
    HostInput, IdentityInput, KeyStorageMode, ProxyConfig, ProxyType, SshConfigData,
    SshKeyImportInput,
};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Response, Server as _, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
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

struct OpenSshdInstance {
    port: u16,
    host_pub_key: String,
    child: Child,
}

impl OpenSshdInstance {
    fn spawn(
        base_dir: &Path,
        name: &str,
        authorized_keys_content: &str,
        max_auth_tries: Option<u32>,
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
             StrictModes no\n\
             MaxStartups 120:30:200\n\
             LogLevel ERROR\n",
            host_key_path.display(),
            auth_keys_path.display(),
            dir.join("sshd.pid").display(),
        );
        if let Some(mat) = max_auth_tries {
            cfg.push_str(&format!("MaxAuthTries {mat}\n"));
        }
        fs::write(&cfg_path, cfg).unwrap();

        let stderr_file = fs::File::create(dir.join("sshd.log")).unwrap();
        let mut child = Command::new("/usr/sbin/sshd")
            .args(["-D", "-e", "-f", cfg_path.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .expect("failed to spawn /usr/sbin/sshd");

        for _ in 0..50 {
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
        panic!("sshd {name} on port {port} failed to start:\n{log}");
    }
}

impl Drop for OpenSshdInstance {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct TempSshAgent {
    sock_path: PathBuf,
    pid: u32,
}

impl TempSshAgent {
    fn start(base_dir: &Path) -> Self {
        let sock_path = base_dir.join("agent.sock");
        let out = run_cmd(
            "/usr/bin/ssh-agent",
            &["-s", "-a", sock_path.to_str().unwrap()],
        );
        let pid = out
            .lines()
            .find_map(|l| l.strip_prefix("SSH_AGENT_PID="))
            .and_then(|rest| rest.split(';').next())
            .and_then(|s| s.parse::<u32>().ok())
            .expect("parse SSH_AGENT_PID");
        Self { sock_path, pid }
    }

    fn add_key(&self, key_path: &Path) {
        let out = Command::new("/usr/bin/ssh-add")
            .env("SSH_AUTH_SOCK", &self.sock_path)
            .arg(key_path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "ssh-add failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for TempSshAgent {
    fn drop(&mut self) {
        let _ = Command::new("/bin/kill").arg(self.pid.to_string()).output();
        let _ = fs::remove_file(&self.sock_path);
    }
}

#[derive(Clone)]
struct MockAuthServer {
    kbd_mode: MockKbdMode,
}

#[derive(Clone, Copy)]
enum MockKbdMode {
    TwoFactor,
    SinglePasswordPrompt,
}

struct MockAuthHandler {
    kbd_mode: MockKbdMode,
    kbd_stage: u8,
}

impl server::Server for MockAuthServer {
    type Handler = MockAuthHandler;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self::Handler {
        MockAuthHandler {
            kbd_mode: self.kbd_mode,
            kbd_stage: 0,
        }
    }
}

impl server::Handler for MockAuthHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        let mut methods = MethodSet::empty();
        methods.push(MethodKind::KeyboardInteractive);
        methods.push(MethodKind::Password);
        Ok(Auth::Reject {
            proceed_with_methods: Some(methods),
            partial_success: false,
        })
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "tester" && password == "s3cr3t!" {
            Ok(Auth::Accept)
        } else {
            let mut methods = MethodSet::empty();
            methods.push(MethodKind::Password);
            methods.push(MethodKind::KeyboardInteractive);
            Ok(Auth::Reject {
                proceed_with_methods: Some(methods),
                partial_success: false,
            })
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        if user != "tester" {
            return Ok(Auth::reject());
        }
        match (self.kbd_mode, self.kbd_stage, response) {
            (MockKbdMode::SinglePasswordPrompt, 0, None) => {
                self.kbd_stage = 1;
                Ok(Auth::Partial {
                    name: "Password Auth".into(),
                    instructions: "".into(),
                    prompts: vec![("Password: ".into(), false)].into(),
                })
            }
            (MockKbdMode::SinglePasswordPrompt, 1, Some(mut resp)) => {
                let pw = resp
                    .next()
                    .map(|b| String::from_utf8_lossy(&b).to_string())
                    .unwrap_or_default();
                if pw == "s3cr3t!" {
                    Ok(Auth::Accept)
                } else {
                    self.kbd_stage = 0;
                    Ok(Auth::reject())
                }
            }
            (MockKbdMode::TwoFactor, 0, None) => {
                self.kbd_stage = 1;
                Ok(Auth::Partial {
                    name: "Flip 2FA".into(),
                    instructions: "Enter password + OTP".into(),
                    prompts: vec![("Password: ".into(), false), ("OTP Code: ".into(), true)].into(),
                })
            }
            (MockKbdMode::TwoFactor, 1, Some(mut resp)) => {
                let first = resp
                    .next()
                    .map(|b| String::from_utf8_lossy(&b).to_string())
                    .unwrap_or_default();
                let second = resp
                    .next()
                    .map(|b| String::from_utf8_lossy(&b).to_string())
                    .unwrap_or_default();
                if first == "s3cr3t!" && second == "654321" {
                    Ok(Auth::Accept)
                } else {
                    self.kbd_stage = 0;
                    Ok(Auth::reject())
                }
            }
            _ => Ok(Auth::reject()),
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
        let _ = session.data(channel, b"MOCK_SHELL_READY\r\n".to_vec());
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let mut reply = b"ECHO:".to_vec();
        reply.extend_from_slice(data);
        let _ = session.data(channel, reply);
        Ok(())
    }
}

async fn start_mock_auth_server(host_key_path: &Path, mode: MockKbdMode) -> u16 {
    let key = russh::keys::load_secret_key(host_key_path, None).unwrap();
    let config = Arc::new(server::Config {
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![key],
        ..Default::default()
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut srv = MockAuthServer { kbd_mode: mode };
        let _ = srv.run_on_socket(config, &listener).await;
    });
    port
}

async fn start_test_http_proxy(expected_auth: Option<(String, String)>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let auth = expected_auth.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut first = String::new();
                if reader.read_line(&mut first).await.is_err() {
                    return;
                }
                let target = first.split_whitespace().nth(1).unwrap_or("").to_string();
                let mut auth_ok = auth.is_none();
                let expected_hdr = auth.map(|(u, p)| {
                    format!("Basic {}", BASE64.encode(format!("{u}:{p}").as_bytes()))
                });
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.is_err()
                        || line == "\r\n"
                        || line.is_empty()
                    {
                        break;
                    }
                    if let Some(ref exp) = expected_hdr
                        && line
                            .to_ascii_lowercase()
                            .starts_with("proxy-authorization:")
                        && line.contains(exp)
                    {
                        auth_ok = true;
                    }
                }
                let mut client = reader.into_inner();
                if !auth_ok {
                    let _ = client
                        .write_all(b"HTTP/1.1 407 Proxy Auth Required\r\n\r\n")
                        .await;
                    return;
                }
                if let Ok(mut upstream) = TcpStream::connect(&target).await {
                    let _ = client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });
    port
}

async fn start_test_socks5_proxy(expected_auth: (String, String)) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let (exp_u, exp_p) = expected_auth.clone();
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                let _ = client.write_all(&[0x05, 0x02]).await;
                let mut ulen = [0u8; 2];
                if client.read_exact(&mut ulen).await.is_err() {
                    return;
                }
                let mut u = vec![0u8; ulen[1] as usize];
                let _ = client.read_exact(&mut u).await;
                let mut plen = [0u8; 1];
                let _ = client.read_exact(&mut plen).await;
                let mut p = vec![0u8; plen[0] as usize];
                let _ = client.read_exact(&mut p).await;
                if u != exp_u.as_bytes() || p != exp_p.as_bytes() {
                    let _ = client.write_all(&[0x01, 0x01]).await;
                    return;
                }
                let _ = client.write_all(&[0x01, 0x00]).await;
                let mut req = [0u8; 4];
                if client.read_exact(&mut req).await.is_err() {
                    return;
                }
                let host = match req[3] {
                    0x03 => {
                        let mut l = [0u8; 1];
                        let _ = client.read_exact(&mut l).await;
                        let mut dom = vec![0u8; l[0] as usize];
                        let _ = client.read_exact(&mut dom).await;
                        String::from_utf8_lossy(&dom).to_string()
                    }
                    _ => return,
                };
                let mut pb = [0u8; 2];
                let _ = client.read_exact(&mut pb).await;
                let pnum = u16::from_be_bytes(pb);
                if let Ok(mut up) = TcpStream::connect((host.as_str(), pnum)).await {
                    let _ = client
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
                }
            });
        }
    });
    port
}

async fn wait_for_session_state(
    mgr: &SessionManager,
    session_id: &str,
    target_states: &[SessionState],
    timeout_secs: u64,
) -> SessionState {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while Instant::now() < deadline {
        if let Ok(info) = mgr.get_session(session_id)
            && target_states.contains(&info.state)
        {
            return info.state;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    mgr.get_session(session_id)
        .map(|i| i.state)
        .unwrap_or(SessionState::Closed)
}

#[cfg(unix)]
fn open_fd_count() -> usize {
    fs::read_dir("/dev/fd").map(|rd| rd.count()).unwrap_or(0)
}

#[tokio::test]
async fn m2_full_openssh_and_mock_auth_known_hosts_proxy_reconnect_and_100x_stress() {
    let user = std::env::var("USER").unwrap_or_else(|_| "root".into());
    let base_dir = PathBuf::from(format!("/tmp/fl-m2-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    // Generate keys: primary unencrypted, passphrase-encrypted, and 5 decoy keys for MaxAuthTries=3 test
    let key_main = base_dir.join("id_main");
    let key_enc = base_dir.join("id_enc");
    let mock_host_key = base_dir.join("mock_host_ed25519");
    run_cmd(
        "/usr/bin/ssh-keygen",
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            key_main.to_str().unwrap(),
        ],
    );
    run_cmd(
        "/usr/bin/ssh-keygen",
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "keypass123",
            "-f",
            key_enc.to_str().unwrap(),
        ],
    );
    run_cmd(
        "/usr/bin/ssh-keygen",
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            mock_host_key.to_str().unwrap(),
        ],
    );

    let mut decoys = Vec::new();
    for i in 0..5 {
        let p = base_dir.join(format!("decoy_{i}"));
        run_cmd(
            "/usr/bin/ssh-keygen",
            &["-q", "-t", "ed25519", "-N", "", "-f", p.to_str().unwrap()],
        );
        decoys.push(p);
    }

    let auth_keys = format!(
        "{}{}",
        fs::read_to_string(key_main.with_extension("pub")).unwrap(),
        fs::read_to_string(key_enc.with_extension("pub")).unwrap()
    );

    // Spawn two real OpenSSH 10.5p1 servers (different host keys!) + temp ssh-agent
    let sshd1 = OpenSshdInstance::spawn(&base_dir, "sshd1", &auth_keys, Some(3));
    let sshd2 = OpenSshdInstance::spawn(&base_dir, "sshd2", &auth_keys, Some(3));
    let agent = TempSshAgent::start(&base_dir);
    for d in &decoys {
        agent.add_key(d);
    }
    agent.add_key(&key_main);

    let mock_2fa_port = start_mock_auth_server(&mock_host_key, MockKbdMode::TwoFactor).await;
    let mock_pw_port =
        start_mock_auth_server(&mock_host_key, MockKbdMode::SinglePasswordPrompt).await;
    let http_proxy_port = start_test_http_proxy(Some(("pxu".into(), "pxp".into()))).await;
    let socks5_proxy_port = start_test_socks5_proxy(("su".into(), "sp".into())).await;

    let paths = FlipPaths::from_data_dir(base_dir.join("flip_data"));
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let mgr = Arc::new(SessionManager::new());
    mgr.set_reconnect_base_delay_ms(25); // Fast deterministic backoff for test

    let sys_kh = base_dir.join("system_known_hosts");
    fs::write(&sys_kh, "").unwrap();

    // Register key_main (file_ref) and key_enc (embedded, no saved passphrase yet)
    let rec_main = store
        .import_ssh_key(&SshKeyImportInput {
            label: "main-key".into(),
            storage_mode: KeyStorageMode::FileRef,
            private_key_path: Some(key_main.display().to_string()),
            private_key_pem: None,
            passphrase: None,
        })
        .unwrap();
    let rec_enc = store
        .import_ssh_key(&SshKeyImportInput {
            label: "enc-key".into(),
            storage_mode: KeyStorageMode::Embedded,
            private_key_path: Some(key_enc.display().to_string()),
            private_key_pem: None,
            passphrase: None,
        })
        .unwrap();

    // =========================================================================
    // 1. Real OpenSSH: First-connect Fingerprint accept -> persists -> 2nd silent match
    //    + encrypted key interactive passphrase prompt + PQC KEX verification!
    // =========================================================================
    let mut prompts_rx = mgr.subscribe_prompts();
    let mgr_p1 = Arc::clone(&mgr);
    let responder1 = tokio::spawn(async move {
        let mut saw_fp = false;
        let mut saw_pass = false;
        while let Ok(req) = prompts_rx.recv().await {
            match req.kind {
                AuthPromptKind::Fingerprint { .. } => {
                    saw_fp = true;
                    mgr_p1
                        .respond_auth_prompt(
                            &req.request_id,
                            AuthPromptResponse::HostKeyDecision {
                                accept: true,
                                replace_existing: false,
                            },
                        )
                        .unwrap();
                }
                AuthPromptKind::RequestPassphrase { .. } => {
                    saw_pass = true;
                    mgr_p1
                        .respond_auth_prompt(
                            &req.request_id,
                            AuthPromptResponse::Passphrase {
                                passphrase: "keypass123".into(),
                                save: true,
                            },
                        )
                        .unwrap();
                }
                _ => {}
            }
            if saw_fp && saw_pass {
                break;
            }
        }
        (saw_fp, saw_pass)
    });

    let s1 = mgr
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                address: Some("127.0.0.1".into()),
                port: Some(sshd1.port),
                username: Some(user.clone()),
                ssh_key_id: Some(rec_enc.id.clone()),
                identities_only: Some(true),
                host_key_alias: Some("m2-primary.local".into()),
                system_known_hosts_override: Some(sys_kh.display().to_string()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .unwrap();

    let st1 = wait_for_session_state(
        &mgr,
        &s1.session_id,
        &[SessionState::Running, SessionState::Failed],
        10,
    )
    .await;
    assert_eq!(
        st1,
        SessionState::Running,
        "encrypted key + first-connect fingerprint failed: {:?}",
        mgr.get_session(&s1.session_id)
    );
    let (saw_fp, saw_pass) = responder1.await.unwrap();
    assert!(
        saw_fp && saw_pass,
        "expected both Fingerprint and RequestPassphrase prompts"
    );
    let info1 = mgr.get_session(&s1.session_id).unwrap();
    assert!(
        info1
            .negotiated_kex
            .as_deref()
            .unwrap_or("")
            .contains("mlkem"),
        "expected PQC KEX with OpenSSH 10.5p1, got {:?}",
        info1.negotiated_kex
    );

    // Send a real command over the interactive SSH shell and verify output
    let mut attach1 = mgr.attach_session(&s1.session_id).unwrap();
    mgr.send_input(&s1.session_id, b"printf 'SSH_M2_%s\\n' OK\n".to_vec())
        .unwrap();
    let mut acc = String::from_utf8_lossy(&attach1.snapshot.bytes).to_string();
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl && !acc.contains("SSH_M2_OK") {
        if let Ok(Some(c)) =
            tokio::time::timeout(Duration::from_millis(200), attach1.receiver.recv()).await
        {
            acc.push_str(&String::from_utf8_lossy(&c.bytes));
        }
    }
    assert!(
        acc.contains("SSH_M2_OK"),
        "SSH shell did not echo command output: {acc}"
    );
    mgr.close_session(&s1.session_id).unwrap();

    // 1b. Second connect with SAME alias -> ZERO prompts (known_hosts silent match + saved passphrase!)
    let s1b = mgr
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                address: Some("127.0.0.1".into()),
                port: Some(sshd1.port),
                username: Some(user.clone()),
                ssh_key_id: Some(rec_enc.id.clone()),
                identities_only: Some(true),
                host_key_alias: Some("m2-primary.local".into()),
                system_known_hosts_override: Some(sys_kh.display().to_string()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        wait_for_session_state(
            &mgr,
            &s1b.session_id,
            &[SessionState::Running, SessionState::Failed],
            8
        )
        .await,
        SessionState::Running
    );
    mgr.close_session(&s1b.session_id).unwrap();

    // =========================================================================
    // 2. Host Key Changed -> default Reject (HostKeyMismatch, 0 auto-reconnect!) -> Explicit Replace succeeds
    // =========================================================================
    let mut prompts_rx2 = mgr.subscribe_prompts();
    let mgr_p2 = Arc::clone(&mgr);
    let r2 = tokio::spawn(async move {
        if let Ok(req) = prompts_rx2.recv().await {
            assert!(matches!(
                req.kind,
                AuthPromptKind::FingerprintChanged { .. }
            ));
            mgr_p2
                .respond_auth_prompt(
                    &req.request_id,
                    AuthPromptResponse::HostKeyDecision {
                        accept: false,
                        replace_existing: false,
                    },
                )
                .unwrap();
        }
    });
    // Point SAME alias "m2-primary.local" (same logical port = sshd1.port? No, alias+port! Use sshd2 with alias m2-changed)
    store
        .upsert_app_known_host(
            &format!("[m2-changed.local]:{}", sshd2.port),
            "",
            "ssh-ed25519",
            &sshd1.host_pub_key, // Deliberately wrong host key for sshd2!
            "app",
            true,
        )
        .unwrap();

    let s2 = mgr
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                address: Some("127.0.0.1".into()),
                port: Some(sshd2.port),
                username: Some(user.clone()),
                ssh_key_id: Some(rec_main.id.clone()),
                host_key_alias: Some("m2-changed.local".into()),
                auto_reconnect: Some(true), // MUST NOT auto-reconnect on HostKeyMismatch!
                system_known_hosts_override: Some(sys_kh.display().to_string()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        wait_for_session_state(&mgr, &s2.session_id, &[SessionState::Failed], 8).await,
        SessionState::Failed
    );
    r2.await.unwrap();
    let info2 = mgr.get_session(&s2.session_id).unwrap();
    assert_eq!(
        info2.error_payload.as_ref().unwrap().code,
        "HOST_KEY_MISMATCH"
    );
    assert_eq!(
        info2.reconnect_attempt, 0,
        "HostKeyMismatch MUST NOT auto-reconnect!"
    );
    mgr.close_session(&s2.session_id).unwrap();

    // Now accept with explicit replace_existing=true -> succeeds!
    let mut prompts_rx2b = mgr.subscribe_prompts();
    let mgr_p2b = Arc::clone(&mgr);
    let r2b = tokio::spawn(async move {
        if let Ok(req) = prompts_rx2b.recv().await {
            assert!(matches!(
                req.kind,
                AuthPromptKind::FingerprintChanged { .. }
            ));
            mgr_p2b
                .respond_auth_prompt(
                    &req.request_id,
                    AuthPromptResponse::HostKeyDecision {
                        accept: true,
                        replace_existing: true,
                    },
                )
                .unwrap();
        }
    });
    let s2b = mgr
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                address: Some("127.0.0.1".into()),
                port: Some(sshd2.port),
                username: Some(user.clone()),
                ssh_key_id: Some(rec_main.id.clone()),
                host_key_alias: Some("m2-changed.local".into()),
                system_known_hosts_override: Some(sys_kh.display().to_string()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        wait_for_session_state(
            &mgr,
            &s2b.session_id,
            &[SessionState::Running, SessionState::Failed],
            8
        )
        .await,
        SessionState::Running
    );
    r2b.await.unwrap();
    mgr.close_session(&s2b.session_id).unwrap();

    // 2c. `@revoked` in system known_hosts hard-rejects EVEN WHEN app has trusted entry (0 auto-reconnect!)
    fs::write(
        &sys_kh,
        format!(
            "@revoked [m2-changed.local]:{} {}\n",
            sshd2.port, sshd2.host_pub_key
        ),
    )
    .unwrap();
    let s2c = mgr
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                address: Some("127.0.0.1".into()),
                port: Some(sshd2.port),
                username: Some(user.clone()),
                ssh_key_id: Some(rec_main.id.clone()),
                host_key_alias: Some("m2-changed.local".into()),
                auto_reconnect: Some(true),
                system_known_hosts_override: Some(sys_kh.display().to_string()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        wait_for_session_state(&mgr, &s2c.session_id, &[SessionState::Failed], 8).await,
        SessionState::Failed
    );
    let info2c = mgr.get_session(&s2c.session_id).unwrap();
    assert_eq!(
        info2c.error_payload.as_ref().unwrap().code,
        "HOST_KEY_REVOKED"
    );
    assert_eq!(
        info2c.reconnect_attempt, 0,
        "HostKeyRevoked MUST NOT auto-reconnect!"
    );
    mgr.close_session(&s2c.session_id).unwrap();

    // =========================================================================
    // 3. System read-only known_hosts + ssh-agent with IdentitiesOnly vs MaxAuthTries=3
    //    (Agent holds 5 decoys + 1 valid key -> IdentitiesOnly filters straight to valid key!)
    // =========================================================================
    fs::write(
        &sys_kh,
        format!("[m2-agent.local]:{} {}\n", sshd1.port, sshd1.host_pub_key),
    )
    .unwrap();
    let s3 = mgr
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                address: Some("127.0.0.1".into()),
                port: Some(sshd1.port),
                username: Some(user.clone()),
                ssh_key_id: Some(rec_main.id.clone()),
                identities_only: Some(true),
                host_key_alias: Some("m2-agent.local".into()),
                system_known_hosts_override: Some(sys_kh.display().to_string()),
                agent_sock_override: Some(agent.sock_path.display().to_string()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        wait_for_session_state(
            &mgr,
            &s3.session_id,
            &[SessionState::Running, SessionState::Failed],
            8
        )
        .await,
        SessionState::Running
    );
    mgr.close_session(&s3.session_id).unwrap();

    // =========================================================================
    // 4. Password (stored Identity) + Keyboard-Interactive (single auto-answer & 2-prompt 2FA)
    // =========================================================================
    let ident_pw = store
        .save_identity(&IdentityInput {
            id: None,
            label: "tester-pw".into(),
            username: "tester".into(),
            password: Some("s3cr3t!".into()),
            clear_password: false,
            ssh_key_id: None,
        })
        .unwrap();
    let host_pw = store
        .save_host(&HostInput {
            id: None,
            label: "mock-pw".into(),
            address: "127.0.0.1".into(),
            port: mock_pw_port,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                identity_id: Some(ident_pw.id.clone()),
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

    // 4a. Single-prompt kbd-int auto-answered with stored Identity password (0 UI prompts!)
    let s4a = mgr
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host_pw.id.clone()),
                system_known_hosts_override: Some(sys_kh.display().to_string()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        wait_for_session_state(
            &mgr,
            &s4a.session_id,
            &[SessionState::Running, SessionState::Failed],
            8
        )
        .await,
        SessionState::Running
    );
    mgr.close_session(&s4a.session_id).unwrap();

    // 4b. 2-prompt Keyboard-Interactive (Password + OTP 2FA) via AuthPromptKind::KeyboardInteractive
    let mut prompts_rx4b = mgr.subscribe_prompts();
    let mgr_p4b = Arc::clone(&mgr);
    let r4b = tokio::spawn(async move {
        while let Ok(req) = prompts_rx4b.recv().await {
            if let AuthPromptKind::KeyboardInteractive { prompts, .. } = req.kind {
                assert_eq!(prompts.len(), 2);
                mgr_p4b
                    .respond_auth_prompt(
                        &req.request_id,
                        AuthPromptResponse::KeyboardInteractive {
                            responses: vec!["s3cr3t!".into(), "654321".into()],
                        },
                    )
                    .unwrap();
                break;
            }
        }
    });
    let s4b = mgr
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                address: Some("127.0.0.1".into()),
                port: Some(mock_2fa_port),
                username: Some("tester".into()),
                strict_host_key_checking: Some(false),
                system_known_hosts_override: Some(sys_kh.display().to_string()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        wait_for_session_state(
            &mgr,
            &s4b.session_id,
            &[SessionState::Running, SessionState::Failed],
            8
        )
        .await,
        SessionState::Running
    );
    r4b.await.unwrap();
    mgr.close_session(&s4b.session_id).unwrap();

    // 4c. Wrong stored password -> multi-method AuthInteractive fallback -> choose password -> succeed!
    let mut prompts_rx4c = mgr.subscribe_prompts();
    let mgr_p4c = Arc::clone(&mgr);
    let r4c = tokio::spawn(async move {
        while let Ok(req) = prompts_rx4c.recv().await {
            match req.kind {
                AuthPromptKind::KeyboardInteractive { .. } => {
                    // Fail kbd-int first so we exercise method fallback!
                    mgr_p4c
                        .respond_auth_prompt(
                            &req.request_id,
                            AuthPromptResponse::KeyboardInteractive {
                                responses: vec!["wrong".into(), "000000".into()],
                            },
                        )
                        .unwrap();
                }
                AuthPromptKind::AuthInteractive { methods, .. } => {
                    assert!(methods.iter().any(|m| m == "password"));
                    mgr_p4c
                        .respond_auth_prompt(
                            &req.request_id,
                            AuthPromptResponse::AuthMethodSelected {
                                method: "password".into(),
                            },
                        )
                        .unwrap();
                }
                AuthPromptKind::Password { .. } => {
                    mgr_p4c
                        .respond_auth_prompt(
                            &req.request_id,
                            AuthPromptResponse::Password {
                                password: "s3cr3t!".into(),
                            },
                        )
                        .unwrap();
                    break;
                }
                _ => {}
            }
        }
    });
    let s4c = mgr
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                address: Some("127.0.0.1".into()),
                port: Some(mock_2fa_port),
                username: Some("tester".into()),
                password: Some("WRONG_INITIAL".into()),
                strict_host_key_checking: Some(false),
                system_known_hosts_override: Some(sys_kh.display().to_string()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        wait_for_session_state(
            &mgr,
            &s4c.session_id,
            &[SessionState::Running, SessionState::Failed],
            8
        )
        .await,
        SessionState::Running
    );
    r4c.await.unwrap();
    mgr.close_session(&s4c.session_id).unwrap();

    // =========================================================================
    // 5. HTTP CONNECT + SOCKS5 Pre-tunnel Proxy to real OpenSSH sshd
    // =========================================================================
    for (name, proxy, pw) in [
        (
            "http",
            ProxyConfig {
                proxy_type: ProxyType::Http,
                host: "127.0.0.1".into(),
                port: http_proxy_port,
                username: Some("pxu".into()),
            },
            "pxp",
        ),
        (
            "socks5",
            ProxyConfig {
                proxy_type: ProxyType::Socks5,
                host: "127.0.0.1".into(),
                port: socks5_proxy_port,
                username: Some("su".into()),
            },
            "sp",
        ),
    ] {
        let sp = mgr
            .create_ssh_session(
                Arc::clone(&store),
                SshConnectRequest {
                    address: Some("127.0.0.1".into()),
                    port: Some(sshd1.port),
                    username: Some(user.clone()),
                    ssh_key_id: Some(rec_main.id.clone()),
                    host_key_alias: Some("m2-primary.local".into()),
                    proxy: Some(proxy),
                    proxy_password: Some(pw.into()),
                    system_known_hosts_override: Some(sys_kh.display().to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            wait_for_session_state(
                &mgr,
                &sp.session_id,
                &[SessionState::Running, SessionState::Failed],
                8
            )
            .await,
            SessionState::Running,
            "{name} proxy SSH connect failed: {:?}",
            mgr.get_session(&sp.session_id)
        );
        mgr.close_session(&sp.session_id).unwrap();
    }

    // =========================================================================
    // 6. Auto-Reconnect Policy: Network error retries 5x -> Failed; Auth failure retries 0x
    // =========================================================================
    let dead_port = pick_free_port();
    let s_net = mgr
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                address: Some("127.0.0.1".into()),
                port: Some(dead_port),
                username: Some("nobody".into()),
                auto_reconnect: Some(true),
                system_known_hosts_override: Some(sys_kh.display().to_string()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        wait_for_session_state(&mgr, &s_net.session_id, &[SessionState::Failed], 10).await,
        SessionState::Failed
    );
    let net_info = mgr.get_session(&s_net.session_id).unwrap();
    assert_eq!(net_info.reconnect_attempt, MAX_AUTO_RECONNECT_ATTEMPTS);
    assert_eq!(
        net_info.error_payload.as_ref().unwrap().code,
        "NETWORK_ERROR"
    );
    assert!(net_info.error_payload.as_ref().unwrap().retryable);
    let net_logs = mgr.get_connection_logs(&s_net.session_id).unwrap();
    assert!(
        net_logs
            .iter()
            .any(|l| l.stage == ConnectionStage::Reconnecting),
        "expected Reconnecting log entries"
    );
    mgr.close_session(&s_net.session_id).unwrap();

    // 6b. Auth failure with auto_reconnect=true MUST retry 0 times (never auto-reconnect on auth error!)
    let mut prompts_rx6b = mgr.subscribe_prompts();
    let mgr_p6b = Arc::clone(&mgr);
    let r6b = tokio::spawn(async move {
        if let Ok(req) = prompts_rx6b.recv().await {
            mgr_p6b
                .respond_auth_prompt(&req.request_id, AuthPromptResponse::Cancel)
                .unwrap();
        }
    });
    let s_auth_fail = mgr
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                address: Some("127.0.0.1".into()),
                port: Some(mock_pw_port),
                username: Some("tester".into()),
                password: Some("BAD_PW".into()),
                strict_host_key_checking: Some(false),
                auto_reconnect: Some(true),
                system_known_hosts_override: Some(sys_kh.display().to_string()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        wait_for_session_state(&mgr, &s_auth_fail.session_id, &[SessionState::Failed], 8).await,
        SessionState::Failed
    );
    let _ = r6b.await;
    assert_eq!(
        mgr.get_session(&s_auth_fail.session_id)
            .unwrap()
            .reconnect_attempt,
        0,
        "Auth failure MUST NOT trigger auto-reconnect"
    );
    mgr.close_session(&s_auth_fail.session_id).unwrap();

    // 6c. Manual reconnect_ssh_session recovers cleanly after remote shell exits
    let s_rec = mgr
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                address: Some("127.0.0.1".into()),
                port: Some(sshd1.port),
                username: Some(user.clone()),
                ssh_key_id: Some(rec_main.id.clone()),
                identities_only: Some(true),
                host_key_alias: Some("m2-primary.local".into()),
                system_known_hosts_override: Some(sys_kh.display().to_string()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        wait_for_session_state(&mgr, &s_rec.session_id, &[SessionState::Running], 8).await,
        SessionState::Running
    );
    mgr.send_input(&s_rec.session_id, b"exit\n".to_vec())
        .unwrap();
    assert_eq!(
        wait_for_session_state(&mgr, &s_rec.session_id, &[SessionState::Exited], 8).await,
        SessionState::Exited
    );
    mgr.reconnect_ssh_session(Arc::clone(&store), &s_rec.session_id)
        .unwrap();
    assert_eq!(
        wait_for_session_state(&mgr, &s_rec.session_id, &[SessionState::Running], 8).await,
        SessionState::Running
    );
    mgr.close_session(&s_rec.session_id).unwrap();

    // =========================================================================
    // 7. 100 Consecutive Connect / Disconnect Stress Test (zero session & FD leak!)
    // =========================================================================
    // Warm up FD baseline
    #[cfg(unix)]
    let fd_before = open_fd_count();

    let t_stress = Instant::now();
    for i in 0..100 {
        let s = mgr
            .create_ssh_session(
                Arc::clone(&store),
                SshConnectRequest {
                    address: Some("127.0.0.1".into()),
                    port: Some(sshd1.port),
                    username: Some(user.clone()),
                    ssh_key_id: Some(rec_main.id.clone()),
                    identities_only: Some(true),
                    host_key_alias: Some("m2-primary.local".into()),
                    system_known_hosts_override: Some(sys_kh.display().to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        let st = wait_for_session_state(
            &mgr,
            &s.session_id,
            &[SessionState::Running, SessionState::Failed],
            8,
        )
        .await;
        assert_eq!(
            st,
            SessionState::Running,
            "stress iteration {i} failed: {:?}",
            mgr.get_session(&s.session_id)
        );
        mgr.close_session(&s.session_id).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        mgr.list_sessions().len(),
        0,
        "leaked sessions after 100x connect/disconnect!"
    );

    #[cfg(unix)]
    {
        let fd_after = open_fd_count();
        let fd_delta = fd_after.saturating_sub(fd_before);
        eprintln!(
            "100x OpenSSH connect/disconnect completed in {:.2}s (FD before={fd_before}, after={fd_after}, delta={fd_delta})",
            t_stress.elapsed().as_secs_f64()
        );
        assert!(
            fd_delta <= 8,
            "FD leak detected after 100x connect/disconnect: before={fd_before}, after={fd_after}"
        );
    }

    let _ = fs::remove_dir_all(&base_dir);
}

#[tokio::test]
async fn plan2_transport_pool_reuse_survives_first_tab_close_and_isolates_private_mode() {
    let base_dir = PathBuf::from(format!("/tmp/fl-p2-pool-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    let key_path = base_dir.join("id_ed25519");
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
    let pub_key = fs::read_to_string(base_dir.join("id_ed25519.pub")).unwrap();
    let sshd = OpenSshdInstance::spawn(&base_dir, "sshd", &pub_key, None);
    let user = std::env::var("USER")
        .unwrap_or_else(|_| run_cmd("/usr/bin/id", &["-un"]).trim().to_string());
    let sys_kh = base_dir.join("sys_known_hosts");
    fs::write(&sys_kh, "").unwrap();

    let paths = FlipPaths::from_data_dir(base_dir.join("data"));
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let key_rec = store
        .import_ssh_key(&SshKeyImportInput {
            label: "pool-key".into(),
            storage_mode: KeyStorageMode::FileRef,
            private_key_path: Some(key_path.to_string_lossy().into_owned()),
            private_key_pem: None,
            passphrase: None,
        })
        .unwrap();
    let host = store
        .save_host(&HostInput {
            label: "pool-host".into(),
            address: "127.0.0.1".into(),
            port: sshd.port,
            ssh_config: SshConfigData {
                username: Some(user.clone()),
                ssh_key_id: Some(key_rec.id.clone()),
                identities_only: Some(true),
                strict_host_key_checking: Some(false),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();

    let pool = Arc::new(flip_core::ssh::pool::SshTransportPool::new());
    let sessions = Arc::new(SessionManager::new());
    sessions.set_transport_pool(Arc::clone(&pool));
    let sftp = Arc::new(flip_core::sftp::SftpManager::new());
    sftp.set_transport_pool(Arc::clone(&pool));

    // Auto-accept TOFU host key prompts
    let mut prx = sessions.subscribe_prompts();
    let sessions_p = Arc::clone(&sessions);
    tokio::spawn(async move {
        while let Ok(req) = prx.recv().await {
            let resp = match req.kind {
                AuthPromptKind::Fingerprint { .. } => AuthPromptResponse::HostKeyDecision {
                    accept: true,
                    replace_existing: false,
                },
                _ => AuthPromptResponse::Cancel,
            };
            let _ = sessions_p.respond_auth_prompt(&req.request_id, resp);
        }
    });

    let mk_req = |private_mode: bool| SshConnectRequest {
        host_id: Some(host.id.clone()),
        system_known_hosts_override: Some(sys_kh.display().to_string()),
        enable_shell_integration: false,
        private_mode,
        ..Default::default()
    };

    // 1. Open T1 & T2 -> MUST multiplex onto 1 shared SSH transport (2 leases)
    let t1 = sessions
        .create_ssh_session(Arc::clone(&store), mk_req(false))
        .unwrap();
    assert_eq!(
        wait_for_session_state(&sessions, &t1.session_id, &[SessionState::Running], 8).await,
        SessionState::Running
    );
    let h1 = sessions.get_ssh_handle(&t1.session_id).expect("h1");

    let t2 = sessions
        .create_ssh_session(Arc::clone(&store), mk_req(false))
        .unwrap();
    assert_eq!(
        wait_for_session_state(&sessions, &t2.session_id, &[SessionState::Running], 8).await,
        SessionState::Running
    );
    let h2 = sessions.get_ssh_handle(&t2.session_id).expect("h2");
    assert!(
        Arc::ptr_eq(&h1, &h2),
        "second session to same host MUST reuse pooled SSH transport"
    );
    assert_eq!(pool.pooled_transport_count(), 1);
    assert_eq!(pool.active_lease_count(), 2);

    // 2. Open SFTP S1 -> acquires 3rd lease on the same pooled transport
    let s1 = sftp
        .open_sftp_session(
            Arc::clone(&store),
            mk_req(false),
            Some(Arc::clone(&h1)),
            sessions.make_prompt_requester("sftp-pool-1".into()),
        )
        .await
        .unwrap();
    assert_eq!(pool.pooled_transport_count(), 1);
    assert_eq!(pool.active_lease_count(), 3);

    // Reconnecting one healthy channel must not disconnect siblings on the transport.
    sessions
        .reconnect_ssh_session_with_options(Arc::clone(&store), &t1.session_id, true)
        .unwrap();
    assert_eq!(
        wait_for_session_state(&sessions, &t1.session_id, &[SessionState::Running], 8).await,
        SessionState::Running
    );
    assert!(!h2.is_closed());
    sftp.list_remote_dir(&s1.sftp_id, base_dir.to_str().unwrap())
        .await
        .unwrap();

    // 3. Close T1 -> T2 and S1 MUST remain alive and fully functional!
    sessions.close_session(&t1.session_id).unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(pool.pooled_transport_count(), 1);
    assert_eq!(pool.active_lease_count(), 2);

    // Verify S1 still works after T1 closed
    let (_, entries) = sftp
        .list_remote_dir(&s1.sftp_id, base_dir.to_str().unwrap())
        .await
        .expect("SFTP MUST stay alive after closing first terminal tab");
    assert!(!entries.is_empty());

    // Verify T2 still accepts input and outputs marker
    sessions
        .send_input(&t2.session_id, b"echo POOL_SURVIVED_MARKER\n".to_vec())
        .unwrap();
    let mut seen_marker = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok((buf, _, _)) = sessions.read_output_since(&t2.session_id, 0)
            && String::from_utf8_lossy(&buf).contains("POOL_SURVIVED_MARKER")
        {
            seen_marker = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(seen_marker, "T2 MUST remain alive after closing T1");

    // 4. Open T3 with private_mode=true -> MUST NOT reuse shared transport or register into pool!
    let t3 = sessions
        .create_ssh_session(Arc::clone(&store), mk_req(true))
        .unwrap();
    assert_eq!(
        wait_for_session_state(&sessions, &t3.session_id, &[SessionState::Running], 8).await,
        SessionState::Running
    );
    let h3 = sessions.get_ssh_handle(&t3.session_id).expect("h3");
    assert!(
        !Arc::ptr_eq(&h1, &h3),
        "private_mode session MUST strictly isolate from shared pooled transport"
    );
    assert_eq!(
        pool.pooled_transport_count(),
        1,
        "private_mode session MUST NOT register into shared pool"
    );
    assert_eq!(pool.active_lease_count(), 2);

    sessions.close_session(&t3.session_id).unwrap();
    sessions.close_session(&t2.session_id).unwrap();
    sftp.close_sftp_session(&s1.sftp_id).unwrap();
    let _ = fs::remove_dir_all(&base_dir);
}
