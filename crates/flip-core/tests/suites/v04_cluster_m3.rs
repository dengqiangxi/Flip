use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use flip_core::cluster::health::{
    ClusterHealthRequest, ClusterHealthStatus, HealthAlertLevel, HealthThresholds,
    collect_cluster_health,
};
use flip_core::cluster::{ClusterActor, FrozenTargetSet};
use flip_core::error::FlipError;
use flip_core::keychain::InMemoryKeychain;
use flip_core::mcp::control::{McpApprovalDecision, McpApprovalKind, McpRuntime};
use flip_core::mcp::proxy::FlipMcpProxy;
use flip_core::mcp::store::{McpClientPolicy, ProdAccessPolicy};
use flip_core::paths::FlipPaths;
use flip_core::pf::PortForwardManager;
use flip_core::session::{SessionManager, SessionState};
use flip_core::sftp::SftpManager;
use flip_core::ssh::client::{
    SshConnectContext, make_non_interactive_prompt_requester, open_ssh_authenticated_handle,
    resolve_connect_target,
};
use flip_core::ssh::stats::collect_ssh_host_stats_with_probe;
use flip_core::ssh::types::SshConnectRequest;
use flip_core::store::entities::{
    GroupInput, HostEnvironment, HostInput, HostProtectionMode, SshConfigData,
};
use flip_core::store::{Store, new_uuid_v7};
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, ClientCapabilities, ClientConfig, Implementation};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use tokio::net::TcpListener;
use tokio::sync::watch;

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
enum MockHealthBehavior {
    RichMultiMountOverloaded,
    HealthyNode,
    ExecRejected,
    HangExec,
    NeedsInteractiveAuth,
}

#[derive(Clone)]
struct MockHealthSshServer {
    behavior: MockHealthBehavior,
    dial_count: Arc<AtomicUsize>,
    pty_writes: Arc<AtomicUsize>,
}

struct MockHealthSshHandler {
    behavior: MockHealthBehavior,
    pty_writes: Arc<AtomicUsize>,
}

impl server::Server for MockHealthSshServer {
    type Handler = MockHealthSshHandler;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self::Handler {
        self.dial_count.fetch_add(1, Ordering::SeqCst);
        MockHealthSshHandler {
            behavior: self.behavior.clone(),
            pty_writes: Arc::clone(&self.pty_writes),
        }
    }
}

impl server::Handler for MockHealthSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if matches!(self.behavior, MockHealthBehavior::NeedsInteractiveAuth) {
            return Ok(Auth::Reject {
                proceed_with_methods: Some(russh::MethodSet::from(
                    [russh::MethodKind::KeyboardInteractive].as_slice(),
                )),
                partial_success: false,
            });
        }
        if user == "tester" && password == "testpw" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        _response: Option<server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        if matches!(self.behavior, MockHealthBehavior::NeedsInteractiveAuth) {
            Ok(Auth::Partial {
                name: "MFA".into(),
                instructions: "Enter OTP".into(),
                prompts: vec![("OTP: ".into(), false)].into(),
            })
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
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data);
        match self.behavior {
            MockHealthBehavior::ExecRejected => {
                let _ = session.channel_failure(channel);
                let _ = session.close(channel);
            }
            MockHealthBehavior::HangExec => {
                let _ = session.channel_success(channel);
                // Intentionally never send output or close so caller hits timeout.
            }
            MockHealthBehavior::RichMultiMountOverloaded => {
                let _ = session.channel_success(channel);
                let mut payload = String::from(
                    "OS=Linux\n\
                     HN=node-overloaded\n\
                     UP=86400\n\
                     LOAD=10.00 8.50 7.20\n\
                     CORES=4\n\
                     MEM=7200/8192\n\
                     DISK=42\n\
                     MNT=42|42000000|100000000|/dev/sda1|/\n\
                     MNT=83|83000000|100000000|/dev/sdb1|/data\n\
                     MNT=94|94000000|100000000|/dev/sdc1|/var/lib/docker\n\
                     MNT=99|99000|100000|tmpfs|/run/user/0\n\
                     MNT=98|98000|100000|overlay|/var/lib/docker/overlay2/abc/merged\n",
                );
                if cmd.contains("/proc/stat") {
                    payload.push_str("CPU_PCT=88.4\n");
                }
                let _ = session.data(channel, payload.into_bytes());
                let _ = session.exit_status_request(channel, 0);
                let _ = session.eof(channel);
                let _ = session.close(channel);
            }
            MockHealthBehavior::HealthyNode | MockHealthBehavior::NeedsInteractiveAuth => {
                let _ = session.channel_success(channel);
                let mut payload = String::from(
                    "OS=Linux\n\
                     HN=node-healthy\n\
                     UP=99999\n\
                     LOAD=0.80 0.70 0.60\n\
                     CORES=4\n\
                     MEM=2048/8192\n\
                     DISK=35\n\
                     MNT=35|35000000|100000000|/dev/sda1|/\n\
                     MNT=40|40000000|100000000|/dev/sdb1|/data\n",
                );
                if cmd.contains("/proc/stat") {
                    payload.push_str("CPU_PCT=22.5\n");
                }
                let _ = session.data(channel, payload.into_bytes());
                let _ = session.exit_status_request(channel, 0);
                let _ = session.eof(channel);
                let _ = session.close(channel);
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
        let _ = session.channel_success(channel);
        let _ = session.data(channel, b"MOCK_SHELL_READY\r\n".to_vec());
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pty_writes.fetch_add(data.len(), Ordering::SeqCst);
        Ok(())
    }
}

async fn start_mock_health_ssh_server(
    dir: &Path,
    tag: &str,
    behavior: MockHealthBehavior,
) -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let key_path = dir.join(format!("mock_m3_{tag}_ed25519"));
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

    let dial_count = Arc::new(AtomicUsize::new(0));
    let pty_writes = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_dials = Arc::clone(&dial_count);
    let srv_pty = Arc::clone(&pty_writes);
    tokio::spawn(async move {
        let mut srv = MockHealthSshServer {
            behavior,
            dial_count: srv_dials,
            pty_writes: srv_pty,
        };
        let _ = srv.run_on_socket(config, &listener).await;
    });
    (port, dial_count, pty_writes)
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

#[tokio::test]
async fn v4_m3_cluster_health_multi_mount_unclamped_load_exec_restricted_manual_auth_and_privacy() {
    let dir = TempDirGuard::new("v4m3-health");
    let (p_over, _d_over, _pty_over) =
        start_mock_health_ssh_server(&dir.0, "over", MockHealthBehavior::RichMultiMountOverloaded)
            .await;
    let (p_ok, _d_ok, _pty_ok) =
        start_mock_health_ssh_server(&dir.0, "ok", MockHealthBehavior::HealthyNode).await;
    let (p_exec_rej, _d_rej, pty_rej) =
        start_mock_health_ssh_server(&dir.0, "rej", MockHealthBehavior::ExecRejected).await;
    let (p_mfa, _d_mfa, _pty_mfa) =
        start_mock_health_ssh_server(&dir.0, "mfa", MockHealthBehavior::NeedsInteractiveAuth).await;

    let paths = FlipPaths::from_data_dir(dir.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let sessions = Arc::new(SessionManager::new());
    sessions
        .configure_shell_integration(Arc::clone(&store), &paths.data_dir)
        .unwrap();

    let mk_host = |label: &str, port: u16, prot: HostProtectionMode, password: Option<&str>| {
        store
            .save_host(&HostInput {
                label: label.into(),
                address: "127.0.0.1".into(),
                port,
                environment: Some(HostEnvironment::Prod),
                protection_mode: Some(prot),
                password: password.map(|s| s.into()),
                ssh_config: SshConfigData {
                    username: Some("tester".into()),
                    strict_host_key_checking: Some(false),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap()
    };

    let h_over = mk_host(
        "prod-overloaded",
        p_over,
        HostProtectionMode::StrictReadonly,
        Some("testpw"),
    );
    let h_ok = mk_host(
        "prod-healthy",
        p_ok,
        HostProtectionMode::StrictReadonly,
        Some("testpw"),
    );
    let h_rej = mk_host(
        "prod-bastion-no-exec",
        p_exec_rej,
        HostProtectionMode::Standard,
        Some("testpw"),
    );
    let h_mfa = mk_host("prod-mfa-only", p_mfa, HostProtectionMode::Standard, None);
    let h_priv = mk_host(
        "prod-private-only",
        p_ok,
        HostProtectionMode::Standard,
        Some("testpw"),
    );

    // Open a PRIVATE session on h_priv: cluster health MUST NOT implicitly reuse it!
    let priv_info = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(h_priv.id.clone()),
                enable_shell_integration: false,
                private_mode: true,
                ..Default::default()
            },
        )
        .expect("open private session");
    for _ in 0..50 {
        if let Ok(cur) = sessions.get_session(&priv_info.session_id)
            && cur.state == SessionState::Running
            && sessions.get_ssh_handle(&priv_info.session_id).is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        sessions.get_ssh_handle(&priv_info.session_id).is_some(),
        "private SSH session did not establish handle: {:?}",
        sessions.get_session(&priv_info.session_id)
    );

    // 1. Verify private handle is NOT reused when on_demand_connect=false
    let priv_set =
        Arc::new(FrozenTargetSet::from_hosts(&store, std::slice::from_ref(&h_priv)).unwrap());
    let priv_report = collect_cluster_health(
        Arc::clone(&store),
        Arc::clone(&sessions),
        priv_set,
        ClusterHealthRequest {
            on_demand_connect: false,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(priv_report.rows.len(), 1);
    assert_eq!(priv_report.rows[0].status, ClusterHealthStatus::Unconnected);
    assert_eq!(priv_report.summary.unconnected_count, 1);

    // 2. Run on-demand cluster health across overloaded (StrictReadonly), healthy, exec-restricted, and MFA hosts
    //    First WITHOUT true CPU sampling (fast default):
    let set = Arc::new(
        FrozenTargetSet::from_hosts(
            &store,
            &[h_over.clone(), h_ok.clone(), h_rej.clone(), h_mfa.clone()],
        )
        .unwrap(),
    );
    let report_fast = collect_cluster_health(
        Arc::clone(&store),
        Arc::clone(&sessions),
        Arc::clone(&set),
        ClusterHealthRequest {
            actor: ClusterActor::HumanGui {
                owner_window: "main".into(),
            },
            on_demand_connect: true,
            sample_true_cpu: false,
            ..Default::default()
        },
    )
    .await;

    assert_eq!(report_fast.summary.matched_hosts, 4);
    assert_eq!(report_fast.summary.collected_count, 2);
    assert_eq!(report_fast.summary.healthy_count, 1);
    assert_eq!(report_fast.summary.danger_count, 1);
    assert_eq!(report_fast.summary.exec_restricted_count, 1);
    assert_eq!(report_fast.summary.needs_manual_auth_count, 1);
    assert_eq!(report_fast.summary.max_mount_disk_pct, Some(94));
    assert_eq!(
        report_fast.summary.max_mount_disk_target.as_deref(),
        Some("prod-overloaded:/var/lib/docker")
    );
    assert_eq!(report_fast.summary.max_load_ratio_pct, Some(250.0));
    assert_eq!(
        report_fast.summary.max_load_ratio_host.as_deref(),
        Some("prod-overloaded")
    );

    // Inspect overloaded StrictReadonly host details
    let r_over = &report_fast.rows[0];
    assert_eq!(r_over.status, ClusterHealthStatus::Danger);
    let st_over = r_over.stats.as_ref().expect("overloaded stats");
    assert_eq!(st_over.load_avg_1m, Some(10.0));
    assert_eq!(st_over.load_avg_5m, Some(8.5));
    assert_eq!(st_over.load_avg_15m, Some(7.2));
    assert_eq!(st_over.load_ratio_pct, Some(250.0)); // Unclamped > 100%!
    assert_eq!(st_over.cpu_sample_pct, None); // sampleTrueCpu=false
    assert_eq!(st_over.cpu_usage_pct, Some(250.0));
    assert_eq!(st_over.disk_root_pct, Some(42));
    assert_eq!(st_over.disks.len(), 3); // tmpfs and overlay filtered out!
    assert_eq!(r_over.max_disk_pct, Some(94));
    assert_eq!(r_over.max_disk_mount.as_deref(), Some("/var/lib/docker"));
    assert!(
        r_over.alerts.iter().any(|a| {
            a.metric == "disk"
                && a.target.as_deref() == Some("/var/lib/docker")
                && a.level == HealthAlertLevel::Danger
        }),
        "expected danger alert on /var/lib/docker, got {:?}",
        r_over.alerts
    );
    assert!(
        !r_over.alerts.iter().any(|a| a
            .target
            .as_deref()
            .is_some_and(|t| t.contains("overlay") || t.contains("/run"))),
        "pseudo-fs must never generate alerts: {:?}",
        r_over.alerts
    );

    // Healthy StrictReadonly host
    assert_eq!(report_fast.rows[1].status, ClusterHealthStatus::Healthy);
    assert!(report_fast.rows[1].alerts.is_empty());

    // Exec-restricted host: cleanly classified, ZERO PTY fallback writes
    assert_eq!(
        report_fast.rows[2].status,
        ClusterHealthStatus::ExecRestricted
    );
    assert_eq!(pty_rej.load(Ordering::SeqCst), 0);

    // Interactive MFA-only host: cleanly classified as NeedsManualAuth
    assert_eq!(
        report_fast.rows[3].status,
        ClusterHealthStatus::NeedsManualAuth
    );

    // Anomaly hosts exclude prod-healthy
    assert!(
        !report_fast
            .anomaly_hosts
            .contains(&"prod-healthy".to_string())
    );
    assert!(
        report_fast
            .anomaly_hosts
            .contains(&"prod-overloaded".to_string())
    );
    assert!(
        report_fast
            .anomaly_hosts
            .contains(&"prod-bastion-no-exec".to_string())
    );
    assert!(
        report_fast
            .anomaly_hosts
            .contains(&"prod-mfa-only".to_string())
    );

    // 3. Re-run with opt-in `sample_true_cpu = true` and verify `cpu_sample_pct` is populated
    let report_cpu = collect_cluster_health(
        Arc::clone(&store),
        Arc::clone(&sessions),
        Arc::new(FrozenTargetSet::from_hosts(&store, std::slice::from_ref(&h_over)).unwrap()),
        ClusterHealthRequest {
            on_demand_connect: true,
            sample_true_cpu: true,
            ..Default::default()
        },
    )
    .await;
    let st_cpu = report_cpu.rows[0]
        .stats
        .as_ref()
        .expect("cpu sampled stats");
    assert_eq!(st_cpu.load_ratio_pct, Some(250.0));
    assert_eq!(st_cpu.cpu_sample_pct, Some(88.4));
    assert_eq!(st_cpu.cpu_usage_pct, Some(88.4));
    assert!(
        report_cpu.rows[0]
            .alerts
            .iter()
            .any(|a| a.metric == "cpu_sample" && a.level == HealthAlertLevel::Warn)
    );

    // 4. Connection identity drift before health probe -> BlockedByPolicy with 0 dials
    let (p_drift, d_drift, _) =
        start_mock_health_ssh_server(&dir.0, "drift", MockHealthBehavior::HealthyNode).await;
    let h_drift = mk_host(
        "prod-drift",
        p_drift,
        HostProtectionMode::Standard,
        Some("testpw"),
    );
    let frozen_drift =
        Arc::new(FrozenTargetSet::from_hosts(&store, std::slice::from_ref(&h_drift)).unwrap());
    // Mutate host port AFTER freezing
    store
        .save_host(&HostInput {
            id: Some(h_drift.id.clone()),
            label: h_drift.label.clone(),
            address: "127.0.0.1".into(),
            port: p_drift.saturating_add(1),
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Standard),
            password: Some("testpw".into()),
            ssh_config: h_drift.ssh_config.clone(),
            ..Default::default()
        })
        .unwrap();
    let drift_report = collect_cluster_health(
        Arc::clone(&store),
        Arc::clone(&sessions),
        frozen_drift,
        ClusterHealthRequest {
            on_demand_connect: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        drift_report.rows[0].status,
        ClusterHealthStatus::BlockedByPolicy
    );
    assert_eq!(drift_report.summary.blocked_by_policy_count, 1);
    assert_eq!(d_drift.load(Ordering::SeqCst), 0);
    sessions.close_all();
}

#[tokio::test]
async fn v4_m3_single_pane_stats_probe_explicitly_reports_timeout() {
    let dir = TempDirGuard::new("v4m3-timeout");
    let (p_hang, _, _) =
        start_mock_health_ssh_server(&dir.0, "hang", MockHealthBehavior::HangExec).await;

    let paths = FlipPaths::from_data_dir(dir.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let host = store
        .save_host(&HostInput {
            label: "hang-node".into(),
            address: "127.0.0.1".into(),
            port: p_hang,
            password: Some("testpw".into()),
            ssh_config: SshConfigData {
                username: Some("tester".into()),
                strict_host_key_checking: Some(false),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();

    let req = SshConnectRequest {
        host_id: Some(host.id.clone()),
        enable_shell_integration: false,
        ..Default::default()
    };
    let target = resolve_connect_target(&store, &req).unwrap();
    let ctx = Arc::new(SshConnectContext {
        session_id: format!("m3-timeout-{}", new_uuid_v7()),
        store: Arc::clone(&store),
        request_prompt: make_non_interactive_prompt_requester(),
        emit_log: Arc::new(|_| {}),
        emit_stage: Arc::new(|_| {}),
        cancel: Arc::new(tokio::sync::Notify::new()),
    });
    let auth = open_ssh_authenticated_handle(ctx, target).await.unwrap();
    let handle = Arc::new(auth.handle);
    let (_tx, rx) = watch::channel(false);

    let err =
        collect_ssh_host_stats_with_probe(&handle, "echo hanging", Duration::from_millis(250), rx)
            .await
            .expect_err("hanging exec probe must return explicit stats_timeout error");

    match err {
        FlipError::SshNetwork { stage, .. } => assert_eq!(stage, "stats_timeout"),
        other => panic!("expected FlipError::SshNetwork(stats_timeout), got {other:?}"),
    }
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "done", "en")
        .await;
}

#[tokio::test]
async fn v4_m3_mcp_get_group_stats_supports_sample_true_cpu_and_multi_mount_fields() {
    let dir = TempDirGuard::new("v4m3-mcp");
    let (p_over, _, _) = start_mock_health_ssh_server(
        &dir.0,
        "mcp-over",
        MockHealthBehavior::RichMultiMountOverloaded,
    )
    .await;

    let paths = FlipPaths::from_data_dir(dir.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let mut settings = store.get_settings().unwrap();
    settings.mcp.server_enabled = true;
    settings.mcp.approval_policy = "smart".into();
    settings.mcp.approval_timeout_secs = 15;
    store.save_settings(&settings).unwrap();

    let grp = store
        .save_group(&GroupInput {
            label: "staging-web".into(),
            environment: Some(HostEnvironment::Staging),
            ..Default::default()
        })
        .unwrap();
    let host = store
        .save_host(&HostInput {
            label: "stg-web-01".into(),
            address: "127.0.0.1".into(),
            port: p_over,
            group_id: Some(grp.id.clone()),
            environment: Some(HostEnvironment::Staging),
            password: Some("testpw".into()),
            ssh_config: SshConfigData {
                username: Some("tester".into()),
                strict_host_key_checking: Some(false),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();

    let sessions = Arc::new(SessionManager::new());
    sessions
        .configure_shell_integration(Arc::clone(&store), &paths.data_dir)
        .unwrap();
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

    // Open an active non-private SSH session so default read-only get_group_stats works without onDemandConnect
    let info = sessions
        .create_ssh_session(
            Arc::clone(&store),
            SshConnectRequest {
                host_id: Some(host.id.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
        )
        .expect("connect staging host");
    for _ in 0..50 {
        if let Ok(cur) = sessions.get_session(&info.session_id)
            && cur.state == SessionState::Running
            && sessions.get_ssh_handle(&info.session_id).is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        sessions.get_ssh_handle(&info.session_id).is_some(),
        "staging SSH session did not establish handle: {:?}",
        sessions.get_session(&info.session_id)
    );

    let (client_io, server_io) = tokio::io::duplex(128 * 1024);
    let proxy = FlipMcpProxy::new_stdio(paths.data_dir.clone());
    let server_task = tokio::spawn(async move {
        let running = proxy.serve(server_io).await.expect("serve");
        let _ = running.waiting().await;
    });
    let client = ClientConfig::new(
        ClientCapabilities::default(),
        Implementation::new("v4-m3-agent", "1.0.0"),
    )
    .serve(client_io)
    .await
    .expect("client connect");

    // Authorize read-only scopes
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_a = Arc::clone(&mcp);
        let t = tokio::spawn(async move {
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
                    granted_scopes: vec!["hosts:read".into(), "sessions:read".into()],
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    ..Default::default()
                },
            );
        });
        let _ = client
            .call_tool(tool_params("list_hosts", serde_json::json!({})))
            .await
            .unwrap();
        t.await.unwrap();
    }

    let cid = store.list_mcp_clients().unwrap()[0].id.clone();
    store
        .update_mcp_client_policy(
            &cid,
            &McpClientPolicy {
                prod_access: ProdAccessPolicy::Readonly,
                ..Default::default()
            },
        )
        .unwrap();

    let res = client
        .call_tool(tool_params(
            "get_group_stats",
            serde_json::json!({ "group": "staging-web", "sampleTrueCpu": true }),
        ))
        .await
        .unwrap();
    let (is_err, v) = extract_tool_json(&res);
    assert!(!is_err, "get_group_stats failed: {v}");
    assert_eq!(v["sampleTrueCpu"], true);
    assert_eq!(v["summary"]["collectedCount"], 1);
    assert_eq!(v["summary"]["dangerCount"], 1);
    assert_eq!(v["summary"]["maxDiskRootPct"], 42);
    assert_eq!(v["summary"]["maxMountDiskPct"], 94);
    assert_eq!(
        v["summary"]["maxMountDiskTarget"],
        "stg-web-01:/var/lib/docker"
    );
    assert_eq!(v["summary"]["maxLoadRatioPct"], 250.0);
    assert_eq!(v["hosts"][0]["loadRatioPct"], 250.0);
    assert_eq!(v["hosts"][0]["cpuSamplePct"], 88.4);
    assert_eq!(v["hosts"][0]["cpuUsagePct"], 88.4);
    assert_eq!(v["hosts"][0]["healthStatus"], "danger");
    assert_eq!(v["hosts"][0]["disks"].as_array().unwrap().len(), 3);
    assert_eq!(v["anomalyHosts"], serde_json::json!(["stg-web-01"]));

    // Suppress unused warning on thresholds import if needed by asserting default thresholds sanity
    let t = HealthThresholds::default();
    assert_eq!(t.disk_danger_pct, 90);

    let _ = client.cancel().await;
    server_task.abort();
    sessions.close_all();
    mcp.stop_control_server();
}
