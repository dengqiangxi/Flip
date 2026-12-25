use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use flip_core::cluster::{
    ClusterActor, ClusterExecMode, ClusterOperationKind, FrozenTargetSet, TargetPolicyDecision,
    evaluate_target_execution_policy, sha256_hex_str,
};
use flip_core::keychain::InMemoryKeychain;
use flip_core::mcp::control::{McpApprovalDecision, McpApprovalKind, McpRuntime};
use flip_core::mcp::proxy::FlipMcpProxy;
use flip_core::mcp::store::{McpClientPolicy, ProdAccessPolicy};
use flip_core::paths::FlipPaths;
use flip_core::pf::PortForwardManager;
use flip_core::pty::buffer::{DEFAULT_RING_CAPACITY, SessionBuffer};
use flip_core::session::{SessionManager, SessionState};
use flip_core::sftp::SftpManager;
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

#[derive(Clone)]
struct MockStatsSshServer {
    dial_count: Arc<AtomicUsize>,
}

struct MockStatsSshHandler;

impl server::Server for MockStatsSshServer {
    type Handler = MockStatsSshHandler;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self::Handler {
        self.dial_count.fetch_add(1, Ordering::SeqCst);
        MockStatsSshHandler
    }
}

impl server::Handler for MockStatsSshHandler {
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
        let _ = session.channel_success(channel);
        let payload =
            b"OS=Linux\nHN=prod-m1-node\nDISK=42\nLOAD=1.20\nCORES=4\nUP=12345\nMEM=2048/8192\n";
        let _ = session.data(channel, payload.to_vec());
        let _ = session.exit_status_request(channel, 0);
        let _ = session.eof(channel);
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
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        let _ = session.data(channel, b"MOCK_READY\r\n".to_vec());
        Ok(())
    }
}

async fn start_mock_stats_ssh_server(dir: &Path) -> (u16, Arc<AtomicUsize>) {
    let key_path = dir.join("mock_m1_ed25519");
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_counter = Arc::clone(&dial_count);
    tokio::spawn(async move {
        let mut srv = MockStatsSshServer {
            dial_count: srv_counter,
        };
        let _ = srv.run_on_socket(config, &listener).await;
    });
    (port, dial_count)
}

#[tokio::test]
async fn v4_m1_get_group_stats_ondemand_connect_4point_security_and_toctou_matrix() {
    let dir = TempDirGuard::new("v4m1-stats");
    let (ssh_port, dial_count) = start_mock_stats_ssh_server(&dir.0).await;

    let paths = FlipPaths::from_data_dir(dir.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let mut settings = store.get_settings().unwrap();
    settings.mcp.server_enabled = true;
    settings.mcp.approval_policy = "smart".into();
    settings.mcp.approval_timeout_secs = 15;
    store.save_settings(&settings).unwrap();

    let prod_grp = store
        .save_group(&GroupInput {
            label: "prod-cluster".into(),
            environment: Some(HostEnvironment::Prod),
            ..Default::default()
        })
        .unwrap();
    let prod_host = store
        .save_host(&HostInput {
            label: "prod-web-01".into(),
            address: "127.0.0.1".into(),
            port: ssh_port,
            group_id: Some(prod_grp.id.clone()),
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::StrictReadonly),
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

    let (client_io, server_io) = tokio::io::duplex(128 * 1024);
    let proxy = FlipMcpProxy::new_stdio(paths.data_dir.clone());
    let server_task = tokio::spawn(async move {
        let running = proxy.serve(server_io).await.expect("serve");
        let _ = running.waiting().await;
    });
    let client = ClientConfig::new(
        ClientCapabilities::default(),
        Implementation::new("v4-m1-agent", "1.0.0"),
    )
    .serve(client_io)
    .await
    .expect("client connect");

    // Initial authorization with ONLY default read-only scopes (`hosts:read`, `sessions:read`)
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
        let r = client
            .call_tool(tool_params("list_hosts", serde_json::json!({})))
            .await
            .unwrap();
        t.await.unwrap();
        assert!(!extract_tool_json(&r).0);
    }

    let client_id = store.list_mcp_clients().unwrap()[0].id.clone();

    // Scenario 1: Default `onDemandConnect` (omitted/false) on PROD with `prodAccess=readonly`
    // stays pure read-only, needs ONLY `sessions:read`, opens 0 SSH connections!
    store
        .update_mcp_client_policy(
            &client_id,
            &McpClientPolicy {
                prod_access: ProdAccessPolicy::Readonly,
                ..Default::default()
            },
        )
        .unwrap();
    let res_default = client
        .call_tool(tool_params(
            "get_group_stats",
            serde_json::json!({ "group": "prod-cluster" }),
        ))
        .await
        .unwrap();
    let (is_err, val_default) = extract_tool_json(&res_default);
    assert!(!is_err, "default get_group_stats failed: {val_default}");
    assert_eq!(val_default["summary"]["unconnectedCount"], 1);
    assert_eq!(dial_count.load(Ordering::SeqCst), 0);

    // Scenario 2: `onDemandConnect=true` WITHOUT `sessions:write` MUST be rejected with `SCOPE_DENIED` (0 dials!)
    {
        let r = client
            .call_tool(tool_params(
                "get_group_stats",
                serde_json::json!({ "group": "prod-cluster", "onDemandConnect": true }),
            ))
            .await
            .unwrap();
        let (is_err, v) = extract_tool_json(&r);
        assert!(is_err, "expected SCOPE_DENIED without sessions:write: {v}");
        assert_eq!(v["code"], "SCOPE_DENIED");
        assert!(
            v["message"]
                .as_str()
                .unwrap_or("")
                .contains("sessions:write"),
            "expected sessions:write in error message: {v}"
        );
        assert_eq!(dial_count.load(Ordering::SeqCst), 0);
    }

    // Grant `sessions:write` to client
    store
        .update_mcp_client_scopes(
            &client_id,
            &[
                "hosts:read".into(),
                "sessions:read".into(),
                "sessions:write".into(),
            ],
        )
        .unwrap();

    // Scenario 3: `PROD + prodAccess=readonly + onDemandConnect=true` -> directly denied (`PROD_ACCESS_DENIED`), 0 dials!
    let res_ro = client
        .call_tool(tool_params(
            "get_group_stats",
            serde_json::json!({ "group": "prod-cluster", "onDemandConnect": true }),
        ))
        .await
        .unwrap();
    let (is_err_ro, val_ro) = extract_tool_json(&res_ro);
    assert!(is_err_ro);
    assert_eq!(val_ro["code"], "PROD_ACCESS_DENIED");
    assert_eq!(dial_count.load(Ordering::SeqCst), 0);

    // Switch client to `prodAccess=approve`
    store
        .update_mcp_client_policy(
            &client_id,
            &McpClientPolicy {
                prod_access: ProdAccessPolicy::Approve,
                ..Default::default()
            },
        )
        .unwrap();

    // Scenario 4: `PROD + approve + onDemandConnect=true`, user DECLINES -> 0 SSH dials!
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_a = Arc::clone(&mcp);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            match req.detail {
                McpApprovalKind::ToolConfirm {
                    tool,
                    is_prod_target,
                    ..
                } => {
                    assert_eq!(tool, "get_group_stats");
                    assert!(is_prod_target);
                }
                other => panic!("expected ToolConfirm for get_group_stats, got {other:?}"),
            }
            mcp_a.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: false,
                    granted_scopes: vec![],
                    allow_session_prefix: None,
                    trust_client_for_run: false,
                    ..Default::default()
                },
            );
        });
        let r = client
            .call_tool(tool_params(
                "get_group_stats",
                serde_json::json!({ "group": "prod-cluster", "onDemandConnect": true }),
            ))
            .await
            .unwrap();
        t.await.unwrap();
        let (is_err, v) = extract_tool_json(&r);
        assert!(is_err);
        assert_eq!(v["code"], "USER_DECLINED");
        assert_eq!(dial_count.load(Ordering::SeqCst), 0);
    }

    // Scenario 5: `PROD + approve + onDemandConnect=true`, client REVOKED while waiting -> 0 SSH dials!
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_a = Arc::clone(&mcp);
        let store_a = Arc::clone(&store);
        let cid_a = client_id.clone();
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            // Revoke client while user is viewing the approval modal!
            store_a.revoke_mcp_client(&cid_a).unwrap();
            mcp_a.respond_approval(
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
        let r = client
            .call_tool(tool_params(
                "get_group_stats",
                serde_json::json!({ "group": "prod-cluster", "onDemandConnect": true }),
            ))
            .await
            .unwrap();
        t.await.unwrap();
        let (is_err, v) = extract_tool_json(&r);
        assert!(is_err);
        assert_eq!(v["code"], "POLICY_CHANGED_DURING_APPROVAL");
        assert_eq!(dial_count.load(Ordering::SeqCst), 0);
    }

    // Re-authorize client with `sessions:write` + `prodAccess=approve`
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_a = Arc::clone(&mcp);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            mcp_a.respond_approval(
                &req.request_id,
                McpApprovalDecision {
                    approved: true,
                    granted_scopes: vec![
                        "hosts:read".into(),
                        "sessions:read".into(),
                        "sessions:write".into(),
                    ],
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
    let fresh_cid = store
        .list_mcp_clients()
        .unwrap()
        .into_iter()
        .find(|c| c.revoked_at.is_none())
        .unwrap()
        .id;
    store
        .update_mcp_client_policy(
            &fresh_cid,
            &McpClientPolicy {
                prod_access: ProdAccessPolicy::Approve,
                ..Default::default()
            },
        )
        .unwrap();

    // Scenario 6: Host connection identity mutated while approval modal is open -> blocked, 0 dials!
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_a = Arc::clone(&mcp);
        let store_a = Arc::clone(&store);
        let host_a = prod_host.clone();
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            store_a
                .save_host(&HostInput {
                    id: Some(host_a.id.clone()),
                    label: host_a.label.clone(),
                    address: "127.0.0.1".into(),
                    port: ssh_port.saturating_add(1),
                    group_id: host_a.group_id.clone(),
                    environment: Some(HostEnvironment::Prod),
                    protection_mode: Some(HostProtectionMode::StrictReadonly),
                    password: Some("testpw".into()),
                    ssh_config: host_a.ssh_config.clone(),
                    ..Default::default()
                })
                .unwrap();
            mcp_a.respond_approval(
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
        let r = client
            .call_tool(tool_params(
                "get_group_stats",
                serde_json::json!({ "group": "prod-cluster", "onDemandConnect": true }),
            ))
            .await
            .unwrap();
        t.await.unwrap();
        let (is_err, v) = extract_tool_json(&r);
        assert!(is_err);
        assert_eq!(v["code"], "POLICY_CHANGED_DURING_APPROVAL");
        assert_eq!(dial_count.load(Ordering::SeqCst), 0);
    }

    // Restore original port -> Scenario 7: User APPROVES clean state -> StrictReadonly built-in probe succeeds!
    store
        .save_host(&HostInput {
            id: Some(prod_host.id.clone()),
            label: prod_host.label.clone(),
            address: "127.0.0.1".into(),
            port: ssh_port,
            group_id: prod_host.group_id.clone(),
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::StrictReadonly),
            password: Some("testpw".into()),
            ssh_config: prod_host.ssh_config.clone(),
            ..Default::default()
        })
        .unwrap();
    {
        let mut rx = mcp.subscribe_approvals();
        let mcp_a = Arc::clone(&mcp);
        let t = tokio::spawn(async move {
            let req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(req.detail, McpApprovalKind::ToolConfirm { .. }));
            mcp_a.respond_approval(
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
        let r = client
            .call_tool(tool_params(
                "get_group_stats",
                serde_json::json!({ "group": "prod-cluster", "onDemandConnect": true }),
            ))
            .await
            .unwrap();
        t.await.unwrap();
        let (is_err, v) = extract_tool_json(&r);
        assert!(!is_err, "approved onDemandConnect stats failed: {v}");
        assert_eq!(v["summary"]["collectedCount"], 1);
        assert_eq!(v["hosts"][0]["onDemandConnected"], true);
        assert_eq!(v["hosts"][0]["hostname"], "prod-m1-node");
        assert_eq!(v["hosts"][0]["diskRootPct"], 42);
        assert_eq!(dial_count.load(Ordering::SeqCst), 1);
        // Zero terminal tabs/sessions left open by temporary on-demand probe!
        assert!(sessions.list_sessions().is_empty());
    }

    let _ = client.cancel().await;
    server_task.abort();
    sessions.close_all();
    mcp.stop_control_server();
}

#[tokio::test]
async fn v4_m1_session_unlock_isolation_private_handle_exclusion_and_alt_screen_guard() {
    let dir = TempDirGuard::new("v4m1-iso");
    let (ssh_port, _dial_count) = start_mock_stats_ssh_server(&dir.0).await;

    let paths = FlipPaths::from_data_dir(dir.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let guarded_host = store
        .save_host(&HostInput {
            label: "prod-guarded-01".into(),
            address: "127.0.0.1".into(),
            port: ssh_port,
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Guarded),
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

    let open_and_wait = |private_mode: bool| {
        let sessions = Arc::clone(&sessions);
        let store = Arc::clone(&store);
        let hid = guarded_host.id.clone();
        async move {
            let info = sessions
                .create_ssh_session(
                    store,
                    SshConnectRequest {
                        host_id: Some(hid),
                        enable_shell_integration: false,
                        private_mode,
                        ..Default::default()
                    },
                )
                .unwrap();
            let sid = info.session_id.clone();
            for _ in 0..50 {
                if let Ok(cur) = sessions.get_session(&sid)
                    && cur.state == SessionState::Running
                {
                    return sid;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            panic!("SSH session {sid} did not reach Running");
        }
    };

    let sess_a = open_and_wait(false).await;
    let sess_b = open_and_wait(false).await;

    // Unlock ONLY sess_a
    sessions.grant_temp_unlock(&sess_a, 300).unwrap();

    let frozen_sessions =
        FrozenTargetSet::from_sessions(&store, &sessions, &[sess_a.clone(), sess_b.clone()])
            .unwrap();
    let frozen_host =
        FrozenTargetSet::from_hosts(&store, std::slice::from_ref(&guarded_host)).unwrap();
    let cmd_hash = sha256_hex_str("uptime");

    // sess_a allowed for HumanGui
    assert_eq!(
        evaluate_target_execution_policy(
            &store,
            &sessions,
            &frozen_sessions,
            &frozen_sessions.targets[0],
            ClusterOperationKind::CommandExec,
            &ClusterActor::HumanGui {
                owner_window: "main".into()
            },
            ClusterExecMode::InteractivePty,
            None,
            &cmd_hash,
        ),
        TargetPolicyDecision::Allow
    );
    // sess_b on the SAME host MUST remain denied!
    assert!(matches!(
        evaluate_target_execution_policy(
            &store,
            &sessions,
            &frozen_sessions,
            &frozen_sessions.targets[1],
            ClusterOperationKind::CommandExec,
            &ClusterActor::HumanGui {
                owner_window: "main".into()
            },
            ClusterExecMode::InteractivePty,
            None,
            &cmd_hash,
        ),
        TargetPolicyDecision::Deny {
            code: "HOST_PROTECTED_DENIED",
            ..
        }
    ));
    // Independent host-level task MUST NOT inherit sess_a's session unlock!
    assert!(matches!(
        evaluate_target_execution_policy(
            &store,
            &sessions,
            &frozen_host,
            &frozen_host.targets[0],
            ClusterOperationKind::CommandExec,
            &ClusterActor::HumanGui {
                owner_window: "main".into()
            },
            ClusterExecMode::Auto,
            None,
            &cmd_hash,
        ),
        TargetPolicyDecision::Deny {
            code: "HOST_PROTECTED_DENIED",
            ..
        }
    ));
    // MCP client on sess_a MUST NEVER inherit HumanGui temp unlock!
    let mcp_client = store
        .upsert_mcp_client("codex", "fp-m1-codex", &["sessions:exec".into()])
        .unwrap();
    assert!(matches!(
        evaluate_target_execution_policy(
            &store,
            &sessions,
            &frozen_sessions,
            &frozen_sessions.targets[0],
            ClusterOperationKind::CommandExec,
            &ClusterActor::McpClient {
                client_id: mcp_client.id.clone(),
                client_name: "codex".into()
            },
            ClusterExecMode::InteractivePty,
            None,
            &cmd_hash,
        ),
        TargetPolicyDecision::Deny {
            code: "HOST_PROTECTED_DENIED",
            ..
        }
    ));

    // Close non-private sessions, keep ONLY a private session on the host:
    // `get_non_private_ssh_handle_for_host` and `get_ssh_handle_for_host` MUST return None!
    sessions.close_session(&sess_a).unwrap();
    sessions.close_session(&sess_b).unwrap();
    let sess_priv = open_and_wait(true).await;
    assert!(sessions.get_ssh_handle(&sess_priv).is_some());
    assert!(
        sessions
            .get_non_private_ssh_handle_for_host(&guarded_host.id)
            .is_none()
    );
    assert!(sessions.get_ssh_handle_for_host(&guarded_host.id).is_none());

    // Alt-screen guard verification on SessionBuffer
    let buf = SessionBuffer::new(DEFAULT_RING_CAPACITY);
    assert!(!buf.is_in_alt_screen());
    buf.push_output(b"\x1b[?1049hvim buffer", false);
    assert!(buf.is_in_alt_screen());
    buf.push_output(b"\x1b[?1049lback to shell", false);
    assert!(!buf.is_in_alt_screen());

    sessions.close_all();
}
