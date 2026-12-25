use std::collections::BTreeMap;
use std::net::TcpListener as StdTcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use flip_core::keychain::InMemoryKeychain;
use flip_core::mcp::client::{
    export_mcp_servers_json, health_check_mcp_server, import_mcp_servers_json,
    resolve_secret_placeholders,
};
use flip_core::mcp::config_gen::generate_client_config_snippet;
use flip_core::mcp::control::{McpApprovalDecision, McpApprovalKind, McpRuntime};
use flip_core::mcp::proxy::{FlipMcpProxy, probe_running_control, run_mcp_http_proxy};
use flip_core::mcp::store::McpServerInput;
use flip_core::mcp::{ControlFile, DEFAULT_MINIMAL_SCOPES, MAX_AUDIT_SUMMARY_BYTES};
use flip_core::paths::FlipPaths;
use flip_core::pf::PortForwardManager;
use flip_core::session::SessionManager;
use flip_core::sftp::SftpManager;
use flip_core::store::entities::{HostInput, IdentityInput, SshConfigData};
use flip_core::store::{Store, new_uuid_v7};
use rmcp::ServiceExt;
use rmcp::model::{
    CallToolRequestParams, ClientCapabilities, ClientConfig, Implementation,
    ReadResourceRequestParams, ResourceContents,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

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

async fn raw_http_status(port: u16, raw_request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}"))
        .await
        .expect("connect loopback control server");
    stream
        .write_all(raw_request.as_bytes())
        .await
        .expect("write raw HTTP");
    stream.flush().await.expect("flush raw HTTP");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read raw HTTP");
    let text = String::from_utf8_lossy(&resp).into_owned();
    let code = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (code, text)
}

#[tokio::test]
async fn m6_rmcp_duplex_e2e_auth_scopes_read_exec_truncation_danger_and_audit() {
    let tmp = TempDirGuard::new("m6e2e");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    // Seed sensitive identity + host so we can verify ZERO credential leakage across MCP tools & resources
    let password_sentinel = "SUPER_SECRET_SSH_PASS_998877";
    let proxy_pass_sentinel = "SUPER_SECRET_PROXY_PASS_445566";
    let ident = store
        .save_identity(&IdentityInput {
            id: None,
            label: "prod-ops".into(),
            username: "deploy".into(),
            password: Some(password_sentinel.into()),
            clear_password: false,
            ssh_key_id: None,
        })
        .unwrap();
    let _host = store
        .save_host(&HostInput {
            id: None,
            label: "prod-api-01".into(),
            address: "10.20.30.40".into(),
            port: 2222,
            group_id: None,
            ip_version: Some("ipv4".into()),
            os_name: Some("Ubuntu 24.04".into()),
            ssh_config: SshConfigData {
                username: Some("deploy".into()),
                identity_id: Some(ident.id.clone()),
                ..Default::default()
            },
            password: None,
            clear_password: false,
            proxy_password: Some(proxy_pass_sentinel.into()),
            clear_proxy_password: false,
            tags: vec!["prod".into(), "api".into()],
            ..Default::default()
        })
        .unwrap();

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

    // 1. Start loopback control server and verify atomic 0600 control.json
    let ctrl = mcp.start_control_server().await.unwrap();
    let ctrl_path = ControlFile::path_in(&paths.data_dir);
    assert!(ctrl_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&ctrl_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "control.json must have 0600 permissions");
    }

    // Health handshake reports server_enabled == false by default
    let (_cf, health) = probe_running_control(&paths.data_dir).await.unwrap();
    assert!(health.ok);
    assert!(!health.server_enabled);
    assert_eq!(health.port, Some(ctrl.port));

    // 2. Connect real official rmcp 3.15 Client <-> FlipMcpProxy ServerHandler over duplex stream
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let proxy = FlipMcpProxy::new_stdio(paths.data_dir.clone());
    let server_task = tokio::spawn(async move {
        let running = proxy.serve(server_io).await.expect("rmcp server serve");
        let _ = running.waiting().await;
    });

    let client_cfg = ClientConfig::new(
        ClientCapabilities::default(),
        Implementation::new("claude-test", "1.0.0"),
    );
    let client = client_cfg
        .serve(client_io)
        .await
        .expect("rmcp client connect");

    // 3. When MCP server is disabled (default), tool calls MUST fail with MCP_DISABLED
    let disabled_res = client
        .call_tool(tool_params("list_hosts", serde_json::json!({})))
        .await
        .unwrap();
    let (is_err, body) = extract_tool_json(&disabled_res);
    assert!(is_err);
    assert_eq!(body["code"], "MCP_DISABLED");

    // 4. Enable MCP Server with short approval timeout (1s) to test timeout deterministically
    let mut cfg = store.get_settings().unwrap();
    cfg.mcp.server_enabled = true;
    cfg.mcp.approval_policy = "strict".into();
    cfg.mcp.approval_timeout_secs = 1;
    store.save_settings(&cfg).unwrap();

    // 5. tools/list: >= 18 tools, config tools NOT exposed by default
    let listed = client.list_tools(None).await.unwrap();
    let tool_names: Vec<String> = listed.tools.iter().map(|t| t.name.to_string()).collect();
    assert!(
        tool_names.len() >= 18,
        "expected >=18 tools, got {}",
        tool_names.len()
    );
    assert!(tool_names.contains(&"list_hosts".to_string()));
    assert!(tool_names.contains(&"run_command".to_string()));
    assert!(!tool_names.contains(&"export_config".to_string()));
    assert!(!tool_names.contains(&"import_config".to_string()));

    // 6a. First connection with NO UI attached -> fast-fails with UNAUTHORIZED_CLIENT
    let no_ui_res = client
        .call_tool(tool_params("list_hosts", serde_json::json!({})))
        .await
        .unwrap();
    let (is_err, body) = extract_tool_json(&no_ui_res);
    assert!(is_err);
    assert_eq!(body["code"], "UNAUTHORIZED_CLIENT");

    // 6b. UI subscriber attached, but user never responds within 1s -> APPROVAL_TIMEOUT
    {
        let _silent_ui = mcp.subscribe_approvals();
        let timeout_res = client
            .call_tool(tool_params("list_hosts", serde_json::json!({})))
            .await
            .unwrap();
        let (is_err, body) = extract_tool_json(&timeout_res);
        assert!(is_err);
        assert_eq!(body["code"], "APPROVAL_TIMEOUT");
    }

    // Raise timeout to 10s for interactive approval steps
    cfg.mcp.approval_timeout_secs = 10;
    store.save_settings(&cfg).unwrap();

    // 7. Approve first connection with minimal default scopes (`hosts:read`, `sessions:read`)
    let mut rx_appr = mcp.subscribe_approvals();
    let mcp_for_auth = Arc::clone(&mcp);
    let auth_task = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(5), rx_appr.recv())
            .await
            .expect("approval event timeout")
            .expect("approval recv");
        match req.detail {
            McpApprovalKind::ClientAuthorize {
                caller,
                requested_tool,
                required_scope,
                suggested_scopes,
            } => {
                assert_eq!(caller.client_name, "claude-test");
                assert_eq!(requested_tool, "list_hosts");
                assert_eq!(required_scope, "hosts:read");
                let expected: Vec<String> = DEFAULT_MINIMAL_SCOPES
                    .iter()
                    .map(|s| s.to_string())
                    .collect();
                assert_eq!(suggested_scopes, expected);
                assert!(mcp_for_auth.respond_approval(
                    &req.request_id,
                    McpApprovalDecision {
                        approved: true,
                        granted_scopes: suggested_scopes,
                        allow_session_prefix: None,
                        trust_client_for_run: false,
                        ..Default::default()
                    },
                ));
            }
            other => panic!("expected ClientAuthorize, got {other:?}"),
        }
    });

    let hosts_res = client
        .call_tool(tool_params("list_hosts", serde_json::json!({})))
        .await
        .unwrap();
    auth_task.await.unwrap();
    let (is_err, hosts_val) = extract_tool_json(&hosts_res);
    assert!(!is_err, "list_hosts failed: {hosts_val}");
    let hosts_str = serde_json::to_string(&hosts_val).unwrap();
    assert!(hosts_str.contains("prod-api-01"));
    assert!(
        !hosts_str.contains(password_sentinel),
        "SSH password leaked!"
    );
    assert!(
        !hosts_str.contains(proxy_pass_sentinel),
        "Proxy password leaked!"
    );

    // 8. Resource read: flip://hosts (also zero credentials)
    let res_read = client
        .read_resource(ReadResourceRequestParams::new("flip://hosts"))
        .await
        .unwrap();
    let res_text = match &res_read.contents[0] {
        ResourceContents::TextResourceContents { text, .. } => text.clone(),
        _ => panic!("expected text resource"),
    };
    assert!(res_text.contains("prod-api-01"));
    assert!(!res_text.contains(password_sentinel));

    // 9. Calling write tool without scope -> SCOPE_DENIED
    let denied_scope = client
        .call_tool(tool_params("open_local_terminal", serde_json::json!({})))
        .await
        .unwrap();
    let (is_err, body) = extract_tool_json(&denied_scope);
    assert!(is_err);
    assert_eq!(body["code"], "SCOPE_DENIED");

    // 10. Grant sessions:write + sessions:exec in SQLite store
    let clients = store.list_mcp_clients().unwrap();
    assert_eq!(clients.len(), 1);
    let client_id = clients[0].id.clone();
    store
        .update_mcp_client_scopes(
            &client_id,
            &[
                "hosts:read".into(),
                "sessions:read".into(),
                "sessions:write".into(),
                "sessions:exec".into(),
            ],
        )
        .unwrap();

    // 11. open_local_terminal -> authorized by sessions:write, emits McpSessionOpenedEvent for MCP-badged tab
    let mut rx_sess_ev = mcp.subscribe_mcp_sessions();
    let open_res = client
        .call_tool(tool_params("open_local_terminal", serde_json::json!({})))
        .await
        .unwrap();
    let (is_err, open_val) = extract_tool_json(&open_res);
    assert!(!is_err, "open_local_terminal failed: {open_val}");
    let session_id = open_val["sessionId"].as_str().unwrap().to_string();

    let opened_ev = tokio::time::timeout(Duration::from_secs(3), rx_sess_ev.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(opened_ev.info.session_id, session_id);
    assert_eq!(opened_ev.client_name, "claude-test");

    // Give shell prompt a brief moment to settle
    tokio::time::sleep(Duration::from_millis(350)).await;

    // 12. First clean `run_command` -> ToolConfirm with can_allow_session_prefix=true -> approve with prefix "echo"
    let mut rx_appr3 = mcp.subscribe_approvals();
    let mcp_c = Arc::clone(&mcp);
    let run1_confirm = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(5), rx_appr3.recv())
            .await
            .unwrap()
            .unwrap();
        match req.detail {
            McpApprovalKind::ToolConfirm {
                tool,
                dangerous,
                has_metacharacters,
                can_allow_session_prefix,
                suggested_prefix,
                ..
            } => {
                assert_eq!(tool, "run_command");
                assert!(!dangerous);
                assert!(!has_metacharacters);
                assert!(can_allow_session_prefix);
                assert_eq!(suggested_prefix.as_deref(), Some("echo"));
                mcp_c.respond_approval(
                    &req.request_id,
                    McpApprovalDecision {
                        approved: true,
                        granted_scopes: vec![],
                        allow_session_prefix: Some("echo".into()),
                        trust_client_for_run: false,
                        ..Default::default()
                    },
                );
            }
            other => panic!("expected ToolConfirm, got {other:?}"),
        }
    });

    let run1_res = client
        .call_tool(tool_params(
            "run_command",
            serde_json::json!({
                "sessionId": session_id,
                "command": "echo FLIP_MCP_MARKER_ALPHA",
                "timeoutSecs": 8
            }),
        ))
        .await
        .unwrap();
    run1_confirm.await.unwrap();
    let (is_err, run1_val) = extract_tool_json(&run1_res);
    assert!(!is_err, "run_command #1 failed: {run1_val}");
    let run1_out = run1_val["output"].as_str().unwrap_or("");
    assert_eq!(
        run1_out, "FLIP_MCP_MARKER_ALPHA",
        "expected pure command output without wrapper echo or sentinels: {run1_val}"
    );
    assert!(!run1_out.contains("__FS_") && !run1_out.contains("__FE_"));

    // 13. Second clean `echo` command (long line exceeding default PTY width) runs WITHOUT re-prompting
    // and must return clean output with zero wrapped echo/sentinel leakage
    let long_payload = "FLIP_MCP_MARKER_BETA_".to_string() + &"x".repeat(120);
    let run2_res = client
        .call_tool(tool_params(
            "run_command",
            serde_json::json!({
                "sessionId": session_id,
                "command": format!("echo {long_payload}"),
                "timeoutSecs": 8
            }),
        ))
        .await
        .unwrap();
    let (is_err, run2_val) = extract_tool_json(&run2_res);
    assert!(!is_err, "run_command #2 failed: {run2_val}");
    let run2_out = run2_val["output"].as_str().unwrap_or("");
    assert_eq!(
        run2_out, long_payload,
        "expected clean wrapped long-command output without sentinel echo: {run2_val}"
    );
    assert!(
        !run2_out.contains("printf") && !run2_out.contains("__FS_") && !run2_out.contains("__FE_")
    );

    // 14. Shell metacharacter command MUST ignore prefix allowlist & force confirmation -> Decline -> USER_DECLINED
    let mut rx_appr4 = mcp.subscribe_approvals();
    let mcp_c = Arc::clone(&mcp);
    let meta_task = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(5), rx_appr4.recv())
            .await
            .unwrap()
            .unwrap();
        match req.detail {
            McpApprovalKind::ToolConfirm {
                has_metacharacters,
                can_allow_session_prefix,
                ..
            } => {
                assert!(has_metacharacters, "metacharacter must be flagged");
                assert!(
                    !can_allow_session_prefix,
                    "metacharacter command MUST NOT allow prefix allowlisting"
                );
                mcp_c.respond_approval(
                    &req.request_id,
                    McpApprovalDecision {
                        approved: false,
                        granted_scopes: vec![],
                        allow_session_prefix: None,
                        trust_client_for_run: false,
                        ..Default::default()
                    },
                );
            }
            other => panic!("expected ToolConfirm for metachar, got {other:?}"),
        }
    });
    let meta_res = client
        .call_tool(tool_params(
            "run_command",
            serde_json::json!({
                "sessionId": session_id,
                "command": "echo ok; id"
            }),
        ))
        .await
        .unwrap();
    meta_task.await.unwrap();
    let (is_err, meta_val) = extract_tool_json(&meta_res);
    assert!(is_err);
    assert_eq!(meta_val["code"], "USER_DECLINED");

    // 14b. Single `&` background operator AND blocked interpreter (`bash`) MUST disallow session prefix allowlisting
    let mut rx_appr_bg = mcp.subscribe_approvals();
    let mcp_c = Arc::clone(&mcp);
    let bg_task = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(5), rx_appr_bg.recv())
            .await
            .unwrap()
            .unwrap();
        match req.detail {
            McpApprovalKind::ToolConfirm {
                has_metacharacters,
                can_allow_session_prefix,
                ..
            } => {
                assert!(
                    has_metacharacters,
                    "single '&' must trigger has_metacharacters"
                );
                assert!(!can_allow_session_prefix);
                mcp_c.respond_approval(
                    &req.request_id,
                    McpApprovalDecision {
                        approved: false,
                        granted_scopes: vec![],
                        allow_session_prefix: None,
                        trust_client_for_run: false,
                        ..Default::default()
                    },
                );
            }
            other => panic!("expected ToolConfirm for '&', got {other:?}"),
        }
    });
    let bg_res = client
        .call_tool(tool_params(
            "run_command",
            serde_json::json!({
                "sessionId": session_id,
                "command": "echo hi & id"
            }),
        ))
        .await
        .unwrap();
    bg_task.await.unwrap();
    let (is_err, bg_val) = extract_tool_json(&bg_res);
    assert!(is_err);
    assert_eq!(bg_val["code"], "USER_DECLINED");

    let mut rx_appr_sh = mcp.subscribe_approvals();
    let mcp_c = Arc::clone(&mcp);
    let sh_task = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(5), rx_appr_sh.recv())
            .await
            .unwrap()
            .unwrap();
        match req.detail {
            McpApprovalKind::ToolConfirm {
                can_allow_session_prefix,
                suggested_prefix,
                ..
            } => {
                assert!(
                    !can_allow_session_prefix && suggested_prefix.is_none(),
                    "shell/interpreter binaries like bash MUST NEVER be allowlistable"
                );
                mcp_c.respond_approval(
                    &req.request_id,
                    McpApprovalDecision {
                        approved: false,
                        granted_scopes: vec![],
                        allow_session_prefix: Some("bash".into()),
                        trust_client_for_run: false,
                        ..Default::default()
                    },
                );
            }
            other => panic!("expected ToolConfirm for bash, got {other:?}"),
        }
    });
    let sh_res = client
        .call_tool(tool_params(
            "run_command",
            serde_json::json!({
                "sessionId": session_id,
                "command": "bash -c whoami"
            }),
        ))
        .await
        .unwrap();
    sh_task.await.unwrap();
    let (is_err, sh_val) = extract_tool_json(&sh_res);
    assert!(is_err);
    assert_eq!(sh_val["code"], "USER_DECLINED");

    // 15. Dangerous command MUST require confirmation & forbid allowlisting -> Decline -> USER_DECLINED
    let mut rx_appr5 = mcp.subscribe_approvals();
    let mcp_c = Arc::clone(&mcp);
    let danger_task = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(5), rx_appr5.recv())
            .await
            .unwrap()
            .unwrap();
        match req.detail {
            McpApprovalKind::ToolConfirm {
                dangerous,
                can_allow_session_prefix,
                ..
            } => {
                assert!(dangerous, "dangerous command must be flagged");
                assert!(!can_allow_session_prefix);
                mcp_c.respond_approval(
                    &req.request_id,
                    McpApprovalDecision {
                        approved: false,
                        granted_scopes: vec![],
                        allow_session_prefix: None,
                        trust_client_for_run: false,
                        ..Default::default()
                    },
                );
            }
            other => panic!("expected ToolConfirm for danger, got {other:?}"),
        }
    });
    let danger_res = client
        .call_tool(tool_params(
            "run_command",
            serde_json::json!({
                "sessionId": session_id,
                "command": "rm -rf /tmp/flip-never-delete-this"
            }),
        ))
        .await
        .unwrap();
    danger_task.await.unwrap();
    let (is_err, danger_val) = extract_tool_json(&danger_res);
    assert!(is_err);
    assert_eq!(danger_val["code"], "USER_DECLINED");

    // 16. `send_input` MUST require confirmation and MUST NEVER allow prefix allowlisting
    let mut rx_appr6 = mcp.subscribe_approvals();
    let mcp_c = Arc::clone(&mcp);
    let send_task = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(5), rx_appr6.recv())
            .await
            .unwrap()
            .unwrap();
        match req.detail {
            McpApprovalKind::ToolConfirm {
                tool,
                can_allow_session_prefix,
                ..
            } => {
                assert_eq!(tool, "send_input");
                assert!(!can_allow_session_prefix);
                mcp_c.respond_approval(
                    &req.request_id,
                    McpApprovalDecision {
                        approved: false,
                        granted_scopes: vec![],
                        allow_session_prefix: None,
                        trust_client_for_run: false,
                        ..Default::default()
                    },
                );
            }
            other => panic!("expected ToolConfirm for send_input, got {other:?}"),
        }
    });
    let send_res = client
        .call_tool(tool_params(
            "send_input",
            serde_json::json!({
                "sessionId": session_id,
                "data": "echo raw\n"
            }),
        ))
        .await
        .unwrap();
    send_task.await.unwrap();
    let (is_err, send_val) = extract_tool_json(&send_res);
    assert!(is_err);
    assert_eq!(send_val["code"], "USER_DECLINED");

    // 17. Output truncation (`read_terminal_output` with tiny maxBytes -> truncated=true)
    let tail_res = client
        .call_tool(tool_params(
            "read_terminal_output",
            serde_json::json!({
                "sessionId": session_id,
                "maxLines": 50,
                "maxBytes": 16
            }),
        ))
        .await
        .unwrap();
    let (is_err, tail_val) = extract_tool_json(&tail_res);
    assert!(!is_err, "read_terminal_output failed: {tail_val}");
    assert_eq!(
        tail_val["truncated"], true,
        "expected truncated=true: {tail_val}"
    );
    assert!(
        tail_val["output"].as_str().unwrap_or("").len() <= 16,
        "truncated output exceeded maxBytes: {tail_val}"
    );

    // 17b. Cluster `broadcast_command` across 2 live PTY sessions:
    //   (a) parallel execution groups identical outputs cleanly (`allIdentical=true`)
    //   (b) canary + failFast halts immediately after node #0 fails and skips node #1
    let session2 = sessions
        .create_local_session(flip_core::pty::LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            ..Default::default()
        })
        .unwrap();
    let session_id_2 = session2.session_id.clone();
    tokio::time::sleep(Duration::from_millis(250)).await;

    let mut rx_appr_bc1 = mcp.subscribe_approvals();
    let mcp_c = Arc::clone(&mcp);
    let bc1_task = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(5), rx_appr_bc1.recv())
            .await
            .unwrap()
            .unwrap();
        match req.detail {
            McpApprovalKind::ToolConfirm { tool, .. } => {
                assert_eq!(tool, "broadcast_command");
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
            }
            other => panic!("expected broadcast_command ToolConfirm, got {other:?}"),
        }
    });
    let bc_ok_res = client
        .call_tool(tool_params(
            "broadcast_command",
            serde_json::json!({
                "sessionIds": [session_id, session_id_2, session_id],
                "command": "echo CLUSTER_BROADCAST_OK",
                "strategy": "parallel",
                "bringToFront": false,
                "timeoutSecs": 8
            }),
        ))
        .await
        .unwrap();
    bc1_task.await.unwrap();
    let (is_err, bc_ok_val) = extract_tool_json(&bc_ok_res);
    assert!(!is_err, "broadcast_command parallel failed: {bc_ok_val}");
    assert_eq!(bc_ok_val["summary"]["total"], 2);
    assert_eq!(bc_ok_val["summary"]["targetTotal"], 2);
    assert_eq!(bc_ok_val["summary"]["succeeded"], 2);
    assert_eq!(bc_ok_val["summary"]["failedHosts"], 0);
    assert_eq!(bc_ok_val["summary"]["truncated"], 0);
    assert_eq!(bc_ok_val["summary"]["allComplete"], true);
    assert_eq!(bc_ok_val["summary"]["allIdentical"], true);
    assert_eq!(bc_ok_val["summary"]["uniqueOutputGroups"], 1);
    assert_eq!(bc_ok_val["outputGroups"][0]["count"], 2);
    assert_eq!(bc_ok_val["outputGroups"][0]["truncated"], false);
    assert_eq!(
        bc_ok_val["outputGroups"][0]["sampleOutput"],
        "CLUSTER_BROADCAST_OK"
    );
    assert_eq!(bc_ok_val["outliers"].as_array().unwrap().len(), 0);
    assert_eq!(bc_ok_val["truncatedHosts"].as_array().unwrap().len(), 0);

    let mut rx_appr_bc2 = mcp.subscribe_approvals();
    let mcp_c = Arc::clone(&mcp);
    let bc2_task = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(5), rx_appr_bc2.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(req.detail, McpApprovalKind::ToolConfirm { .. }));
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
    let bc_canary_res = client
        .call_tool(tool_params(
            "broadcast_command",
            serde_json::json!({
                "sessionIds": [session_id, session_id_2],
                "command": "false",
                "strategy": "canary",
                "failFast": true,
                "bringToFront": false,
                "timeoutSecs": 8
            }),
        ))
        .await
        .unwrap();
    bc2_task.await.unwrap();
    let (is_err, bc_canary_val) = extract_tool_json(&bc_canary_res);
    assert!(
        !is_err,
        "broadcast_command canary call errored: {bc_canary_val}"
    );
    assert_eq!(bc_canary_val["summary"]["total"], 1);
    assert_eq!(bc_canary_val["summary"]["targetTotal"], 2);
    assert_eq!(bc_canary_val["summary"]["failed"], 1);
    assert_eq!(bc_canary_val["summary"]["skipped"], 1);
    assert_eq!(bc_canary_val["summary"]["allComplete"], false);
    assert_eq!(bc_canary_val["summary"]["allIdentical"], false);
    assert_eq!(bc_canary_val["summary"]["abortedByFailFast"], true);
    assert_eq!(bc_canary_val["skipped"][0]["sessionId"], session_id_2);

    // 18. Audit log records every call with <= 1 KiB redacted summary and ZERO secrets
    let audits = store.list_mcp_audit_logs(100).unwrap();
    assert!(
        audits.len() >= 6,
        "expected >=6 audit rows, got {}",
        audits.len()
    );
    for row in &audits {
        assert!(row.params_summary.len() <= MAX_AUDIT_SUMMARY_BYTES);
        assert!(!row.params_summary.contains(password_sentinel));
        assert!(!row.params_summary.contains(proxy_pass_sentinel));
    }
    assert!(
        audits
            .iter()
            .any(|r| r.tool == "list_hosts" && r.result_status == "ok")
    );
    assert!(
        audits
            .iter()
            .any(|r| r.tool == "run_command" && r.result_status.contains("USER_DECLINED")),
        "expected declined run_command in audit log: {audits:?}"
    );

    // 19. Revoke client -> next call requires fresh authorization (and fails when declined)
    store.revoke_mcp_client(&client_id).unwrap();
    let mut rx_appr7 = mcp.subscribe_approvals();
    let mcp_c = Arc::clone(&mcp);
    let rev_task = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(5), rx_appr7.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            req.detail,
            McpApprovalKind::ClientAuthorize { .. }
        ));
        mcp_c.respond_approval(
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
    let after_revoke = client
        .call_tool(tool_params("list_hosts", serde_json::json!({})))
        .await
        .unwrap();
    rev_task.await.unwrap();
    let (is_err, rev_val) = extract_tool_json(&after_revoke);
    assert!(is_err);
    assert_eq!(rev_val["code"], "USER_DECLINED");

    // 20. Clean teardown removes control.json
    let _ = client.cancel().await;
    server_task.abort();
    sessions.close_all();
    mcp.stop_control_server();
    assert!(
        !ctrl_path.exists(),
        "control.json must be removed on clean stop"
    );
}

#[tokio::test]
async fn m6_loopback_http_security_external_client_and_config_gen() {
    let tmp = TempDirGuard::new("m6sec");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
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

    let ctrl = mcp.start_control_server().await.unwrap();

    // 1. Loopback control plane HTTP security checks (Host / Origin / constant-time Bearer)
    let (code_origin, _) = raw_http_status(
        ctrl.port,
        &format!(
            "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            ctrl.port, ctrl.token
        ),
    )
    .await;
    assert_eq!(
        code_origin, 403,
        "external browser Origin must be rejected 403"
    );

    let (code_host, _) = raw_http_status(
        ctrl.port,
        &format!(
            "GET /v1/health HTTP/1.1\r\nHost: attacker.example:{}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            ctrl.port, ctrl.token
        ),
    )
    .await;
    assert_eq!(
        code_host, 403,
        "non-loopback Host (DNS rebinding) must be rejected 403"
    );

    // CR regression: suffix-spoofing Origin/Host and missing Host header MUST be rejected 403
    for spoofed_origin in [
        "http://localhost.evil.com",
        "http://127.0.0.1.nip.io",
        "https://localhost.attacker.test:8443",
        "http://[::1].evil.com",
    ] {
        let (code_spoof, _) = raw_http_status(
            ctrl.port,
            &format!(
                "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {spoofed_origin}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
                ctrl.port, ctrl.token
            ),
        )
        .await;
        assert_eq!(
            code_spoof, 403,
            "spoofed Origin '{spoofed_origin}' MUST be rejected 403"
        );
    }

    let (code_v6_spoof, _) = raw_http_status(
        ctrl.port,
        &format!(
            "GET /v1/health HTTP/1.1\r\nHost: [::1].evil.com:{}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            ctrl.port, ctrl.token
        ),
    )
    .await;
    assert_eq!(
        code_v6_spoof, 403,
        "spoofed [::1].evil.com Host must be rejected 403"
    );

    let (code_no_host, _) = raw_http_status(
        ctrl.port,
        &format!(
            "GET /v1/health HTTP/1.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            ctrl.token
        ),
    )
    .await;
    assert_eq!(
        code_no_host, 403,
        "missing Host header must be rejected 403"
    );

    let (code_bad_tok, _) = raw_http_status(
        ctrl.port,
        &format!(
            "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer deadbeef\r\nConnection: close\r\n\r\n",
            ctrl.port
        ),
    )
    .await;
    assert_eq!(code_bad_tok, 401, "wrong Bearer token must be rejected 401");

    let (code_ok, body_ok) = raw_http_status(
        ctrl.port,
        &format!(
            "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            ctrl.port, ctrl.token
        ),
    )
    .await;
    assert_eq!(code_ok, 200);
    assert!(body_ok.contains("\"ok\":true"));

    // 2. Non-loopback `--http 0.0.0.0:...` MUST be hard-rejected
    let non_loopback_err = run_mcp_http_proxy(paths.data_dir.clone(), "0.0.0.0:49123").await;
    assert!(non_loopback_err.is_err());

    // 3. External MCP Server (`mcp_servers`) validation + `${secret:NAME}` vault reference resolution
    let bad_http = store.save_mcp_server(&McpServerInput {
        id: None,
        name: "bad-remote-http".into(),
        transport: "streamable_http".into(),
        command: None,
        args: vec![],
        env_refs: BTreeMap::new(),
        url: Some("http://remote.example.com/mcp".into()),
        auth_ref: None,
        enabled: true,
    });
    assert!(
        bad_http.is_err(),
        "non-loopback plaintext HTTP remote server must be rejected"
    );

    let spoofed_http = store.save_mcp_server(&McpServerInput {
        id: None,
        name: "spoofed-localhost".into(),
        transport: "streamable_http".into(),
        command: None,
        args: vec![],
        env_refs: BTreeMap::new(),
        url: Some("http://localhost.evil.com/mcp".into()),
        auth_ref: None,
        enabled: true,
    });
    assert!(
        spoofed_http.is_err(),
        "suffix-spoofed http://localhost.evil.com MUST be rejected"
    );

    let vault_secret_val = "SK_LIVE_SECRET_99999_NEVER_IN_SQLITE";
    store
        .set_secret("DEMO_API_TOKEN", vault_secret_val.as_bytes())
        .unwrap();
    let resolved = resolve_secret_placeholders(&store, "Bearer ${secret:DEMO_API_TOKEN}").unwrap();
    assert_eq!(resolved.as_str(), format!("Bearer {vault_secret_val}"));

    // Import Claude/Cursor JSON with raw secret env -> MUST scrub to `${secret:OPENAI_API_KEY}` with warning!
    let raw_import = r#"{
        "mcpServers": {
            "demo-stdio": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-everything"],
                "env": {
                    "OPENAI_API_KEY": "sk-raw-plaintext-should-not-persist",
                    "LOG_LEVEL": "info"
                }
            }
        }
    }"#;
    let (imported_count, warnings) = import_mcp_servers_json(&store, raw_import).unwrap();
    assert_eq!(imported_count, 1);
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("${secret:OPENAI_API_KEY}"));

    let exported = export_mcp_servers_json(&store).unwrap();
    assert!(exported.contains("${secret:OPENAI_API_KEY}"));
    assert!(!exported.contains("sk-raw-plaintext-should-not-persist"));

    // Verify SQLite file contains zero plaintext of either secret
    let db_bytes = std::fs::read(&paths.db_path).unwrap();
    assert!(
        !db_bytes
            .windows(vault_secret_val.len())
            .any(|w| w == vault_secret_val.as_bytes())
    );
    let leaked_raw = b"sk-raw-plaintext-should-not-persist";
    assert!(!db_bytes.windows(leaked_raw.len()).any(|w| w == leaked_raw));

    // 4. End-to-end loopback Streamable HTTP health check against live `run_mcp_http_proxy`
    let mut cfg = store.get_settings().unwrap();
    cfg.mcp.server_enabled = true;
    store.save_settings(&cfg).unwrap();

    // Pick a free loopback port
    let ephemeral = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = ephemeral.local_addr().unwrap().port();
    drop(ephemeral);
    let http_addr = format!("127.0.0.1:{http_port}");
    let dd_clone = paths.data_dir.clone();
    let http_addr_clone = http_addr.clone();
    let http_proxy_task = tokio::spawn(async move {
        let _ = run_mcp_http_proxy(dd_clone, &http_addr_clone).await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    store
        .set_secret("LOOPBACK_MCP_TOKEN", ctrl.token.as_bytes())
        .unwrap();
    let http_srv = store
        .save_mcp_server(&McpServerInput {
            id: None,
            name: "flip-local-http".into(),
            transport: "streamable_http".into(),
            command: None,
            args: vec![],
            env_refs: BTreeMap::new(),
            url: Some(format!("http://{http_addr}/mcp")),
            auth_ref: Some("Bearer ${secret:LOOPBACK_MCP_TOKEN}".into()),
            enabled: true,
        })
        .unwrap();

    let health_rep = health_check_mcp_server(&store, &http_srv.id).await.unwrap();
    assert!(
        health_rep.ok,
        "loopback Streamable HTTP health check failed: {health_rep:?}"
    );
    assert_eq!(health_rep.remote_server_name.as_deref(), Some("flip"));
    assert!(health_rep.tools.len() >= 18);

    // CR regression: wrong Bearer token against loopback Streamable HTTP MUST report ok=false (not false positive!)
    store
        .set_secret("WRONG_MCP_TOKEN", b"invalid-token-xyz")
        .unwrap();
    let bad_auth_srv = store
        .save_mcp_server(&McpServerInput {
            id: None,
            name: "flip-local-http-bad-auth".into(),
            transport: "streamable_http".into(),
            command: None,
            args: vec![],
            env_refs: BTreeMap::new(),
            url: Some(format!("http://{http_addr}/mcp")),
            auth_ref: Some("Bearer ${secret:WRONG_MCP_TOKEN}".into()),
            enabled: true,
        })
        .unwrap();
    let bad_rep = health_check_mcp_server(&store, &bad_auth_srv.id)
        .await
        .unwrap();
    assert!(
        !bad_rep.ok,
        "HTTP 401 MUST report health ok=false, got {bad_rep:?}"
    );
    assert!(bad_rep.error.as_deref().unwrap_or("").contains("401"));

    http_proxy_task.abort();

    // 5. Config snippet generator for all 4 clients (zero secrets embedded)
    for client_name in ["claude", "cursor", "codex", "vscode"] {
        let snip = generate_client_config_snippet(client_name).unwrap();
        assert_eq!(snip.client, client_name);
        assert!(snip.snippet.contains("mcp"));
        assert!(snip.snippet.contains("--stdio"));
        assert!(!snip.snippet.contains(&ctrl.token));
    }
    assert!(generate_client_config_snippet("unsupported-xyz").is_err());

    mcp.stop_control_server();
}

#[tokio::test]
async fn smart_policy_gates_readonly_classifier_bypass_vectors_end_to_end() {
    let tmp = TempDirGuard::new("m6smart");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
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

    // Enable MCP server with default `smart` approval policy
    let mut cfg = store.get_settings().unwrap();
    cfg.mcp.server_enabled = true;
    cfg.mcp.approval_policy = "smart".into();
    cfg.mcp.approval_timeout_secs = 5;
    store.save_settings(&cfg).unwrap();

    // Connect rmcp client to FlipMcpProxy over duplex stream
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let proxy = FlipMcpProxy::new_stdio(paths.data_dir.clone());
    let server_task = tokio::spawn(async move {
        let running = proxy.serve(server_io).await.expect("rmcp server serve");
        let _ = running.waiting().await;
    });
    let client_cfg = ClientConfig::new(
        ClientCapabilities::default(),
        Implementation::new("smart-regression-test", "1.0.0"),
    );
    let client = client_cfg
        .serve(client_io)
        .await
        .expect("rmcp client connect");

    // Authorize client once with sessions:write + sessions:exec
    let mut rx_auth = mcp.subscribe_approvals();
    let mcp_auth = Arc::clone(&mcp);
    let auth_task = tokio::spawn(async move {
        let req = tokio::time::timeout(Duration::from_secs(5), rx_auth.recv())
            .await
            .expect("auth event timeout")
            .expect("auth event recv");
        mcp_auth.respond_approval(
            &req.request_id,
            McpApprovalDecision {
                approved: true,
                granted_scopes: vec![
                    "hosts:read".into(),
                    "sessions:read".into(),
                    "sessions:write".into(),
                    "sessions:exec".into(),
                ],
                ..Default::default()
            },
        );
    });
    let list_res = client
        .call_tool(tool_params("list_hosts", serde_json::json!({})))
        .await
        .unwrap();
    auth_task.await.unwrap();
    let (is_err, _) = extract_tool_json(&list_res);
    assert!(
        !is_err,
        "list_hosts should succeed after client authorization"
    );

    // Open a local PTY session
    let open_res = client
        .call_tool(tool_params("open_local_terminal", serde_json::json!({})))
        .await
        .unwrap();
    let (is_err, open_val) = extract_tool_json(&open_res);
    assert!(!is_err, "open_local_terminal failed: {open_val}");
    let session_id = open_val["sessionId"].as_str().unwrap().to_string();
    tokio::time::sleep(Duration::from_millis(350)).await;

    // Attach a UI subscriber that declines every ToolConfirm request
    let mut rx_decline = mcp.subscribe_approvals();
    let mcp_decline = Arc::clone(&mcp);
    let decline_task = tokio::spawn(async move {
        while let Ok(req) = rx_decline.recv().await {
            if matches!(req.detail, McpApprovalKind::ToolConfirm { .. }) {
                mcp_decline.respond_approval(
                    &req.request_id,
                    McpApprovalDecision {
                        approved: false,
                        ..Default::default()
                    },
                );
            }
        }
    });

    let canary_control = tmp.0.join("canary_control");
    let canary_env = tmp.0.join("canary_env");
    let canary_awk = tmp.0.join("canary_awk");
    let canary_procsub = tmp.0.join("canary_procsub");
    let canary_sort = tmp.0.join("canary_sort");
    let canary_find = tmp.0.join("canary_find");
    let canary_git = tmp.0.join("canary_git");

    let vectors: Vec<(&str, String, Option<&PathBuf>)> = vec![
        (
            "control touch",
            format!("touch {}", canary_control.display()),
            Some(&canary_control),
        ),
        (
            "env exec",
            format!("env touch {}", canary_env.display()),
            Some(&canary_env),
        ),
        (
            "awk system",
            format!(
                "awk 'BEGIN {{ system(\"touch {}\") }}'",
                canary_awk.display()
            ),
            Some(&canary_awk),
        ),
        (
            "process substitution",
            format!("cat <(touch {})", canary_procsub.display()),
            Some(&canary_procsub),
        ),
        (
            "sort -o",
            format!("sort -o {} /dev/null", canary_sort.display()),
            Some(&canary_sort),
        ),
        (
            "find -fprint0",
            format!("find /tmp -maxdepth 0 -fprint0 {}", canary_find.display()),
            Some(&canary_find),
        ),
        (
            "git diff --output",
            format!("git diff --output={}", canary_git.display()),
            Some(&canary_git),
        ),
        (
            "LD_PRELOAD override",
            "LD_PRELOAD=/tmp/nonexistent.so ls".to_string(),
            None,
        ),
    ];

    for (label, cmd, canary) in vectors {
        let res = client
            .call_tool(tool_params(
                "run_command",
                serde_json::json!({
                    "sessionId": session_id,
                    "command": cmd,
                    "timeoutSecs": 5
                }),
            ))
            .await
            .unwrap();
        let (is_err, body) = extract_tool_json(&res);
        assert!(
            is_err,
            "vector '{label}' MUST NOT auto-approve in smart mode: {body}"
        );
        assert_eq!(
            body["code"], "USER_DECLINED",
            "vector '{label}' must require UI confirmation and fail with USER_DECLINED: {body}"
        );
        if let Some(path) = canary {
            assert!(
                !path.exists(),
                "vector '{label}' MUST NOT create canary file {}",
                path.display()
            );
        }
    }

    // Positive control: a genuinely safe read-only command auto-approves without hitting the UI
    let safe_res = client
        .call_tool(tool_params(
            "run_command",
            serde_json::json!({
                "sessionId": session_id,
                "command": "echo FLIP_SMART_READONLY_OK",
                "timeoutSecs": 8
            }),
        ))
        .await
        .unwrap();
    let (is_err, safe_val) = extract_tool_json(&safe_res);
    assert!(
        !is_err,
        "safe readonly command should auto-approve in smart mode: {safe_val}"
    );
    assert_eq!(
        safe_val["output"].as_str().unwrap_or(""),
        "FLIP_SMART_READONLY_OK"
    );

    decline_task.abort();
    drop(client);
    server_task.abort();
    mcp.stop_control_server();
}
