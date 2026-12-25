use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use flip_core::cluster::command::ClusterLensKind;
use flip_core::cluster::runner::{ClusterManager, ClusterRunRequest};
use flip_core::cluster::structured::{
    ClusterCsvExportMode, StructuredRowSeverity, export_cluster_report_csv,
};
use flip_core::cluster::{
    ClusterActor, ClusterExecMode, ClusterHostStatus, ClusterOperationKind, ClusterParseStatus,
    ClusterStrategy, FrozenTargetSet,
};
use flip_core::keychain::InMemoryKeychain;
use flip_core::mcp::control::{McpApprovalDecision, McpApprovalKind, McpRuntime};
use flip_core::mcp::proxy::FlipMcpProxy;
use flip_core::paths::FlipPaths;
use flip_core::pf::PortForwardManager;
use flip_core::session::SessionManager;
use flip_core::sftp::SftpManager;
use flip_core::store::entities::{GroupInput, HostEnvironment, HostInput, SshConfigData};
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

#[derive(Clone)]
struct MockM4Server {
    node_tag: String,
    response_fn: Arc<dyn Fn(&str) -> String + Send + Sync>,
}

struct MockM4Handler {
    response_fn: Arc<dyn Fn(&str) -> String + Send + Sync>,
}

impl server::Server for MockM4Server {
    type Handler = MockM4Handler;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self::Handler {
        let _ = &self.node_tag;
        MockM4Handler {
            response_fn: Arc::clone(&self.response_fn),
        }
    }
}

impl server::Handler for MockM4Handler {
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
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data);
        let _ = session.channel_success(channel);
        let payload = (self.response_fn)(&cmd);
        let _ = session.data(channel, payload.into_bytes());
        let _ = session.exit_status_request(channel, 0);
        let _ = session.eof(channel);
        let _ = session.close(channel);
        Ok(())
    }
}

async fn start_mock_m4_server(
    dir: &Path,
    tag: &str,
    response_fn: impl Fn(&str) -> String + Send + Sync + 'static,
) -> u16 {
    let key_path = dir.join(format!("mock_m4_{tag}_ed25519"));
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

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_fn = Arc::new(response_fn);
    let tag_s = tag.to_string();
    tokio::spawn(async move {
        let mut srv = MockM4Server {
            node_tag: tag_s,
            response_fn: srv_fn,
        };
        let _ = srv.run_on_socket(config, &listener).await;
    });
    port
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
async fn v4_m4_structured_parsing_decoupling_truncation_exclusion_redaction_and_history_isolation()
{
    let dir = TempDirGuard::new("v4m4-struct");

    let p1 = start_mock_m4_server(&dir.0, "n1", |cmd| {
        if cmd.starts_with("df ") {
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
             /dev/sda1 104857600 47185920 57671680 45% /\n"
                .into()
        } else if cmd.contains("secret-json") {
            "{\"service\":\"api\",\"token\":\"sk-proj-AAAAAAAAAAAAAAAAAAAAAAAA11111111\"}\n".into()
        } else {
            "plain freeform output\n".into()
        }
    })
    .await;

    let p2 = start_mock_m4_server(&dir.0, "n2", |cmd| {
        if cmd.starts_with("df ") {
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
             /dev/sda1 104857600 47185920 57671680 45% /\n\
             /dev/sdb1 104857600 98566144 6291456 94% /var/lib/docker\n\
             tmpfs 4096000 4055040 40960 99% /run\n"
                .into()
        } else if cmd.contains("secret-json") {
            "{\"service\":\"api\",\"token\":\"sk-proj-BBBBBBBBBBBBBBBBBBBBBBBB22222222\"}\n".into()
        } else {
            "plain freeform output\n".into()
        }
    })
    .await;

    let p3 = start_mock_m4_server(&dir.0, "n3", |cmd| {
        if cmd.starts_with("df ") {
            // Emit > 4 KiB to force head truncation when max_bytes_per_host = 2048
            let mut s = String::from(
                "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                 /dev/sda1 104857600 47185920 57671680 45% /\n",
            );
            for i in 0..80 {
                s.push_str(&format!(
                    "/dev/loop{i} 10000 5000 5000 50% /mnt/vol-{i:03}\n"
                ));
            }
            s
        } else {
            "plain freeform output\n".into()
        }
    })
    .await;

    let paths = FlipPaths::from_data_dir(dir.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let sessions = Arc::new(SessionManager::new());
    let cluster = Arc::new(ClusterManager::new());

    let mk_host = |label: &str, port: u16| {
        store
            .save_host(&HostInput {
                label: label.into(),
                address: "127.0.0.1".into(),
                port,
                environment: Some(HostEnvironment::Staging),
                password: Some("testpw".into()),
                ssh_config: SshConfigData {
                    username: Some("tester".into()),
                    strict_host_key_checking: Some(false),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap()
    };

    let h1 = mk_host("node-01", p1);
    let h2 = mk_host("node-02", p2);
    let h3 = mk_host("node-trunc", p3);

    // 1. `df -Pk` with 1 truncated host -> truncated host excluded from structured table!
    let set_3 = Arc::new(
        FrozenTargetSet::from_hosts(&store, &[h1.clone(), h2.clone(), h3.clone()]).unwrap(),
    );
    let out_df = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            set_3,
            ClusterRunRequest {
                task_id: Some("m4-df-task".into()),
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "df -Pk".into(),
                exec_mode: ClusterExecMode::ExecOnly,
                allow_pty_fallback: false,
                on_demand_connect: true,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                max_concurrency: 4,
                per_host_timeout: Duration::from_secs(10),
                total_deadline: None,
                max_bytes_per_host: 1024,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;

    assert!(!out_df.report.summary.all_complete);
    assert_eq!(
        out_df.report.summary.parse_status,
        ClusterParseStatus::Parsed
    );
    assert_eq!(
        out_df.report.results[2].status,
        ClusterHostStatus::Succeeded
    );
    assert!(out_df.report.results[2].truncated);
    assert_eq!(
        out_df.report.results[2].parse_status,
        ClusterParseStatus::SkippedIncomplete
    );
    let table = out_df
        .report
        .structured
        .as_ref()
        .expect("structured df table");
    assert_eq!(table.lens, ClusterLensKind::DiskUsage);
    assert_eq!(table.parsed_host_count, 2);
    assert_eq!(table.skipped_incomplete_hosts, vec!["node-trunc"]);
    assert_eq!(table.anomaly_row_count, 1);
    assert!(
        table
            .rows
            .iter()
            .any(|r| r.host_label == "node-02" && r.severity == StructuredRowSeverity::Danger)
    );
    assert!(!table.rows.iter().any(|r| r.host_label == "node-trunc"));

    // 2. Unparseable complete command -> `allComplete == true` AND `parseStatus == FallbackRaw` (decoupled!)
    let set_2 = Arc::new(FrozenTargetSet::from_hosts(&store, &[h1.clone(), h2.clone()]).unwrap());
    let out_raw = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&set_2),
            ClusterRunRequest {
                task_id: Some("m4-raw-task".into()),
                owner_window: "win-secondary".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "win-secondary".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "echo plain".into(),
                exec_mode: ClusterExecMode::ExecOnly,
                allow_pty_fallback: false,
                on_demand_connect: true,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                max_concurrency: 4,
                per_host_timeout: Duration::from_secs(10),
                total_deadline: None,
                max_bytes_per_host: 64 * 1024,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    assert!(out_raw.report.summary.all_complete);
    assert!(out_raw.report.summary.all_identical);
    assert_eq!(
        out_raw.report.summary.parse_status,
        ClusterParseStatus::FallbackRaw
    );
    assert!(out_raw.report.structured.is_none());

    // 3. Window isolation in history: "main" only sees `m4-df-task`, "win-secondary" only sees `m4-raw-task`
    assert_eq!(cluster.history().list_for_window("main").len(), 1);
    assert_eq!(
        cluster.history().list_for_window("main")[0].task_id,
        "m4-df-task"
    );
    assert_eq!(cluster.history().list_for_window("win-secondary").len(), 1);
    assert_eq!(cluster.history().clear_for_window("win-secondary"), 1);
    assert_eq!(cluster.history().list_for_window("win-secondary").len(), 0);
    assert_eq!(cluster.history().list_for_window("main").len(), 1);

    // 4. Two hosts returning JSON with DIFFERENT API keys -> pre-redaction compare marks NOT identical,
    //    AND structured cells are strictly redacted!
    let out_sec = cluster
        .run_task(
            Arc::clone(&store),
            Arc::clone(&sessions),
            set_2,
            ClusterRunRequest {
                task_id: Some("m4-sec-task".into()),
                owner_window: "main".into(),
                actor: ClusterActor::HumanGui {
                    owner_window: "main".into(),
                },
                op_kind: ClusterOperationKind::CommandExec,
                command: "cat /etc/secret-json".into(),
                exec_mode: ClusterExecMode::ExecOnly,
                allow_pty_fallback: false,
                on_demand_connect: true,
                accept_new_host_keys: false,
                strategy: ClusterStrategy::Parallel,
                fail_fast: false,
                max_concurrency: 4,
                per_host_timeout: Duration::from_secs(10),
                total_deadline: None,
                max_bytes_per_host: 64 * 1024,
                strip_ansi: true,
                task_auth: None,
            },
            None,
        )
        .await;
    assert!(out_sec.report.summary.all_complete);
    assert!(!out_sec.report.summary.all_identical);
    let sec_tbl = out_sec
        .report
        .structured
        .as_ref()
        .expect("json structured table");
    assert_eq!(sec_tbl.lens, ClusterLensKind::JsonDocument);
    let csv = export_cluster_report_csv(&out_sec.report, ClusterCsvExportMode::Structured);
    assert!(!csv.contains("sk-proj-AAAA"));
    assert!(!csv.contains("sk-proj-BBBB"));
}

#[tokio::test]
async fn v4_m4_mcp_broadcast_command_includes_structured_table_for_docker_ndjson() {
    let dir = TempDirGuard::new("v4m4-mcp");
    let p_docker = start_mock_m4_server(&dir.0, "docker", |_cmd| {
        "{\"ID\":\"1111222233334444\",\"Names\":\"web\",\"Image\":\"nginx:1.25\",\"State\":\"running\",\"Status\":\"Up 3 hours (healthy)\",\"Ports\":\"80/tcp\"}\n\
         {\"ID\":\"5555666677778888\",\"Names\":\"cron\",\"Image\":\"jobs:v1\",\"State\":\"exited\",\"Status\":\"Exited (1) 2m ago\",\"Ports\":\"\"}\n"
            .into()
    })
    .await;

    let paths = FlipPaths::from_data_dir(dir.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let mut settings = store.get_settings().unwrap();
    settings.mcp.server_enabled = true;
    settings.mcp.approval_policy = "auto".into();
    store.save_settings(&settings).unwrap();

    let grp = store
        .save_group(&GroupInput {
            label: "dev-docker".into(),
            environment: Some(HostEnvironment::Dev),
            ..Default::default()
        })
        .unwrap();
    store
        .save_host(&HostInput {
            label: "dev-dk-01".into(),
            address: "127.0.0.1".into(),
            port: p_docker,
            group_id: Some(grp.id.clone()),
            environment: Some(HostEnvironment::Dev),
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
        Implementation::new("v4-m4-agent", "1.0.0"),
    )
    .serve(client_io)
    .await
    .expect("client connect");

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
                    granted_scopes: vec![
                        "hosts:read".into(),
                        "sessions:read".into(),
                        "sessions:write".into(),
                        "sessions:exec".into(),
                    ],
                    allow_session_prefix: None,
                    trust_client_for_run: true,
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

    let res = client
        .call_tool(tool_params(
            "broadcast_command",
            serde_json::json!({
                "group": "dev-docker",
                "command": "docker ps -a --format '{{json .}}'",
                "execMode": "exec_only",
                "autoConnect": true
            }),
        ))
        .await
        .unwrap();
    let (is_err, v) = extract_tool_json(&res);
    assert!(!is_err, "broadcast_command failed: {v}");
    assert_eq!(v["summary"]["allComplete"], true);
    assert_eq!(v["summary"]["parseStatus"], "parsed");
    assert_eq!(v["structured"]["lens"], "docker_ps");
    assert_eq!(v["structured"]["rows"].as_array().unwrap().len(), 2);
    assert_eq!(v["structured"]["anomalyRowCount"], 1);

    let _ = client.cancel().await;
    server_task.abort();
    sessions.close_all();
    mcp.stop_control_server();
}
