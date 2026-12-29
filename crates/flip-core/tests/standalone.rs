use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

use rmcp::ServiceExt;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::child_process::{TokioChildProcess, process_wrap::tokio::CommandWrap};
use serde_json::{Value, json};

const CLI: &str = env!("CARGO_BIN_EXE_flip-cli");

#[test]
fn inspect_offline_parses_successful_output() {
    let mut child = Command::new(CLI)
        .args(["inspect", "--command", "df -Pk"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(
        b"Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk 100 98 2 98% /\n"
    ).unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["table"]["anomalyRowCount"], 1);
    assert!(
        !Command::new(CLI)
            .args(["mcp", "serve", "--standalone", "--http", "127.0.0.1:0"])
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn offline_snippets_do_not_replace_the_desktop_bridge() {
    for client in ["codex", "claude", "vscode", "cursor", "antigravity"] {
        let result = Command::new(CLI)
            .args([
                "mcp",
                "config",
                "--standalone",
                "--client",
                client,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(result.status.success());
        let cfg: Value = serde_json::from_slice(&result.stdout).unwrap();
        let snippet = cfg["snippet"].as_str().unwrap();
        assert!(snippet.contains("flip_offline") && snippet.contains("--standalone"));
        assert!(
            cfg["commandResolved"]
                .as_str()
                .unwrap()
                .contains("flip-cli")
        );
    }
}

#[test]
fn platform_lock_is_exclusive_until_drop() {
    use flip_core::paths::AdvisoryLock;
    let path = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
    let held = AdvisoryLock::try_acquire(&path).unwrap();
    assert!(AdvisoryLock::try_acquire(&path).is_err());
    drop(held);
    drop(AdvisoryLock::try_acquire(&path).unwrap());
    std::fs::remove_file(path).unwrap();
}

#[cfg(windows)]
#[test]
fn windows_conpty_accepts_input() {
    use flip_core::pty::{LocalPtyOptions, list_available_shells, spawn_local_pty};
    use std::io::Read;

    let shell = list_available_shells()
        .into_iter()
        .find(|p| p.ends_with("cmd.exe"))
        .unwrap();
    let mut pty = spawn_local_pty(&LocalPtyOptions {
        shell: Some(shell),
        ..Default::default()
    })
    .unwrap();
    let mut reader = pty.reader;
    let drain = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
        }
    });
    for i in 0..100 {
        if i == 0 || i == 10 || i == 30 {
            let _ = pty.writer.write_all(b"exit 0\r\n");
            let _ = pty.writer.flush();
        }
        if let Some(status) = pty.child.try_wait().unwrap() {
            drop(pty.writer);
            drop(pty.master);
            let _ = drain.join();
            assert!(status.success());
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = pty.child.kill();
    drop(pty.writer);
    drop(pty.master);
    let _ = drain.join();
    panic!("cmd.exe did not accept ConPTY input");
}

#[tokio::test]
async fn standalone_only_processes_user_supplied_text() {
    let dir = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
    let cmd = CommandWrap::with_new(CLI, |c| {
        c.env("FLIP_DATA_DIR", &dir)
            .args(["mcp", "serve", "--stdio", "--standalone"]);
    });
    tokio::time::timeout(Duration::from_secs(15), async {
        let client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
        let tools = client.list_tools(None).await.unwrap().tools;
        assert_eq!(tools.len(), 2);
        let result = client.call_tool(CallToolRequestParams::new("inspect_output")
            .with_arguments(json!({"text":"\u{1b}[31mPASSWORD=hidden123\u{1b}[0m", "exitCode":1, "command":"df -Pk"}).as_object().unwrap().clone()))
            .await.unwrap();
        let response = serde_json::to_string(&result).unwrap();
        assert!(response.contains("REDACTED"));
        assert!(!response.contains("hidden123"));
        assert!(response.contains("skipped_incomplete"));
        assert!(client.call_tool(CallToolRequestParams::new("list_hosts")).await.is_err());
        client.cancel().await.unwrap();
    }).await.unwrap();
    assert!(!dir.exists());
}
