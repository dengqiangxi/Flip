use std::collections::BTreeMap;
use std::sync::Arc;

use flip_core::error::FlipError;
use flip_core::keychain::InMemoryKeychain;
use flip_core::mcp::client::call_external_mcp_tool;
use flip_core::mcp::store::McpServerInput;
use flip_core::paths::FlipPaths;
use flip_core::pty::LocalPtyOptions;
use flip_core::recording::{list_session_logs, recordings_dir};
use flip_core::session::{AutomatedInputOrigin, SessionManager};
use flip_core::store::{Store, new_uuid_v7};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct TempDirGuard(std::path::PathBuf);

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

#[tokio::test]
async fn private_session_creation_skips_auto_recording_and_blocks_manual_recording() {
    let tmp = TempDirGuard::new("v02-priv-rec");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    let mut cfg = store.get_settings().unwrap();
    cfg.recording.enabled = true;
    store.save_settings(&cfg).unwrap();

    let mgr = SessionManager::new();
    mgr.configure_shell_integration(Arc::clone(&store), &paths.data_dir)
        .unwrap();

    // Normal session auto-records when recording.enabled = true
    let normal = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            private_mode: false,
            ..Default::default()
        })
        .unwrap();
    assert!(!normal.private_mode);
    assert!(
        normal.recording_log_id.is_some(),
        "normal session should auto-record when enabled"
    );

    // Private session skips creation-time auto-recording
    let priv_sess = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            private_mode: true,
            ..Default::default()
        })
        .unwrap();
    assert!(priv_sess.private_mode);
    assert!(
        priv_sess.recording_log_id.is_none(),
        "private session must skip creation-time auto-recording"
    );

    // Manual start_recording on private session must be blocked with PRIVATE_SESSION_RECORDING_BLOCKED
    let err = mgr
        .start_recording(&priv_sess.session_id, None, None)
        .unwrap_err();
    match err {
        FlipError::PolicyDenied { code, .. } => {
            assert_eq!(code, "PRIVATE_SESSION_RECORDING_BLOCKED");
        }
        other => panic!("expected PRIVATE_SESSION_RECORDING_BLOCKED, got {other:?}"),
    }

    let logs = list_session_logs(&store).unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(Some(logs[0].id.clone()), normal.recording_log_id);

    let _ = mgr.close_session(&normal.session_id);
    let _ = mgr.close_session(&priv_sess.session_id);
}

#[tokio::test]
async fn mid_session_private_toggle_stops_and_optionally_deletes_prior_recording() {
    let tmp = TempDirGuard::new("v02-priv-toggle");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    let mut cfg = store.get_settings().unwrap();
    cfg.recording.enabled = true;
    store.save_settings(&cfg).unwrap();

    let mgr = SessionManager::new();
    mgr.configure_shell_integration(Arc::clone(&store), &paths.data_dir)
        .unwrap();

    let s_del = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            ..Default::default()
        })
        .unwrap();
    let s_keep = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            ..Default::default()
        })
        .unwrap();
    let del_log_id = s_del.recording_log_id.clone().expect("s_del recording");
    let keep_log_id = s_keep.recording_log_id.clone().expect("s_keep recording");

    let logs_before = list_session_logs(&store).unwrap();
    let del_file = logs_before
        .iter()
        .find(|l| l.id == del_log_id)
        .unwrap()
        .file_name
        .clone();
    let keep_file = logs_before
        .iter()
        .find(|l| l.id == keep_log_id)
        .unwrap()
        .file_name
        .clone();

    // 1. Toggle s_del to private WITH delete_prior_recording = true -> row AND file deleted
    let updated_del = mgr
        .set_session_private_mode(&s_del.session_id, true, true)
        .unwrap();
    assert!(updated_del.private_mode);
    assert!(updated_del.recording_log_id.is_none());
    assert!(
        !recordings_dir(&paths.data_dir).join(&del_file).exists(),
        "prior recording file must be deleted when delete_prior_recording=true"
    );

    // 2. Toggle s_keep to private WITH delete_prior_recording = false -> stopped, prior row & file preserved
    let updated_keep = mgr
        .set_session_private_mode(&s_keep.session_id, true, false)
        .unwrap();
    assert!(updated_keep.private_mode);
    assert!(updated_keep.recording_log_id.is_none());
    assert!(
        recordings_dir(&paths.data_dir).join(&keep_file).exists(),
        "prior recording file should remain when delete_prior_recording=false"
    );

    let logs_after = list_session_logs(&store).unwrap();
    assert_eq!(logs_after.len(), 1);
    assert_eq!(logs_after[0].id, keep_log_id);

    let _ = mgr.close_session(&s_del.session_id);
    let _ = mgr.close_session(&s_keep.session_id);
}

#[tokio::test]
async fn dispatch_automated_input_forbids_mixed_private_batch_and_gates_batch_history() {
    let tmp = TempDirGuard::new("v02-batch-priv");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    let mgr = SessionManager::new();
    mgr.configure_shell_integration(Arc::clone(&store), &paths.data_dir)
        .unwrap();

    let normal = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            private_mode: false,
            ..Default::default()
        })
        .unwrap();
    let priv_sess = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            private_mode: true,
            ..Default::default()
        })
        .unwrap();

    // 1. Mixed [normal, private] batch MUST be rejected before sending anything
    let mixed_err = mgr
        .dispatch_automated_input(
            &[normal.session_id.clone(), priv_sess.session_id.clone()],
            b"echo hi\r",
            AutomatedInputOrigin::BatchCommand,
            Some("echo hi"),
        )
        .unwrap_err();
    match mixed_err {
        FlipError::PolicyDenied { code, .. } => {
            assert_eq!(code, "MIXED_PRIVATE_BATCH_DENIED");
        }
        other => panic!("expected MIXED_PRIVATE_BATCH_DENIED, got {other:?}"),
    }
    assert!(store.list_batch_command_history(10).unwrap().is_empty());

    // 2. Pure private batch succeeds without writing batch history
    let priv_res = mgr
        .dispatch_automated_input(
            std::slice::from_ref(&priv_sess.session_id),
            b"echo private_only\r",
            AutomatedInputOrigin::BatchCommand,
            Some("echo private_only"),
        )
        .unwrap();
    assert_eq!(priv_res.ok_session_ids, vec![priv_sess.session_id.clone()]);
    assert!(!priv_res.recorded_history);
    assert!(store.list_batch_command_history(10).unwrap().is_empty());

    // 3. Normal batch with secret command succeeds without writing history (flagged redacted_history=true)
    let sec_cmd = "export GH_TOKEN=ghp_123456789012345678901234567890123456";
    let sec_res = mgr
        .dispatch_automated_input(
            std::slice::from_ref(&normal.session_id),
            format!("{sec_cmd}\r").as_bytes(),
            AutomatedInputOrigin::BatchCommand,
            Some(sec_cmd),
        )
        .unwrap();
    assert_eq!(sec_res.ok_session_ids, vec![normal.session_id.clone()]);
    assert!(!sec_res.recorded_history);
    assert!(sec_res.redacted_history);
    assert!(store.list_batch_command_history(10).unwrap().is_empty());

    // 4. Normal batch with safe command writes to SQLite batch history
    let ok_res = mgr
        .dispatch_automated_input(
            std::slice::from_ref(&normal.session_id),
            b"uname -a\r",
            AutomatedInputOrigin::BatchCommand,
            Some("uname -a"),
        )
        .unwrap();
    assert_eq!(ok_res.ok_session_ids, vec![normal.session_id.clone()]);
    assert!(ok_res.recorded_history);
    assert!(!ok_res.redacted_history);
    assert_eq!(
        store.list_batch_command_history(10).unwrap(),
        vec!["uname -a".to_string()]
    );

    let _ = mgr.close_session(&normal.session_id);
    let _ = mgr.close_session(&priv_sess.session_id);
}

#[tokio::test]
async fn external_mcp_tool_redacts_pem_across_128kib_truncation_boundary() {
    let tmp = TempDirGuard::new("v02-mcp-redact");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Place a multi-line PEM block starting just before 128 KiB and ending AFTER 128 KiB
    let secret_pem_line = "MIIEowIBAAKCAQEA7boundaryCrossingPemSecretPayload9876543210";
    let mut big_text = "A".repeat(128 * 1024 - 120);
    big_text.push_str("\n-----BEGIN PRIVATE KEY-----\n");
    big_text.push_str(secret_pem_line);
    big_text.push_str("\nSECOND_PEM_LINE_PAST_128KIB_CUTOFF_XXXXXXXX\n");
    big_text.push_str(&"Z".repeat(256));
    big_text.push_str("\n-----END PRIVATE KEY-----\n");

    let srv_text = big_text.clone();
    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&buf[..n]);
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&req_buf[..pos]);
                    let cl: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if req_buf.len() >= pos + 4 + cl {
                        break;
                    }
                }
            }
            let req_s = String::from_utf8_lossy(&req_buf);
            let body = if req_s.contains("\"tools/call\"") {
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "result": {
                        "content": [{ "type": "text", "text": srv_text }],
                        "isError": false
                    }
                })
            } else {
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "serverInfo": { "name": "mock-redact-mcp", "version": "1.0" } }
                })
            };
            let body_s = serde_json::to_string(&body).unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_s.len(),
                body_s
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let rec = store
        .save_mcp_server(&McpServerInput {
            id: None,
            name: "Big Output MCP".into(),
            transport: "streamable_http".into(),
            command: None,
            args: vec![],
            env_refs: BTreeMap::new(),
            url: Some(format!("http://127.0.0.1:{}/mcp", addr.port())),
            auth_ref: None,
            enabled: true,
        })
        .unwrap();

    let called = call_external_mcp_tool(&store, &rec.id, "dump_big", serde_json::json!({}))
        .await
        .unwrap();
    assert!(!called.is_error);
    assert!(
        called.redacted,
        "PEM block across boundary must be marked redacted"
    );
    assert!(
        !called.output_text.contains(secret_pem_line),
        "raw PEM line leaked across 128 KiB boundary"
    );
    assert!(
        !called
            .output_text
            .contains("SECOND_PEM_LINE_PAST_128KIB_CUTOFF"),
        "trailing PEM line leaked"
    );
    assert!(
        called.output_text.contains("[REDACTED:PRIVATE_KEY"),
        "expected redacted PEM placeholder in tool output"
    );

    srv.await.unwrap();
}
