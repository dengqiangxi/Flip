use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use data_encoding::BASE64;
use flip_core::ai::wrap_untrusted_terminal_output;
use flip_core::cluster::structured::parse_single_command_lens_with_custom;
use flip_core::mcp::strip_ansi_and_osc;
use flip_core::pty::LocalPtyOptions;
use flip_core::pty::buffer::SessionBuffer;
use flip_core::recording::SessionRecorder;
use flip_core::redact::{redact_text, truncate_preserving_redaction};
use flip_core::session::SessionManager;
use flip_core::shell_integration::osc::{CoreOscTracker, ShellIntegrationStatus};
use flip_core::store::Store;
use flip_core::trzsz::TrzszDetector;

fn repo_icon_png(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../src-tauri/icons")
        .join(name)
}

#[test]
fn strip_ansi_and_osc_never_panics_on_esc_followed_by_multibyte_utf8_or_real_png() {
    // 1. Minimal targeted triggers: ESC + multi-byte UTF-8 and ESC ( + multi-byte UTF-8
    let cases = [
        "\x1b\u{FFFD}",
        "\x1b\u{FFFD}abc",
        "\x1b(\u{FFFD}",
        "\x1b)\u{FFFD}xyz",
        "\x1b*\u{4E2D}\u{6587}",
        "\x1b+\u{1F600}tail",
        "\x1b\u{4E2D}hello",
        "\x1b[\u{FFFD}m",
        "\x1b[\u{FFFD}31mred\x1b[0m",
        "\x1b]\u{FFFD}\x07after",
        "\x1b]\u{FFFD}\x1b\\after",
        "\x1bP\u{FFFD}\x1b\\after",
        "\x1b\x1b\u{FFFD}",
        "\x1b",
        "\x1b(",
        "\x1b[",
    ];
    for case in cases {
        let _ = strip_ansi_and_osc(case);
    }

    // Verify semantics: stray ESC before multi-byte UTF-8 or valid CSI preserves subsequent content
    assert_eq!(strip_ansi_and_osc("\x1b\u{FFFD}abc"), "\u{FFFD}abc");
    assert_eq!(strip_ansi_and_osc("\x1b\u{4E2D}hello"), "\u{4E2D}hello");
    assert_eq!(strip_ansi_and_osc("\x1b(\u{4E2D}ok"), "\u{4E2D}ok");
    assert_eq!(strip_ansi_and_osc("\x1b(Bhello"), "hello");
    assert_eq!(strip_ansi_and_osc("\x1b\x1b[31mred\x1b[0m"), "red");

    // 2. Real PNG binary assets decoded with from_utf8_lossy (the exact `cat foo.png` path)
    for name in ["32x32.png", "128x128.png", "128x128@2x.png", "icon.png"] {
        let bytes = std::fs::read(repo_icon_png(name)).expect("read sample png");
        let lossy = String::from_utf8_lossy(&bytes);
        let cleaned = strip_ansi_and_osc(&lossy);
        assert!(!cleaned.is_empty());
        let red = redact_text(&cleaned, &[]);
        let _ = truncate_preserving_redaction(&red.redacted_text, 4096);
    }
}

#[test]
fn osc_tracker_handles_cat_real_png_without_panicking_or_poisoning() {
    let png_bytes = std::fs::read(repo_icon_png("128x128@2x.png")).expect("read 128x128@2x.png");
    let mut tracker = CoreOscTracker::new("sess-png".into(), None, ShellIntegrationStatus::Active);

    let cmd_b64 = BASE64.encode(b"cat 128x128@2x.png");
    let mut stream = Vec::with_capacity(png_bytes.len() + 256);
    stream.extend_from_slice(b"\x1b]133;A\x07$ cat 128x128@2x.png\r\n");
    stream.extend_from_slice(format!("\x1b]1337;SetUserVar=flip_command={cmd_b64}\x07").as_bytes());
    stream.extend_from_slice(b"\x1b]133;C\x07");
    stream.extend_from_slice(&png_bytes);
    stream.extend_from_slice(b"\x1b]133;D;0\x07\x1b]133;A\x07$ ");

    // Feed in small chunks to stress boundary splits
    for chunk in stream.chunks(513) {
        let _ = tracker.feed(chunk);
    }

    assert_eq!(tracker.blocks.len(), 1);
    let blk = &tracker.blocks[0];
    assert_eq!(blk.command, "cat 128x128@2x.png");
    assert_eq!(blk.exit_code, Some(0));
    assert!(blk.has_captured_output);

    let detail = tracker
        .get_block_detail(&blk.id)
        .expect("block detail must be retrievable");
    assert!(!detail.output_evicted);
    assert!(detail.captured_output.is_some());
    let _ = tracker.search_blocks("png", false, false, None);
    let _ = tracker.search_blocks("", false, false, None);

    // Also ensure lenses and AI handoff wrapper survive binary PNG decoded text
    if let Some(ref txt) = detail.captured_output {
        let mut hits = std::collections::BTreeMap::new();
        let _ = wrap_untrusted_terminal_output(txt, 2048, &mut hits);
        for cmd in [
            "df -h",
            "ps aux",
            "docker ps",
            "git status -s",
            "ls -la",
            "ss -tlnp",
            "free -m",
            "terraform plan",
            "kubectl get pods",
        ] {
            let _ = parse_single_command_lens_with_custom(cmd, txt, Some(0), false, &[]);
        }
    }
}

#[test]
fn pty_buffer_trzsz_and_recorder_handle_raw_png_bytes() {
    let png_bytes = std::fs::read(repo_icon_png("128x128@2x.png")).expect("read 128x128@2x.png");
    let buf = SessionBuffer::new(256 * 1024);
    let mut detector = TrzszDetector::new();

    let tmp = std::env::temp_dir().join(format!("flip_rec_png_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let paths = flip_core::paths::FlipPaths::from_data_dir(tmp.clone());
    paths.ensure_dirs().expect("ensure dirs");
    let store = Arc::new(
        Store::open(
            &paths,
            Arc::new(flip_core::keychain::InMemoryKeychain::default()),
        )
        .expect("open store"),
    );
    let mut rec = SessionRecorder::start(
        Arc::clone(&store),
        &paths.data_dir,
        "sess-rec-png",
        "local",
        80,
        24,
        false,
        false,
    )
    .expect("start recorder");

    for chunk in png_bytes.chunks(1021) {
        assert!(detector.feed(chunk).is_none());
        let _ = buf.push_output(chunk, false);
        rec.record_output(chunk, false)
            .expect("recorder must handle raw PNG bytes");
    }
    let _ = rec.finish(Some(0)).expect("finish recording");
    let (snap, _rx) = buf.attach();
    assert!(!snap.bytes.is_empty());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn local_pty_cat_real_png_does_not_crash_or_poison_session_locks() {
    let tmp = std::env::temp_dir().join(format!("flip_cat_png_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let paths = flip_core::paths::FlipPaths::from_data_dir(tmp.clone());
    paths.ensure_dirs().expect("ensure dirs");
    let store = Arc::new(
        Store::open(
            &paths,
            Arc::new(flip_core::keychain::InMemoryKeychain::default()),
        )
        .expect("open store"),
    );

    let mgr = Arc::new(SessionManager::new());
    mgr.configure_shell_integration(Arc::clone(&store), &paths.data_dir)
        .expect("configure shell integration");

    let png_path = repo_icon_png("128x128@2x.png");
    let info = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/bash".into()),
            cols: 100,
            rows: 30,
            enable_shell_integration: true,
            ..Default::default()
        })
        .expect("spawn local bash session");

    let mut handle = mgr.attach_session(&info.session_id).expect("attach");
    let captured_tail = Arc::new(Mutex::new(Vec::<u8>::new()));
    let drain_mgr = Arc::clone(&mgr);
    let drain_sid = info.session_id.clone();
    let drain_tail = Arc::clone(&captured_tail);
    let drain_task = tokio::spawn(async move {
        while let Some(chunk) = handle.receiver.recv().await {
            let n = chunk.bytes.len();
            {
                let mut tail = drain_tail.lock().unwrap();
                tail.extend_from_slice(&chunk.bytes);
                if tail.len() > 64 * 1024 {
                    let drop_n = tail.len() - 64 * 1024;
                    tail.drain(..drop_n);
                }
            }
            let _ = drain_mgr.ack_output(&drain_sid, n);
        }
    });

    // Construct the marker in the shell: the typed command cannot satisfy this check via echo.
    mgr.send_input(
        &info.session_id,
        b"printf '__FLIP_%s__\\n' READY\n".to_vec(),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if String::from_utf8_lossy(&captured_tail.lock().unwrap()).contains("__FLIP_READY__") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("shell readiness marker");

    let cmd = format!("cat '{}'\n", png_path.display());
    mgr.send_input(&info.session_id, cmd.into_bytes())
        .expect("send cat png command");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let blocks = mgr.get_command_blocks(&info.session_id).unwrap();
        if blocks
            .iter()
            .any(|b| b.command.contains("128x128@2x.png") && b.exit_code.is_some())
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "PNG command did not complete: {blocks:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Immediately exercise synchronous commands that lock `osc_tracker` (the exact Thread 0 crash path!)
    let _ = mgr
        .get_command_blocks(&info.session_id)
        .expect("get_command_blocks must not panic");
    let _ = mgr.list_sessions();

    // Immediately send follow-up interactive input (exact `send_terminal_input` crash path!)
    mgr.send_input(
        &info.session_id,
        b"printf '__FLIP_%s__\\n' PNG_ALIVE\n".to_vec(),
    )
    .expect("follow-up send_input must succeed without poisoned mutex");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let mut saw_alive = false;
    while tokio::time::Instant::now() < deadline {
        let _ = mgr
            .get_command_blocks(&info.session_id)
            .expect("get_command_blocks during follow-up");
        let tail = captured_tail.lock().unwrap().clone();
        if String::from_utf8_lossy(&tail).contains("__FLIP_PNG_ALIVE__") {
            saw_alive = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    assert!(saw_alive, "session must remain responsive after `cat png`");

    let blocks = mgr
        .get_command_blocks(&info.session_id)
        .expect("get_command_blocks after follow-up");
    let cat_block = blocks
        .iter()
        .find(|b| b.command.contains("128x128@2x.png"))
        .expect("cat png command block must be recorded cleanly");
    assert_eq!(cat_block.exit_code, Some(0));
    assert!(cat_block.has_captured_output);

    for blk in &blocks {
        let _ = mgr
            .get_command_block_detail(&info.session_id, &blk.id)
            .expect("get_command_block_detail");
    }

    mgr.close_session(&info.session_id).expect("close session");
    let _ = tokio::time::timeout(Duration::from_secs(2), drain_task).await;
    let _ = std::fs::remove_dir_all(&tmp);
}
