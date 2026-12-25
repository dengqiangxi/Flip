use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use flip_core::keychain::InMemoryKeychain;
use flip_core::paths::FlipPaths;
use flip_core::pty::LocalPtyOptions;
use flip_core::recording::{
    AsyncSessionRecorder, SessionRecorder, list_session_logs, read_session_log_events,
    read_session_log_index, recordings_dir, sha256_file,
};
use flip_core::session::SessionManager;
use flip_core::shell_integration::osc::{CommandBlock, CommandSource, ShellIntegrationStatus};
use flip_core::store::{Store, new_uuid_v7};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = PathBuf::from(format!("/tmp/{prefix}-{}", new_uuid_v7()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Benchmark test: floods an encrypted AsyncSessionRecorder with multi-megabyte output on a
/// single-threaded Tokio runtime (`current_thread`) while measuring wake jitter of a concurrent
/// Tokio timer task. Because the runtime has only 1 worker thread, any synchronous encryption,
/// disk I/O, SHA-256 hashing, or SQLite write on the Tokio thread would directly spike timer jitter.
#[tokio::test(flavor = "current_thread")]
async fn tokio_timer_jitter_stays_bounded_under_multimegabyte_encrypted_recording_flood() {
    let tmp = TempDirGuard::new("fl-rec-jitter");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    let rec = SessionRecorder::start(
        Arc::clone(&store),
        &paths.data_dir,
        "sess-jitter-1",
        "jitter-bench",
        120,
        40,
        true,
        true,
    )
    .unwrap();
    let async_rec = AsyncSessionRecorder::new(rec);

    let done = Arc::new(AtomicBool::new(false));
    let done_timer = Arc::clone(&done);
    let timer_handle = tokio::spawn(async move {
        let period = Duration::from_millis(2);
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await; // consume immediate first tick
        let mut last = Instant::now();
        let mut jitters_us = Vec::with_capacity(256);
        while !done_timer.load(Ordering::Relaxed) {
            interval.tick().await;
            let now = Instant::now();
            let elapsed = now.saturating_duration_since(last);
            last = now;
            let jitter = elapsed.saturating_sub(period);
            jitters_us.push(jitter.as_micros() as u64);
        }
        jitters_us
    });

    // Flood 4 MiB of output in 16 KiB chunks (triggers ~64 XChaCha20Poly1305 64 KiB frame flushes
    // + disk writes), yielding periodically so the concurrent timer task can be polled.
    let chunk = vec![b'A'; 16 * 1024];
    for i in 0..256 {
        async_rec.record_output(chunk.clone(), false, None).await;
        if i % 8 == 0 {
            tokio::task::yield_now().await;
        }
    }

    // Finalize with full-file SHA-256 hashing, sidecar encryption, SQLite update, and retention.
    let meta = async_rec
        .finish_async(Some(0), Some((Arc::clone(&store), paths.data_dir.clone())))
        .await
        .unwrap();
    assert_eq!(meta.status, "completed");
    assert!(meta.checksum.is_some());

    // Ensure the timer task records enough samples during/around teardown.
    tokio::time::sleep(Duration::from_millis(12)).await;
    done.store(true, Ordering::Relaxed);
    let mut jitters_us = timer_handle.await.unwrap();
    assert!(
        !jitters_us.is_empty(),
        "expected concurrent Tokio timer task to tick during flood"
    );
    jitters_us.sort_unstable();
    let p50_us = jitters_us[jitters_us.len() / 2];
    let p95_us = jitters_us[((jitters_us.len() - 1) * 95) / 100];
    let max_us = *jitters_us.last().unwrap();
    eprintln!(
        "AsyncSessionRecorder 4 MiB flood timer jitter: samples={} p50={}us p95={}us max={}us",
        jitters_us.len(),
        p50_us,
        p95_us,
        max_us
    );
    // p95 timer wake jitter must stay well below 5 ms (5000 us) on the single-threaded runtime.
    assert!(
        p95_us < 5_000,
        "p95 Tokio timer wake jitter exceeded 5 ms: p95={p95_us}us max={max_us}us"
    );
}

/// Recording integrity test: verifies that an asynchronously recorded encrypted `FLIPCAST1`
/// session passes full round-trip decryption, random-seek index validation, `is_final=1`
/// frame authentication (truncation + tamper detection), and `sha256_file` checksum matching.
#[tokio::test]
async fn async_encrypted_recording_preserves_fifo_integrity_random_seek_and_sha256() {
    let tmp = TempDirGuard::new("fl-rec-integrity");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    let rec = SessionRecorder::start(
        Arc::clone(&store),
        &paths.data_dir,
        "sess-int-1",
        "prod-db-01",
        80,
        24,
        true,
        true,
    )
    .unwrap();
    let async_rec = AsyncSessionRecorder::new(rec);

    // 1. Multi-frame output (> 320 KiB so periodic keyframe at frame_seq=4 is emitted)
    let line = "0123456789abcdef-async-flipcast-line-payload-integrity-check\r\n";
    let mut payload = Vec::with_capacity(16 * 1024);
    while payload.len() < 16 * 1024 {
        payload.extend_from_slice(line.as_bytes());
    }
    for _ in 0..22 {
        async_rec.record_output(payload.clone(), false, None).await;
    }

    // 2. Input, resize, CWD update, and command marker in strict FIFO order
    tokio::time::sleep(Duration::from_millis(5)).await;
    async_rec.try_record_input(b"echo hello\r", false, false);
    async_rec.try_record_resize(132, 43);
    async_rec.update_cwd("/srv/app".to_string(), None).await;
    async_rec
        .record_command_marker(
            CommandBlock {
                block_seq: 1,
                session_id: "sess-int-1".into(),
                host_id: None,
                command: "echo hello".into(),
                command_source: CommandSource::Osc1337,
                cwd: "/srv/app".into(),
                exit_code: Some(0),
                started_at: "2026-12-21T00:00:00Z".into(),
                duration_ms: 14,
                shell: Some("zsh".into()),
                secret_filtered: false,
                ..Default::default()
            },
            None,
        )
        .await;
    async_rec
        .record_output(b"final-tail-output\r\n".to_vec(), false, None)
        .await;

    // 3. Finalize via async oneshot handshake
    let meta = async_rec
        .finish_async(Some(0), Some((Arc::clone(&store), paths.data_dir.clone())))
        .await
        .unwrap();
    assert_eq!(meta.status, "completed");
    assert!(meta.encrypted);
    assert_eq!(meta.command_count, 1);
    assert_eq!(meta.last_cwd.as_deref(), Some("/srv/app"));

    // 4. Verify SHA-256 matches actual file on disk
    let file_path = recordings_dir(&paths.data_dir).join(&meta.file_name);
    let actual_sha = sha256_file(&file_path).unwrap();
    assert_eq!(meta.checksum.as_deref(), Some(actual_sha.as_str()));

    // 5. Full round-trip decryption & FIFO ordering check
    let full =
        read_session_log_events(&store, &paths.data_dir, &meta.id, None, None, None).unwrap();
    assert!(!full.incomplete, "finalized recording must have is_final=1");
    assert!(
        full.events
            .iter()
            .any(|e| e.kind == "i" && e.data == "echo hello\r")
    );
    assert!(
        full.events
            .iter()
            .any(|e| e.kind == "r" && e.data == "132x43")
    );
    assert!(
        full.events
            .iter()
            .any(|e| e.kind == "m" && e.data.contains("echo hello"))
    );
    assert!(
        full.events
            .iter()
            .any(|e| e.kind == "o" && e.data.contains("final-tail-output"))
    );
    assert_eq!(
        full.events
            .last()
            .map(|e| (e.kind.as_str(), e.data.as_str())),
        Some(("x", "0"))
    );
    // Verify FIFO: input -> resize -> marker -> final-tail-output -> exit
    let pos_in = full.events.iter().position(|e| e.kind == "i").unwrap();
    let pos_rz = full.events.iter().position(|e| e.kind == "r").unwrap();
    let pos_mk = full.events.iter().position(|e| e.kind == "m").unwrap();
    let pos_tail = full
        .events
        .iter()
        .position(|e| e.kind == "o" && e.data.contains("final-tail-output"))
        .unwrap();
    let pos_exit = full.events.iter().position(|e| e.kind == "x").unwrap();
    assert!(pos_in < pos_rz && pos_rz < pos_mk && pos_mk < pos_tail && pos_tail < pos_exit);

    // 6. Random-seek index validation (encrypted sidecar)
    let idx = read_session_log_index(&store, &paths.data_dir, &meta.id).unwrap();
    let keyframe = idx
        .entries
        .iter()
        .find(|e| e.kind == "keyframe" && e.frame_seq >= 4)
        .expect("expected periodic keyframe at frame_seq >= 4");
    let seek_slice = read_session_log_events(
        &store,
        &paths.data_dir,
        &meta.id,
        Some(keyframe.frame_seq),
        Some(keyframe.file_offset),
        Some(2),
    )
    .unwrap();
    assert_eq!(seek_slice.from_frame_seq, keyframe.frame_seq);
    assert!(!seek_slice.events.is_empty());

    let marker_idx = idx
        .entries
        .iter()
        .find(|e| e.kind == "marker")
        .expect("expected marker index entry");
    let marker_slice = read_session_log_events(
        &store,
        &paths.data_dir,
        &meta.id,
        Some(marker_idx.frame_seq),
        Some(marker_idx.file_offset),
        Some(2),
    )
    .unwrap();
    assert!(marker_slice.events.iter().any(|e| e.kind == "m"));

    // 7. Tamper rejection & `is_final=1` truncation detection
    let orig_bytes = fs::read(&file_path).unwrap();
    let mut tampered = orig_bytes.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0xFF;
    fs::write(&file_path, &tampered).unwrap();
    assert!(
        read_session_log_events(&store, &paths.data_dir, &meta.id, None, None, None).is_err(),
        "tampered ciphertext must fail AEAD authentication"
    );

    // Truncate back to just before the marker frame so `is_final=1` is missing
    fs::write(&file_path, &orig_bytes[..marker_idx.file_offset as usize]).unwrap();
    let trunc =
        read_session_log_events(&store, &paths.data_dir, &meta.id, None, None, None).unwrap();
    assert!(
        trunc.incomplete,
        "missing is_final=1 frame must be flagged as incomplete"
    );
}

/// Regression test: SSH secret prompt suppression must remain exact across the async worker
/// channel because output and input events are processed in strict FIFO order.
#[tokio::test]
async fn async_recorder_preserves_ssh_secret_prompt_suppression() {
    let tmp = TempDirGuard::new("fl-rec-ssh-secret");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    let rec = SessionRecorder::start_with_meta(
        Arc::clone(&store),
        &paths.data_dir,
        "sess-ssh-1",
        "bastion",
        "ssh",
        None,
        80,
        24,
        true,
        true,
    )
    .unwrap();
    let async_rec = AsyncSessionRecorder::new(rec);

    async_rec
        .record_output(b"[sudo] password for alice:".to_vec(), true, None)
        .await;
    async_rec.try_record_input(b"TopSecretPass123\r", false, true);
    async_rec
        .record_output(b"\r\nalice@bastion:~$ ".to_vec(), true, None)
        .await;
    async_rec.try_record_input(b"whoami\r", false, true);

    let meta = async_rec.finish_async(Some(0), None).await.unwrap();
    let decoded =
        read_session_log_events(&store, &paths.data_dir, &meta.id, None, None, None).unwrap();
    assert!(
        !decoded
            .events
            .iter()
            .any(|e| e.data.contains("TopSecretPass123")),
        "SSH password input must NEVER be recorded"
    );
    assert!(
        decoded
            .events
            .iter()
            .any(|e| e.kind == "i" && e.data == "whoami\r"),
        "normal input after password prompt must still be recorded"
    );
}

/// Regression test: calling `stop_recording` or `set_session_private_mode` (sync & async)
/// with `delete_prior_recording = true` drains queued events cleanly and leaves no orphan
/// `.flipcast` / `.index.enc` files or SQLite `session_logs` rows.
#[tokio::test]
async fn stop_recording_and_private_mode_delete_leave_no_orphans_after_output_burst() {
    let tmp = TempDirGuard::new("fl-rec-priv-drain");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    let mut cfg = store.get_settings().unwrap();
    cfg.recording.enabled = true;
    cfg.recording.encrypt = true;
    store.save_settings(&cfg).unwrap();

    let mgr = Arc::new(SessionManager::new());
    mgr.configure_shell_integration(Arc::clone(&store), &paths.data_dir)
        .unwrap();

    // Session 1: flood output then stop_recording_async -> must drain & finalize cleanly
    let s1 = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            ..Default::default()
        })
        .unwrap();
    mgr.send_input(&s1.session_id, b"seq 1 500\n".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let stopped = mgr
        .stop_recording_async(&s1.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stopped.status, "completed");
    assert!(stopped.checksum.is_some());
    let s1_decoded =
        read_session_log_events(&store, &paths.data_dir, &stopped.id, None, None, None).unwrap();
    assert!(!s1_decoded.incomplete);

    // Session 2: flood output then sync set_session_private_mode(true, true) -> zero orphans
    let s2 = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            ..Default::default()
        })
        .unwrap();
    let s2_log_id = s2.recording_log_id.clone().unwrap();
    mgr.send_input(&s2.session_id, b"seq 1 500\n".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let s2_info = mgr
        .set_session_private_mode(&s2.session_id, true, true)
        .unwrap();
    assert!(s2_info.private_mode);
    assert!(s2_info.recording_log_id.is_none());

    // Session 3: flood output then async set_session_private_mode_async(true, true) -> zero orphans
    let s3 = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            ..Default::default()
        })
        .unwrap();
    let s3_log_id = s3.recording_log_id.clone().unwrap();
    mgr.send_input(&s3.session_id, b"seq 1 500\n".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let s3_info = mgr
        .set_session_private_mode_async(&s3.session_id, true, true)
        .await
        .unwrap();
    assert!(s3_info.private_mode);
    assert!(s3_info.recording_log_id.is_none());

    // Give any stray tasks a moment and verify zero orphan files or SQLite rows for s2/s3
    tokio::time::sleep(Duration::from_millis(50)).await;
    let rec_dir = recordings_dir(&paths.data_dir);
    for deleted_id in [&s2_log_id, &s3_log_id] {
        assert!(
            !rec_dir.join(format!("{deleted_id}.flipcast")).exists(),
            "orphan .flipcast file left for {deleted_id}"
        );
        assert!(
            !rec_dir.join(format!("{deleted_id}.index.enc")).exists(),
            "orphan .index.enc sidecar left for {deleted_id}"
        );
        assert!(
            !rec_dir.join(format!("{deleted_id}.index.ndjson")).exists(),
            "orphan .index.ndjson sidecar left for {deleted_id}"
        );
    }
    let logs = list_session_logs(&store).unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].id, stopped.id);

    let _ = mgr.close_session(&s1.session_id);
    let _ = mgr.close_session(&s2.session_id);
    let _ = mgr.close_session(&s3.session_id);
}

#[test]
fn recorder_backlog_preserves_short_bursts_and_reports_overflow() {
    let tmp = TempDirGuard::new("fl-rec-backlog");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let rt = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        for overflow in [true, false] {
            // Make saturation deterministic without relying on disk speed.
            let (release, held) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || held.recv().ok());
            let rec = SessionRecorder::start(
                Arc::clone(&store),
                &paths.data_dir,
                "burst",
                "burst",
                80,
                24,
                true,
                true,
            )
            .unwrap();
            let worker = AsyncSessionRecorder::with_capacity(rec, 1);
            worker.record_output(b"ready".to_vec(), false, None).await;
            worker.try_record_input(b"first", false, false);
            worker.try_record_resize(100, 32);
            worker.try_record_resize(132, 40);
            worker.try_record_input(b"second", false, false);
            if overflow {
                for _ in 0..512 {
                    worker.try_record_input(b"x", false, false);
                }
            }
            release.send(()).unwrap();
            blocker.await.unwrap();
            let meta = worker.finish_async(None, None).await.unwrap();
            assert_eq!(worker.dropped_events() > 0, overflow);
            assert_eq!(
                meta.status,
                if overflow { "incomplete" } else { "completed" }
            );
            let replay =
                read_session_log_events(&store, &paths.data_dir, &meta.id, None, None, None)
                    .unwrap();
            assert_eq!(replay.incomplete, overflow);
            assert_eq!(
                read_session_log_index(&store, &paths.data_dir, &meta.id)
                    .unwrap()
                    .incomplete,
                overflow
            );
            let events: Vec<_> = replay
                .events
                .iter()
                .take(4)
                .map(|e| (e.kind.as_str(), e.data.as_str()))
                .collect();
            assert_eq!(
                events,
                [
                    ("o", "ready"),
                    ("i", "first"),
                    ("r", "132x40"),
                    ("i", "second")
                ]
            );
        }
    });
}

#[tokio::test]
async fn shutdown_drains_active_and_previously_closed_recordings() {
    let tmp = TempDirGuard::new("fl-rec-shutdown");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let mgr = SessionManager::new();
    mgr.configure_shell_integration(Arc::clone(&store), &paths.data_dir)
        .unwrap();
    let mut ids = Vec::new();
    for _ in 0..2 {
        let info = mgr
            .create_local_session(LocalPtyOptions {
                shell: Some("/bin/sh".into()),
                cols: 80,
                rows: 24,
                ..Default::default()
            })
            .unwrap();
        mgr.start_recording(&info.session_id, Some(true), Some(true))
            .unwrap();
        mgr.send_input(&info.session_id, b"echo tail\n".to_vec())
            .unwrap();
        ids.push(info.session_id);
    }
    mgr.close_session(&ids[0]).unwrap();
    mgr.shutdown().await.unwrap();
    let logs = list_session_logs(&store).unwrap();
    assert_eq!(logs.len(), 2);
    for log in logs {
        assert_eq!(log.status, "completed");
        assert!(log.checksum.is_some());
        let replay =
            read_session_log_events(&store, &paths.data_dir, &log.id, None, None, None).unwrap();
        assert!(!replay.incomplete);
        assert!(
            replay
                .events
                .iter()
                .any(|event| event.kind == "i" && event.data.contains("echo tail"))
        );
    }
}

/// Regression test: verifies that `ShellEvent::CommandFinished` SQLite persistence
/// runs off Tokio workers for normal sessions and is suppressed for private sessions.
#[tokio::test]
async fn shell_persistence_worker_records_command_history_off_tokio_and_skips_private() {
    let tmp = TempDirGuard::new("fl-shell-persist");
    let paths = FlipPaths::from_data_dir(tmp.0.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

    let mgr = SessionManager::new();
    mgr.configure_shell_integration(Arc::clone(&store), &paths.data_dir)
        .unwrap();

    // Normal session: use /bin/bash with Flip's real shell integration
    let normal = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/bash".into()),
            cwd: Some("/tmp".into()),
            cols: 120,
            rows: 30,
            enable_shell_integration: true,
            skip_runtime_shells: false,
            ..Default::default()
        })
        .unwrap();
    let dl_init = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < dl_init {
        if mgr
            .get_session(&normal.session_id)
            .unwrap()
            .shell_integration_status
            == ShellIntegrationStatus::Active
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let marker_normal = format!("OFFLOAD_HIST_{}", new_uuid_v7().replace('-', ""));
    mgr.send_input(
        &normal.session_id,
        format!("echo {marker_normal}\n").into_bytes(),
    )
    .unwrap();

    // Private session: identical command must NEVER persist to command_history
    let priv_sess = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/bash".into()),
            cwd: Some("/tmp".into()),
            cols: 120,
            rows: 30,
            enable_shell_integration: true,
            skip_runtime_shells: false,
            private_mode: true,
            ..Default::default()
        })
        .unwrap();
    let dl_priv = tokio::time::Instant::now() + Duration::from_secs(6);
    while tokio::time::Instant::now() < dl_priv {
        if mgr
            .get_session(&priv_sess.session_id)
            .unwrap()
            .shell_integration_status
            == ShellIntegrationStatus::Active
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let marker_priv = format!("OFFLOAD_PRIV_{}", new_uuid_v7().replace('-', ""));
    mgr.send_input(
        &priv_sess.session_id,
        format!("echo {marker_priv}\n").into_bytes(),
    )
    .unwrap();

    // Wait for OSC tracker to capture the normal command block
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut captured = false;
    while tokio::time::Instant::now() < deadline {
        let blocks = mgr.get_command_blocks(&normal.session_id).unwrap();
        if blocks
            .iter()
            .any(|b| b.command.contains(&marker_normal) && b.exit_code == Some(0))
        {
            captured = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        captured,
        "expected normal session OSC command block to be captured"
    );
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Flush the bounded background persistence worker deterministically
    mgr.flush_shell_persistence().await.unwrap();

    let found_normal = store
        .search_command_history(Some(&marker_normal), None, 10)
        .unwrap();
    assert!(
        found_normal
            .iter()
            .any(|h| h.command.contains(&marker_normal)),
        "background shell persistence worker must persist normal command to SQLite FTS5"
    );

    let found_priv = store
        .search_command_history(Some(&marker_priv), None, 10)
        .unwrap();
    assert!(
        found_priv.is_empty(),
        "private session commands must never reach SQLite command_history"
    );

    let _ = mgr.close_session(&normal.session_id);
    let _ = mgr.close_session(&priv_sess.session_id);
}
