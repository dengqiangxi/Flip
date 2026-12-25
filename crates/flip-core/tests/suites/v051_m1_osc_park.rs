use std::sync::Arc;
use std::time::Duration;

use data_encoding::BASE64;
use flip_core::keychain::InMemoryKeychain;
use flip_core::paths::FlipPaths;
use flip_core::pty::LocalPtyOptions;
use flip_core::session::SessionManager;
use flip_core::shell_integration::osc::{
    CoreOscTracker, ProgramStatusKind, ShellEvent, ShellIntegrationStatus,
    TerminalNotificationUrgency,
};
use flip_core::store::{Store, new_uuid_v7};

#[test]
fn osc_7501_tracks_program_status_redacts_secrets_and_respects_private_mode() {
    let mut tracker = CoreOscTracker::new("sess-7501".into(), None, ShellIntegrationStatus::Active);

    // 1. Explicit waiting status with a secret embedded in the message -> redacted & bounded
    let raw = "\x1b]7501;waiting;Approve deploy with token ghp_1234567890abcdefghijklmnopqrstuvwxyz123456\x07";
    let mut evs = Vec::new();
    for chunk in raw.as_bytes().chunks(4) {
        let (e, _) = tracker.feed(chunk);
        evs.extend(e);
    }
    let st_ev = evs
        .iter()
        .find_map(|e| match e {
            ShellEvent::ProgramStatus {
                status,
                message,
                updated_at_ms,
            } => Some((*status, message.clone(), *updated_at_ms)),
            _ => None,
        })
        .expect("ProgramStatus event emitted");
    assert_eq!(st_ev.0, ProgramStatusKind::Waiting);
    let msg = st_ev.1.expect("status message present");
    assert!(!msg.contains("ghp_1234567890"), "secret must be redacted");
    assert!(msg.contains("REDACTED"));
    assert!(st_ev.2 > 0);
    assert_eq!(tracker.program_status().0, Some(ProgramStatusKind::Waiting));
    let seq1 = tracker.program_status_seq();
    assert!(seq1 >= 1);
    // Repeated waiting event in same millisecond still advances monotonic sequence
    tracker.feed(b"\x1b]7501;waiting;Second prompt\x07");
    assert_eq!(tracker.program_status_seq(), seq1 + 1);

    // 2. Explicit `done` message survives immediate OSC 133;D;0
    let cmd_b64 = BASE64.encode(b"deploy.sh");
    let done_stream = format!(
        "\x1b]1337;SetUserVar=flip_command={cmd_b64}\x07\
         \x1b]133;C\x07\
         \x1b]7501;done;Rolled out 3 pods\x1b\\\
         \x1b]133;D;0\x07\
         \x1b]133;A\x07$ "
    );
    tracker.feed(done_stream.as_bytes());
    let (st, m, _) = tracker.program_status();
    assert_eq!(st, Some(ProgramStatusKind::Done));
    assert_eq!(m.as_deref(), Some("Rolled out 3 pods"));

    // 3. Private mode drops message immediately and omits future status messages
    tracker.set_private_mode(true);
    assert_eq!(tracker.program_status().1, None);
    let (priv_evs, _) = tracker.feed(b"\x1b]7501;waiting;Sensitive secret prompt\x07");
    let priv_st = priv_evs
        .iter()
        .find_map(|e| match e {
            ShellEvent::ProgramStatus {
                status, message, ..
            } => Some((*status, message.clone())),
            _ => None,
        })
        .expect("private ProgramStatus emitted");
    assert_eq!(priv_st.0, ProgramStatusKind::Waiting);
    assert_eq!(
        priv_st.1, None,
        "private session must not leak status message"
    );
}

#[test]
fn osc_9_99_777_parse_filter_progress_redact_and_rate_limit() {
    let mut t1 = CoreOscTracker::new("sess-n1".into(), None, ShellIntegrationStatus::Active);

    // ConEmu progress `9;4;...` and CWD `9;9;...` must be ignored
    let (ignored, _) = t1.feed(b"\x1b]9;4;1;50\x07\x1b]9;9;/tmp\x07");
    assert!(
        !ignored
            .iter()
            .any(|e| matches!(e, ShellEvent::Notification { .. })),
        "OSC 9;4; progress and 9;9; CWD must not fire notifications"
    );

    // Valid OSC 9 with embedded secret
    let (evs9, _) = t1.feed(
        b"\x1b]9;Build finished (key=sk-1234567890abcdefghijklmnop)\x07\
          \x1b]9;Second immediate spam notification\x07",
    );
    let notifs: Vec<_> = evs9
        .iter()
        .filter_map(|e| match e {
            ShellEvent::Notification {
                title,
                body,
                urgency,
                private_masked,
            } => Some((title.clone(), body.clone(), *urgency, *private_masked)),
            _ => None,
        })
        .collect();
    assert_eq!(notifs.len(), 1, "rate limiter must drop rapid duplicate");
    assert_eq!(t1.dropped_notification_count(), 1);
    assert_eq!(notifs[0].0, None);
    assert!(!notifs[0].1.contains("sk-1234567890"));
    assert!(notifs[0].1.contains("REDACTED"));
    assert_eq!(notifs[0].2, TerminalNotificationUrgency::Normal);
    assert!(!notifs[0].3);

    // OSC 777;notify;title;body
    let mut t2 = CoreOscTracker::new("sess-n2".into(), None, ShellIntegrationStatus::Active);
    let (evs777, _) = t2.feed(b"\x1b]777;notify;Deploy\x07\x1b]777;notify;Cluster\x1b\\");
    let n777 = evs777
        .iter()
        .find_map(|e| match e {
            ShellEvent::Notification { title, body, .. } => Some((title.clone(), body.clone())),
            _ => None,
        })
        .expect("OSC 777 notification emitted");
    assert_eq!(n777.0, None);
    assert_eq!(n777.1, "Deploy");

    let mut t3 = CoreOscTracker::new("sess-n3".into(), None, ShellIntegrationStatus::Active);
    let (evs777_full, _) = t3.feed(b"\x1b]777;notify;Helm Upgrade;Release prod-api ready\x07");
    let n777_full = evs777_full
        .iter()
        .find_map(|e| match e {
            ShellEvent::Notification { title, body, .. } => Some((title.clone(), body.clone())),
            _ => None,
        })
        .expect("OSC 777 title+body emitted");
    assert_eq!(n777_full.0.as_deref(), Some("Helm Upgrade"));
    assert_eq!(n777_full.1, "Release prod-api ready");

    // OSC 99 multi-chunk base64 with critical urgency
    let mut t4 = CoreOscTracker::new("sess-n4".into(), None, ShellIntegrationStatus::Active);
    let title_b64 = BASE64.encode(b"Pager Alert");
    let body_part1 = BASE64.encode(b"Disk full on ");
    let body_part2 = BASE64.encode(b"prod-db-01");
    let osc99 = format!(
        "\x1b]99;i=job1:d=0:e=1:p=title:u=2;{title_b64}\x1b\\\
         \x1b]99;i=job1:d=0:e=1:p=body;{body_part1}\x1b\\\
         \x1b]99;i=job1:d=1:e=1:p=body;{body_part2}\x1b\\"
    );
    let (evs99, _) = t4.feed(osc99.as_bytes());
    let n99 = evs99
        .iter()
        .find_map(|e| match e {
            ShellEvent::Notification {
                title,
                body,
                urgency,
                private_masked,
            } => Some((title.clone(), body.clone(), *urgency, *private_masked)),
            _ => None,
        })
        .expect("OSC 99 chunked notification emitted");
    assert_eq!(n99.0.as_deref(), Some("Pager Alert"));
    assert_eq!(n99.1, "Disk full on prod-db-01");
    assert_eq!(n99.2, TerminalNotificationUrgency::Critical);
    assert!(!n99.3);

    // Private mode masks OSC 99 body completely
    let mut t_priv = CoreOscTracker::new("sess-priv".into(), None, ShellIntegrationStatus::Active);
    t_priv.set_private_mode(true);
    let (evs_priv, _) = t_priv.feed(b"\x1b]777;notify;Secret Title;Root password is 12345\x07");
    let np = evs_priv
        .iter()
        .find_map(|e| match e {
            ShellEvent::Notification {
                title,
                body,
                private_masked,
                ..
            } => Some((title.clone(), body.clone(), *private_masked)),
            _ => None,
        })
        .expect("private masked notification emitted");
    assert_eq!(np.0, None);
    assert_eq!(np.1, "Private terminal notification");
    assert!(np.2);
}

#[tokio::test]
async fn live_session_syncs_osc7501_and_honors_osc_notifications_setting() {
    let base = std::env::temp_dir().join(format!("flip-v051-m1-{}", new_uuid_v7()));
    let paths = FlipPaths::from_data_dir(base.clone());
    paths.ensure_dirs().unwrap();
    let kc = Arc::new(InMemoryKeychain::default());
    let store = Arc::new(Store::open(&paths, kc).unwrap());
    let mgr = SessionManager::new();
    mgr.configure_shell_integration(Arc::clone(&store), &paths.data_dir)
        .unwrap();

    // Disable OSC notifications in settings -> OSC 9 suppressed, OSC 7501 still works
    let mut settings = store.get_settings().unwrap();
    settings.terminal.osc_notifications_enabled = false;
    store.save_settings(&settings).unwrap();

    let mut shell_rx = mgr.subscribe_shell_events();
    let info = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            ..Default::default()
        })
        .unwrap();

    mgr.send_input(
        &info.session_id,
        b"printf '\\033]9;Suppressed alert\\007\\033]7501;waiting;Need confirmation\\007'\n"
            .to_vec(),
    )
    .unwrap();

    let mut saw_status = false;
    let mut saw_notification = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(250), shell_rx.recv()).await {
            Ok(Ok(ev)) if ev.session_id == info.session_id => match ev.event {
                ShellEvent::ProgramStatus {
                    status: ProgramStatusKind::Waiting,
                    message,
                    ..
                } => {
                    assert_eq!(message.as_deref(), Some("Need confirmation"));
                    saw_status = true;
                    break;
                }
                ShellEvent::Notification { .. } => {
                    saw_notification = true;
                }
                _ => {}
            },
            _ => {}
        }
    }
    assert!(saw_status, "expected OSC 7501 waiting status from live PTY");
    assert!(
        !saw_notification,
        "OSC 9 notification must be suppressed when osc_notifications_enabled=false"
    );

    // SessionInfo snapshot reflects latest program_status
    let snap = mgr.get_session(&info.session_id).unwrap();
    assert_eq!(snap.program_status, Some(ProgramStatusKind::Waiting));
    assert_eq!(
        snap.program_status_message.as_deref(),
        Some("Need confirmation")
    );
    assert!(snap.program_status_updated_at_ms.is_some());

    mgr.close_session(&info.session_id).unwrap();
    let _ = std::fs::remove_dir_all(&base);
}
