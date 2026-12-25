use flip_core::pty::LocalPtyOptions;
use flip_core::session::{LiveLayoutNode, LiveLayoutTab, LiveWindowLayoutDoc, SessionManager};

fn spawn_local_in_window(mgr: &SessionManager, window_label: &str) -> String {
    let opts = LocalPtyOptions {
        shell: Some("/bin/sh".into()),
        cols: 80,
        rows: 24,
        enable_shell_integration: false,
        skip_runtime_shells: true,
        ..Default::default()
    };
    let info = mgr
        .create_local_session(opts)
        .expect("create local session");
    mgr.set_initial_session_owner(&info.session_id, window_label)
        .expect("set initial owner");
    info.session_id
}

fn pane(id: &str, sid: &str, title: &str) -> LiveLayoutNode {
    LiveLayoutNode::Pane {
        id: id.into(),
        session_id: sid.into(),
        title: title.into(),
    }
}

fn split(
    id: &str,
    dir: &str,
    ratio: f64,
    first: LiveLayoutNode,
    second: LiveLayoutNode,
) -> LiveLayoutNode {
    LiveLayoutNode::Split {
        id: id.into(),
        direction: dir.into(),
        ratio,
        first: Box::new(first),
        second: Box::new(second),
    }
}

fn tab(
    id: &str,
    active_pane_id: &str,
    zoomed_pane_id: Option<&str>,
    root: LiveLayoutNode,
) -> LiveLayoutTab {
    LiveLayoutTab {
        id: id.into(),
        title: id.into(),
        custom_title: None,
        active_pane_id: active_pane_id.into(),
        env_tag: None,
        pinned: false,
        mcp_group_path: None,
        zoomed_pane_id: zoomed_pane_id.map(str::to_string),
        root,
    }
}

#[tokio::test]
async fn t5_multi_window_layout_isolation_strict_seq_detach_and_close_guards() {
    let mgr = SessionManager::new();
    let s1 = spawn_local_in_window(&mgr, "main");
    let s2 = spawn_local_in_window(&mgr, "main");
    let s3 = spawn_local_in_window(&mgr, "win-sec-1");
    let s4 = spawn_local_in_window(&mgr, "win-sec-1");

    // 1. seq=0 is strictly rejected (must be > current.seq == 0)
    let doc_main_1 = LiveWindowLayoutDoc {
        version: 1,
        active_tab_id: "tab-m1".into(),
        tabs: vec![
            tab(
                "tab-m1",
                "p2",
                Some("p2"),
                split(
                    "sp-1",
                    "horizontal",
                    0.65,
                    pane("p1", &s1, "s1"),
                    pane("p2", &s2, "s2"),
                ),
            ),
            // Deliberately inject foreign window session s3 & bogus session id -> must be pruned!
            tab(
                "tab-foreign",
                "p3",
                None,
                split(
                    "sp-bad",
                    "vertical",
                    0.5,
                    pane("p3", &s3, "foreign"),
                    pane("p4", "ghost-id", "ghost"),
                ),
            ),
        ],
    };
    let raw_main_1 = serde_json::to_string(&doc_main_1).unwrap();
    let r0 = mgr.save_live_window_layout("main", 0, &raw_main_1).unwrap();
    assert!(!r0.accepted, "seq=0 must be rejected");
    assert_eq!(r0.seq, 0);

    // 2. seq=1 accepted; foreign & bogus sessions pruned, main split tree preserved intact
    let r1 = mgr.save_live_window_layout("main", 1, &raw_main_1).unwrap();
    assert!(r1.accepted);
    assert_eq!(r1.seq, 1);
    assert!(r1.pruned_session_ids.contains(&s3));
    assert!(r1.pruned_session_ids.contains(&"ghost-id".to_string()));

    let snap_main = mgr.get_live_window_layout("main");
    assert_eq!(snap_main.window_label, "main");
    assert_eq!(snap_main.seq, 1);
    let parsed_main: LiveWindowLayoutDoc =
        serde_json::from_str(snap_main.layout_json.as_deref().unwrap()).unwrap();
    assert_eq!(
        parsed_main.tabs.len(),
        1,
        "foreign-only tab must be dropped"
    );
    assert_eq!(parsed_main.tabs[0].active_pane_id, "p2");
    assert_eq!(parsed_main.tabs[0].zoomed_pane_id.as_deref(), Some("p2"));
    match &parsed_main.tabs[0].root {
        LiveLayoutNode::Split {
            direction, ratio, ..
        } => {
            assert_eq!(direction, "horizontal");
            assert!((*ratio - 0.65).abs() < 1e-6);
        }
        other => panic!("expected split root, got {other:?}"),
    }

    // 3. Same seq=1 with DIFFERENT content MUST be rejected (strict `seq > current.seq`)
    let doc_main_alt = LiveWindowLayoutDoc {
        version: 1,
        active_tab_id: "tab-m1".into(),
        tabs: vec![tab("tab-m1", "p1", None, pane("p1", &s1, "only-s1"))],
    };
    let r_dup = mgr
        .save_live_window_layout("main", 1, &serde_json::to_string(&doc_main_alt).unwrap())
        .unwrap();
    assert!(
        !r_dup.accepted,
        "same seq=1 with different content must be rejected"
    );
    assert_eq!(r_dup.seq, 1);
    // Stored layout still has both s1 and s2
    let still_main: LiveWindowLayoutDoc = serde_json::from_str(
        mgr.get_live_window_layout("main")
            .layout_json
            .as_deref()
            .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        still_main.tabs[0].root,
        LiveLayoutNode::Split { .. }
    ));

    // 4. Secondary window has completely isolated layout & seq space
    let doc_sec = LiveWindowLayoutDoc {
        version: 1,
        active_tab_id: "tab-s1".into(),
        tabs: vec![tab(
            "tab-s1",
            "ps1",
            None,
            split(
                "sp-sec",
                "vertical",
                0.35,
                pane("ps1", &s3, "s3"),
                pane("ps2", &s4, "s4"),
            ),
        )],
    };
    let rs1 = mgr
        .save_live_window_layout("win-sec-1", 1, &serde_json::to_string(&doc_sec).unwrap())
        .unwrap();
    assert!(rs1.accepted);
    assert!(rs1.pruned_session_ids.is_empty());

    // Advance main to seq=5, verify out-of-order seq=3 rejected, then reload inherits seq=5 and seq=6 succeeds
    let r5 = mgr.save_live_window_layout("main", 5, &raw_main_1).unwrap();
    assert!(r5.accepted);
    assert_eq!(r5.seq, 5);
    let r3 = mgr.save_live_window_layout("main", 3, &raw_main_1).unwrap();
    assert!(!r3.accepted);
    assert_eq!(r3.seq, 5);
    let reloaded_seq = mgr.get_live_window_layout("main").seq;
    assert_eq!(reloaded_seq, 5);
    let r6 = mgr
        .save_live_window_layout("main", reloaded_seq + 1, &raw_main_1)
        .unwrap();
    assert!(r6.accepted);
    assert_eq!(r6.seq, 6);

    // 5. Atomic detach: transferring s1 from "main" -> "win-sec-2" removes s1 from main's layout,
    //    collapses split -> single pane s2, and atomically bumps main's seq from 6 -> 7!
    mgr.transfer_session_owner(&s1, "win-sec-2").unwrap();
    let after_detach = mgr.get_live_window_layout("main");
    assert_eq!(
        after_detach.seq, 7,
        "detach must atomically bump source window seq"
    );
    let main_after: LiveWindowLayoutDoc =
        serde_json::from_str(after_detach.layout_json.as_deref().unwrap()).unwrap();
    assert_eq!(main_after.tabs.len(), 1);
    assert_eq!(
        main_after.tabs[0].zoomed_pane_id, None,
        "collapsed 1-pane tab clears zoomedPaneId"
    );
    match &main_after.tabs[0].root {
        LiveLayoutNode::Pane { session_id, .. } => assert_eq!(session_id, &s2),
        other => panic!("expected collapsed pane s2, got {other:?}"),
    }

    // Delayed debounced save from "main" with seq=7 (stale pre-detach snapshot) is REJECTED!
    let r_stale = mgr.save_live_window_layout("main", 7, &raw_main_1).unwrap();
    assert!(!r_stale.accepted);
    assert_eq!(r_stale.seq, 7);

    // Even a newer seq=8 save from "main" accidentally mentioning s1 has s1 pruned!
    let r8 = mgr.save_live_window_layout("main", 8, &raw_main_1).unwrap();
    assert!(r8.accepted);
    assert!(r8.pruned_session_ids.contains(&s1));
    let main_after_8: LiveWindowLayoutDoc = serde_json::from_str(
        mgr.get_live_window_layout("main")
            .layout_json
            .as_deref()
            .unwrap(),
    )
    .unwrap();
    match &main_after_8.tabs[0].root {
        LiveLayoutNode::Pane { session_id, .. } => assert_eq!(session_id, &s2),
        other => panic!("s1 should remain pruned from main, got {other:?}"),
    }

    // Destination window "win-sec-2" now owns s1 cleanly
    let doc_sec2 = LiveWindowLayoutDoc {
        version: 1,
        active_tab_id: "tab-d1".into(),
        tabs: vec![tab("tab-d1", "pd1", None, pane("pd1", &s1, "detached-s1"))],
    };
    let rs2 = mgr
        .save_live_window_layout("win-sec-2", 1, &serde_json::to_string(&doc_sec2).unwrap())
        .unwrap();
    assert!(rs2.accepted);
    assert!(rs2.pruned_session_ids.is_empty());

    // 6. Session exit/close collapses surviving split on read without losing sibling session
    mgr.close_session(&s4).unwrap();
    let sec1_snap = mgr.get_live_window_layout("win-sec-1");
    let sec1_after_close: LiveWindowLayoutDoc =
        serde_json::from_str(sec1_snap.layout_json.as_deref().unwrap()).unwrap();
    match &sec1_after_close.tabs[0].root {
        LiveLayoutNode::Pane { session_id, .. } => assert_eq!(session_id, &s3),
        other => panic!("expected collapsed pane s3 after s4 closed, got {other:?}"),
    }

    // 7. Closed window guard: mark_window_closed wipes layout and blocks late debounced writes
    mgr.mark_window_closed("win-sec-1");
    assert_eq!(mgr.get_live_window_layout("win-sec-1").layout_json, None);
    let late_write = mgr
        .save_live_window_layout("win-sec-1", 99, &serde_json::to_string(&doc_sec).unwrap())
        .unwrap();
    assert!(
        !late_write.accepted,
        "closed window must reject late layout writes"
    );
    assert!(
        late_write.closed,
        "closed window rejection must report closed=true"
    );
    assert_eq!(mgr.get_live_window_layout("win-sec-1").layout_json, None);

    // Main and win-sec-2 remain completely unaffected
    assert!(mgr.get_live_window_layout("main").layout_json.is_some());
    assert!(
        mgr.get_live_window_layout("win-sec-2")
            .layout_json
            .is_some()
    );

    mgr.close_all();
}
