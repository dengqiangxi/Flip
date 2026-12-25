//! Integration tests for Flip v0.5.2 (M1 GitDiff Lens, M2 Cross-Session Live Block Search,
//! M3 Built-in Ops Custom Lens Template Library).

use flip_core::cluster::ClusterParseStatus;
use flip_core::cluster::command::{ClusterLensKind, detect_display_lens};
use flip_core::cluster::custom_lens::{
    builtin_custom_lens_templates, command_matches_custom_rule, test_custom_lens_rule,
    validate_custom_lens_rule,
};
use flip_core::cluster::structured::{StructuredRowSeverity, parse_single_command_lens};
use flip_core::keychain::InMemoryKeychain;
use flip_core::paths::FlipPaths;
use flip_core::pty::LocalPtyOptions;
use flip_core::session::{LiveBlockSearchQuery, SessionManager};
use flip_core::shell_integration::osc::{CoreOscTracker, ShellIntegrationStatus};
use flip_core::store::{Store, new_uuid_v7};
use std::sync::Arc;
use std::time::Duration;

#[test]
fn m1_git_diff_lens_detects_parses_and_falls_back_on_raw_patch() {
    assert_eq!(
        detect_display_lens("git diff HEAD~1"),
        Some(ClusterLensKind::GitDiff)
    );
    assert_eq!(
        detect_display_lens("git -C /srv/app show 50eeaf7"),
        Some(ClusterLensKind::GitDiff)
    );
    assert_eq!(
        detect_display_lens("diff -u old.conf new.conf"),
        Some(ClusterLensKind::GitDiff)
    );

    let diff_out = "\
diff --git a/src/server.rs b/src/server.rs
index 1111111..2222222 100644
--- a/src/server.rs
+++ b/src/server.rs
@@ -12,4 +12,5 @@ fn serve() {
     let port = 8080;
-    let workers = 2;
+    let workers = 8;
+    let keepalive = true;
     start(port, workers);
 }
diff --git a/legacy.conf b/legacy.conf
deleted file mode 100644
--- a/legacy.conf
+++ /dev/null
@@ -1,2 +0,0 @@
-old=1
-deprecated=2
";
    let (st, tbl) = parse_single_command_lens("git diff", diff_out, Some(0), false);
    assert_eq!(st, ClusterParseStatus::Parsed);
    let tbl = tbl.expect("GitDiff structured summary table");
    assert_eq!(tbl.lens, ClusterLensKind::GitDiff);
    assert_eq!(tbl.rows.len(), 2);
    assert_eq!(
        tbl.rows[0].cells,
        vec!["src/server.rs", "modified", "2", "1", "1"]
    );
    assert_eq!(tbl.rows[0].severity, StructuredRowSeverity::Normal);
    assert_eq!(
        tbl.rows[1].cells,
        vec!["legacy.conf", "deleted", "0", "2", "1"]
    );
    assert_eq!(tbl.rows[1].severity, StructuredRowSeverity::Warn);
    assert_eq!(tbl.anomaly_row_count, 1);

    // Even an unrecognized command (e.g. `cat change.patch`) auto-detects unified diff!
    let (st2, tbl2) = parse_single_command_lens("cat change.patch", diff_out, Some(0), false);
    assert_eq!(st2, ClusterParseStatus::Parsed);
    assert_eq!(tbl2.unwrap().lens, ClusterLensKind::GitDiff);

    // Truncated diff must NOT pretend to be complete
    let (st_trunc, tbl_trunc) = parse_single_command_lens("git diff", diff_out, Some(0), true);
    assert_eq!(st_trunc, ClusterParseStatus::SkippedIncomplete);
    assert!(tbl_trunc.is_none());
}

#[test]
fn m2_osc_tracker_search_blocks_covers_command_output_lens_filters_and_redaction() {
    let mut tracker = CoreOscTracker::new(
        "sess-search-1".into(),
        None,
        ShellIntegrationStatus::Injecting,
    );

    // Block 1: failing command with redacted secret token in output
    let b64_c1 = "Y3VybCAtcyBodHRwOi8vYXBpL2hlYWx0aA=="; // `curl -s http://api/health`
    let s1 = format!(
        "\x1b]133;A\x07$ \x1b]133;B\x07\
         \x1b]1337;SetUserVar=flip_command={b64_c1}\x07\
         \x1b]133;C\x07ERROR: upstream OOMKilled with token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890\r\n\
         \x1b]133;D;1\x07"
    );
    tracker.feed(s1.as_bytes());

    // Block 2: successful df -Pk with danger mount (>90%)
    let b64_c2 = "ZGYgLVBr"; // `df -Pk`
    let s2 = format!(
        "\x1b]133;A\x07$ \x1b]133;B\x07\
         \x1b]1337;SetUserVar=flip_command={b64_c2}\x07\
         \x1b]133;C\x07Filesystem 1024-blocks Used Available Capacity Mounted on\r\n\
         /dev/nvme0n1p1 100000 96000 4000 96% /data\r\n\
         \x1b]133;D;0\x07"
    );
    tracker.feed(s2.as_bytes());

    // 1. Output match + verifies secret token was redacted and never leaked into snippet!
    let oom_hits = tracker.search_blocks("oomkilled", false, false, None);
    assert_eq!(oom_hits.len(), 1);
    assert_eq!(oom_hits[0].match_source, "output");
    assert_eq!(oom_hits[0].block.exit_code, Some(1));
    assert!(
        !oom_hits[0]
            .snippet
            .contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890")
    );
    assert!(oom_hits[0].snippet.contains("[REDACTED"));

    // Raw secret cannot be matched either
    assert!(
        tracker
            .search_blocks("ghp_abcdefghijklmnopqrstuvwxyz", false, false, None)
            .is_empty()
    );

    // 2. Lens match + anomaly filter
    let lens_hits = tracker.search_blocks("/data", false, true, Some(ClusterLensKind::DiskUsage));
    assert_eq!(lens_hits.len(), 1);
    assert_eq!(lens_hits[0].match_source, "lens");
    assert_eq!(
        lens_hits[0].block.lens_kind,
        Some(ClusterLensKind::DiskUsage)
    );

    // 3. Only-failed filter isolates block 1
    let failed_hits = tracker.search_blocks("", true, false, None);
    assert_eq!(failed_hits.len(), 1);
    assert_eq!(failed_hits[0].block.command, "curl -s http://api/health");
}

#[test]
fn m3_all_eight_ops_lens_templates_validate_match_parse_and_do_not_override_builtins() {
    let templates = builtin_custom_lens_templates();
    assert_eq!(templates.len(), 8);

    let mut seen_ids = std::collections::HashSet::new();
    for tpl in &templates {
        assert!(
            tpl.id.starts_with("tpl-"),
            "template id must use tpl- prefix: {}",
            tpl.id
        );
        assert_eq!(tpl.id, tpl.rule.id);
        assert!(
            seen_ids.insert(tpl.id.clone()),
            "duplicate template id {}",
            tpl.id
        );
        assert!(
            !tpl.rule.override_builtin,
            "template {} must default override_builtin=false",
            tpl.id
        );
        validate_custom_lens_rule(&tpl.rule)
            .unwrap_or_else(|e| panic!("template {} failed validation: {e}", tpl.id));
        assert!(
            detect_display_lens(&tpl.sample_command).is_none(),
            "template {} sample '{}' collides with a built-in lens",
            tpl.id,
            tpl.sample_command
        );
        assert!(
            command_matches_custom_rule(&tpl.sample_command, &tpl.rule),
            "template {} commandPattern did not match sample '{}'",
            tpl.id,
            tpl.sample_command
        );

        let res = test_custom_lens_rule(&tpl.rule, &tpl.sample_command, &tpl.sample_output)
            .unwrap_or_else(|e| panic!("template {} test execution failed: {e}", tpl.id));
        assert!(
            res.command_matched,
            "template {} command_matched=false",
            tpl.id
        );
        assert_eq!(
            res.parse_status,
            ClusterParseStatus::Parsed,
            "template {} failed to parse its sample output: {:?}",
            tpl.id,
            res.message
        );
        let tbl = res.table.expect("parsed table");
        assert!(
            !tbl.rows.is_empty(),
            "template {} produced 0 rows for its own sample",
            tpl.id
        );

        // Verify anomaly rules fire on templates whose samples intentionally include abnormal rows
        if matches!(
            tpl.id.as_str(),
            "tpl-nginx-test"
                | "tpl-redis-info"
                | "tpl-mysql-processlist"
                | "tpl-jvm-jstat-gc"
                | "tpl-supervisor-status"
        ) {
            assert!(
                tbl.anomaly_row_count >= 1,
                "template {} expected >=1 anomaly row on its sample",
                tpl.id
            );
        }
    }
}

#[tokio::test]
async fn m2_live_session_manager_search_enforces_private_and_cross_window_isolation() {
    let tmp = std::env::temp_dir().join(format!("flip-v052-search-{}", new_uuid_v7()));
    let paths = FlipPaths::from_data_dir(tmp.clone());
    paths.ensure_dirs().unwrap();
    let kc = Arc::new(InMemoryKeychain::default());
    let store = Arc::new(Store::open(&paths, kc).unwrap());
    let mgr = SessionManager::new();
    mgr.configure_shell_integration(Arc::clone(&store), &paths.data_dir)
        .unwrap();

    let norm = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            ..Default::default()
        })
        .unwrap();
    let priv_win1 = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            ..Default::default()
        })
        .unwrap();
    let priv_win2 = mgr
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            ..Default::default()
        })
        .unwrap();

    mgr.set_session_private_mode(&priv_win1.session_id, true, false)
        .unwrap();
    mgr.set_session_private_mode(&priv_win2.session_id, true, false)
        .unwrap();
    // Attach private sessions to distinct windows to verify strict cross-window privacy isolation
    let _h1 = mgr
        .attach_session_for_window(&priv_win1.session_id, Some("win-main"))
        .unwrap();
    let _h2 = mgr
        .attach_session_for_window(&priv_win2.session_id, Some("win-other"))
        .unwrap();

    // Emit OSC 133 command blocks in all three sessions using distinct markers
    let marker = "FLIP_V052_SEARCH_MARKER";
    for (sid, tag) in [
        (&norm.session_id, "NORMAL_HIT"),
        (&priv_win1.session_id, "PRIV_WIN1_HIT"),
        (&priv_win2.session_id, "PRIV_WIN2_HIT"),
    ] {
        let cmd = format!(
            "printf '\\033]1337;SetUserVar=flip_command=ZWNobyB0ZXN0\\007\\033]133;C\\007{marker}_{tag}\\r\\n\\033]133;D;0\\007'\n"
        );
        mgr.send_input(sid, cmd.into_bytes()).unwrap();
    }

    // Wait briefly for shells to process the printf and record blocks
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let ready = [
            &norm.session_id,
            &priv_win1.session_id,
            &priv_win2.session_id,
        ]
        .iter()
        .all(|sid| !mgr.get_command_blocks(sid).unwrap_or_default().is_empty());
        if ready || tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 1. Default search (`include_private: false`) sees ONLY the normal session
    let default_hits = mgr.search_live_command_blocks(
        &LiveBlockSearchQuery {
            query: marker.into(),
            include_private: false,
            ..Default::default()
        },
        Some("win-main"),
    );
    assert_eq!(default_hits.len(), 1);
    assert_eq!(default_hits[0].session_id, norm.session_id);
    assert!(!default_hits[0].private_session);
    assert!(default_hits[0].snippet.contains("NORMAL_HIT"));

    // 2. Explicit `include_private: true` from `win-main` sees normal + win-main private, NEVER win-other private!
    let opt_in_hits = mgr.search_live_command_blocks(
        &LiveBlockSearchQuery {
            query: marker.into(),
            include_private: true,
            ..Default::default()
        },
        Some("win-main"),
    );
    let hit_sids: std::collections::HashSet<&str> =
        opt_in_hits.iter().map(|h| h.session_id.as_str()).collect();
    assert!(hit_sids.contains(norm.session_id.as_str()));
    assert!(hit_sids.contains(priv_win1.session_id.as_str()));
    assert!(
        !hit_sids.contains(priv_win2.session_id.as_str()),
        "cross-window private session must never leak into another window's live search"
    );

    let _ = mgr.close_session(&norm.session_id);
    let _ = mgr.close_session(&priv_win1.session_id);
    let _ = mgr.close_session(&priv_win2.session_id);
    let _ = std::fs::remove_dir_all(&tmp);
}
