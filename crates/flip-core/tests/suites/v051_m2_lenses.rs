use flip_core::cluster::ClusterParseStatus;
use flip_core::cluster::command::{ClusterLensKind, detect_display_lens};
use flip_core::cluster::custom_lens::{
    CustomLensAnomalyRule, CustomLensColumn, CustomLensDelimiter, CustomLensParserKind,
    CustomLensRule, CustomLensSeverity, test_custom_lens_rule, validate_custom_lens_rules,
};
use flip_core::cluster::structured::{
    StructuredRowSeverity, builtin_cluster_presets, parse_single_command_lens,
    parse_single_command_lens_with_custom,
};

#[test]
fn wave2_display_detection_and_presets_cover_all_seven_lenses() {
    assert_eq!(
        detect_display_lens("sudo journalctl -u nginx -n 50 -o json"),
        Some(ClusterLensKind::JournalctlLogs)
    );
    assert_eq!(
        detect_display_lens("sudo lsof -i -P -n"),
        Some(ClusterLensKind::OpenFiles)
    );
    assert_eq!(
        detect_display_lens("git -C /srv/app status --porcelain"),
        Some(ClusterLensKind::GitStatus)
    );
    assert_eq!(
        detect_display_lens("git log --oneline -n 20"),
        Some(ClusterLensKind::GitLog)
    );
    assert_eq!(
        detect_display_lens("tofu -chdir=infra plan"),
        Some(ClusterLensKind::TerraformPlan)
    );
    assert_eq!(
        detect_display_lens("helm -n prod list -o json"),
        Some(ClusterLensKind::HelmReleases)
    );
    assert_eq!(
        detect_display_lens("ping -c 4 1.1.1.1"),
        Some(ClusterLensKind::NetworkDiag)
    );
    assert_eq!(
        detect_display_lens("dig +noall +answer example.com"),
        Some(ClusterLensKind::NetworkDiag)
    );

    let presets = builtin_cluster_presets();
    assert!(presets.iter().any(|p| p.id == "journalctl_errors"));
    assert!(presets.iter().any(|p| p.id == "open_files"));
    assert!(presets.iter().any(|p| p.id == "helm_releases"));
}

#[test]
fn wave2_parsers_handle_normal_anomaly_and_truncated_skip() {
    // 1. Journalctl NDJSON + ERR/WARNING highlight
    let j_out = r#"{"__REALTIME_TIMESTAMP":"1734700000000000","_SYSTEMD_UNIT":"nginx.service","PRIORITY":"3","MESSAGE":"upstream timed out"}
{"__REALTIME_TIMESTAMP":"1734700001000000","_SYSTEMD_UNIT":"nginx.service","PRIORITY":"4","MESSAGE":"reloading config"}
{"__REALTIME_TIMESTAMP":"1734700002000000","_SYSTEMD_UNIT":"nginx.service","PRIORITY":"6","MESSAGE":"worker started"}"#;
    let (st, tbl) = parse_single_command_lens("journalctl -o json", j_out, Some(0), false);
    assert_eq!(st, ClusterParseStatus::Parsed);
    let tbl = tbl.unwrap();
    assert_eq!(tbl.lens, ClusterLensKind::JournalctlLogs);
    assert_eq!(tbl.rows.len(), 3);
    assert_eq!(tbl.rows[0].severity, StructuredRowSeverity::Danger);
    assert_eq!(tbl.rows[1].severity, StructuredRowSeverity::Warn);
    assert_eq!(tbl.rows[2].severity, StructuredRowSeverity::Normal);
    assert_eq!(tbl.anomaly_row_count, 2);

    // Truncated skips strictly
    let (st_trunc, tbl_trunc) =
        parse_single_command_lens("journalctl -o json", j_out, Some(0), true);
    assert_eq!(st_trunc, ClusterParseStatus::SkippedIncomplete);
    assert!(tbl_trunc.is_none());

    // 2. OpenFiles (lsof) with CLOSE_WAIT warning
    let lsof_out = "\
COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
nginx    1024 root    6u  IPv4  12345      0t0  TCP *:80 (LISTEN)
java     2048  app   42u  IPv4  98765      0t0  TCP 10.0.0.1:45122->10.0.0.9:3306 (CLOSE_WAIT)";
    let (st, tbl) = parse_single_command_lens("lsof -i -P -n", lsof_out, Some(0), false);
    assert_eq!(st, ClusterParseStatus::Parsed);
    let tbl = tbl.unwrap();
    assert_eq!(tbl.lens, ClusterLensKind::OpenFiles);
    assert_eq!(tbl.rows.len(), 2);
    assert_eq!(tbl.rows[1].severity, StructuredRowSeverity::Warn);

    // 3. GitStatus porcelain conflict -> Danger, modified -> Warn
    let gs_out = "## main...origin/main\nUU src/main.rs\n M Cargo.toml\n?? temp.log\n";
    let (st, tbl) = parse_single_command_lens("git status --porcelain -b", gs_out, Some(0), false);
    assert_eq!(st, ClusterParseStatus::Parsed);
    let tbl = tbl.unwrap();
    assert_eq!(tbl.lens, ClusterLensKind::GitStatus);
    assert_eq!(tbl.rows.len(), 4);
    assert_eq!(tbl.rows[1].severity, StructuredRowSeverity::Danger);
    assert_eq!(tbl.rows[2].severity, StructuredRowSeverity::Warn);
    assert_eq!(tbl.rows[3].severity, StructuredRowSeverity::Warn);

    // 4. GitLog oneline & multi-line
    let gl_out = "a1b2c3d feat: add parked panes\n0e50dc2 fix: approval timer\n";
    let (st, tbl) = parse_single_command_lens("git log --oneline -n 2", gl_out, Some(0), false);
    assert_eq!(st, ClusterParseStatus::Parsed);
    let tbl = tbl.unwrap();
    assert_eq!(tbl.lens, ClusterLensKind::GitLog);
    assert_eq!(tbl.rows.len(), 2);
    assert_eq!(tbl.rows[0].cells[0], "a1b2c3d");

    // 5. Terraform plan destroy/replace -> Danger, update -> Warn
    let tf_out = "\
Terraform will perform the following actions:
  # aws_db_instance.main must be replaced
  # aws_s3_bucket.logs will be updated in-place
  # aws_iam_role.worker will be created
Plan: 2 to add, 1 to change, 1 to destroy.";
    let (st, tbl) = parse_single_command_lens("terraform plan", tf_out, Some(0), false);
    assert_eq!(st, ClusterParseStatus::Parsed);
    let tbl = tbl.unwrap();
    assert_eq!(tbl.lens, ClusterLensKind::TerraformPlan);
    assert_eq!(tbl.rows.len(), 4);
    assert_eq!(tbl.rows[0].severity, StructuredRowSeverity::Danger);
    assert_eq!(tbl.rows[1].severity, StructuredRowSeverity::Warn);
    assert_eq!(tbl.rows[2].severity, StructuredRowSeverity::Normal);
    assert_eq!(tbl.rows[3].severity, StructuredRowSeverity::Danger);

    // 6. Helm list JSON failed -> Danger, pending-upgrade -> Warn
    let helm_out = r#"[
      {"name":"api","namespace":"prod","revision":"12","status":"deployed","chart":"api-1.2.0","app_version":"1.2.0"},
      {"name":"worker","namespace":"prod","revision":"7","status":"failed","chart":"worker-0.9.1","app_version":"0.9.1"},
      {"name":"cron","namespace":"prod","revision":"3","status":"pending-upgrade","chart":"cron-0.4.0","app_version":"0.4.0"}
    ]"#;
    let (st, tbl) = parse_single_command_lens("helm list -A -o json", helm_out, Some(0), false);
    assert_eq!(st, ClusterParseStatus::Parsed);
    let tbl = tbl.unwrap();
    assert_eq!(tbl.lens, ClusterLensKind::HelmReleases);
    assert_eq!(tbl.rows.len(), 3);
    assert_eq!(tbl.rows[0].severity, StructuredRowSeverity::Normal);
    assert_eq!(tbl.rows[1].severity, StructuredRowSeverity::Danger);
    assert_eq!(tbl.rows[2].severity, StructuredRowSeverity::Warn);

    // 7. NetworkDiag ping with loss -> Danger, dig NXDOMAIN -> Danger
    let ping_out = "\
PING 10.0.0.5 (10.0.0.5): 56 data bytes
--- 10.0.0.5 ping statistics ---
4 packets transmitted, 2 received, 50.0% packet loss
round-trip min/avg/max/stddev = 1.2/3.4/5.6/0.5 ms";
    let (st, tbl) = parse_single_command_lens("ping -c 4 10.0.0.5", ping_out, Some(0), false);
    assert_eq!(st, ClusterParseStatus::Parsed);
    let tbl = tbl.unwrap();
    assert_eq!(tbl.lens, ClusterLensKind::NetworkDiag);
    assert_eq!(tbl.rows[0].severity, StructuredRowSeverity::Danger);

    let dig_out = "\
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 12345
;; QUESTION SECTION:
;missing.internal. IN A";
    let (st, tbl) = parse_single_command_lens("dig missing.internal", dig_out, Some(0), false);
    assert_eq!(st, ClusterParseStatus::Parsed);
    let tbl = tbl.unwrap();
    assert_eq!(tbl.rows[0].severity, StructuredRowSeverity::Danger);
}

#[test]
fn custom_lenses_support_all_three_parsers_override_precedence_and_reject_bad_regex() {
    // 1. RegexRows custom lens
    let regex_rule = CustomLensRule {
        id: "r-queue".into(),
        name: "Queue Depth".into(),
        enabled: true,
        override_builtin: false,
        command_pattern: r"^mqctl\s+queues".into(),
        parser_kind: CustomLensParserKind::RegexRows,
        row_regex: Some(r"^([a-z0-9_-]+)\s+depth=(\d+)\s+state=(\w+)$".into()),
        delimiter: None,
        custom_delimiter: None,
        has_header: false,
        max_columns: None,
        root_path: None,
        columns: vec![
            CustomLensColumn {
                label: "Queue".into(),
                group: Some(1),
                path: None,
                numeric: false,
            },
            CustomLensColumn {
                label: "Depth".into(),
                group: Some(2),
                path: None,
                numeric: true,
            },
            CustomLensColumn {
                label: "State".into(),
                group: Some(3),
                path: None,
                numeric: false,
            },
        ],
        anomaly_rules: vec![CustomLensAnomalyRule {
            column_index: 2,
            match_regex: r"^(STALLED|ERROR)$".into(),
            severity: CustomLensSeverity::Danger,
            reason: "Queue stalled".into(),
        }],
    };

    let sample_mq = "orders depth=12 state=OK\npayments depth=994 state=STALLED\n";
    let res = test_custom_lens_rule(&regex_rule, "sudo mqctl queues", sample_mq).unwrap();
    assert!(res.command_matched);
    assert_eq!(res.parse_status, ClusterParseStatus::Parsed);
    let tbl = res.table.unwrap();
    assert_eq!(tbl.lens, ClusterLensKind::Custom);
    assert_eq!(tbl.title, "Queue Depth");
    assert_eq!(tbl.rows.len(), 2);
    assert_eq!(tbl.rows[1].severity, StructuredRowSeverity::Danger);
    assert_eq!(tbl.anomaly_row_count, 1);

    // 2. DelimitedTable custom lens
    let delim_rule = CustomLensRule {
        id: "r-delim".into(),
        name: "Custom CSV".into(),
        enabled: true,
        override_builtin: false,
        command_pattern: r"^report-cli".into(),
        parser_kind: CustomLensParserKind::DelimitedTable,
        row_regex: None,
        delimiter: Some(CustomLensDelimiter::Comma),
        custom_delimiter: None,
        has_header: true,
        max_columns: Some(3),
        root_path: None,
        columns: vec![],
        anomaly_rules: vec![CustomLensAnomalyRule {
            column_index: 1,
            match_regex: r"^DEGRADED$".into(),
            severity: CustomLensSeverity::Warn,
            reason: "Node degraded".into(),
        }],
    };
    let (st, tbl) = parse_single_command_lens_with_custom(
        "report-cli --csv",
        "Node,Health,Version\nnode-1,OK,1.0\nnode-2,DEGRADED,1.0\n",
        Some(0),
        false,
        &[delim_rule],
    );
    assert_eq!(st, ClusterParseStatus::Parsed);
    let tbl = tbl.unwrap();
    assert_eq!(tbl.columns.len(), 3);
    assert_eq!(tbl.rows[1].severity, StructuredRowSeverity::Warn);

    // 3. JsonArray custom lens with dot-path + overrideBuiltin precedence
    let json_rule_no_override = CustomLensRule {
        id: "r-df-custom".into(),
        name: "Custom DF".into(),
        enabled: true,
        override_builtin: false,
        command_pattern: r"^df\b".into(),
        parser_kind: CustomLensParserKind::JsonArray,
        row_regex: None,
        delimiter: None,
        custom_delimiter: None,
        has_header: false,
        max_columns: None,
        root_path: Some("items".into()),
        columns: vec![
            CustomLensColumn {
                label: "Name".into(),
                group: None,
                path: Some("meta.name".into()),
                numeric: false,
            },
            CustomLensColumn {
                label: "Status".into(),
                group: None,
                path: Some("status".into()),
                numeric: false,
            },
        ],
        anomaly_rules: vec![],
    };
    // Built-in df wins when override_builtin=false
    let df_out = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 10000 5000 5000 50% /\n";
    let (st_builtin, tbl_builtin) = parse_single_command_lens_with_custom(
        "df -Pk",
        df_out,
        Some(0),
        false,
        std::slice::from_ref(&json_rule_no_override),
    );
    assert_eq!(st_builtin, ClusterParseStatus::Parsed);
    assert_eq!(tbl_builtin.unwrap().lens, ClusterLensKind::DiskUsage);

    // When override_builtin=true, custom lens takes precedence on matching output,
    // AND falls back cleanly to built-in df when output produces 0 custom rows!
    let mut json_rule_override = json_rule_no_override;
    json_rule_override.override_builtin = true;
    let json_sample = r#"{"items":[{"meta":{"name":"vol-1"},"status":"ok"}]}"#;
    let (st_over, tbl_over) = parse_single_command_lens_with_custom(
        "df --json",
        json_sample,
        Some(0),
        false,
        std::slice::from_ref(&json_rule_override),
    );
    assert_eq!(st_over, ClusterParseStatus::Parsed);
    let t_over = tbl_over.unwrap();
    assert_eq!(t_over.lens, ClusterLensKind::Custom);
    assert_eq!(t_over.rows[0].cells, vec!["vol-1", "ok"]);

    let (st_fb, tbl_fb) = parse_single_command_lens_with_custom(
        "df -Pk",
        df_out,
        Some(0),
        false,
        std::slice::from_ref(&json_rule_override),
    );
    assert_eq!(st_fb, ClusterParseStatus::Parsed);
    assert_eq!(
        tbl_fb.unwrap().lens,
        ClusterLensKind::DiskUsage,
        "override_builtin rule returning 0 rows must fall back gracefully to built-in lens"
    );

    // 4. Reject out-of-bounds anomaly column_index
    let mut bad_col_rule = json_rule_override;
    bad_col_rule.anomaly_rules.push(CustomLensAnomalyRule {
        column_index: 99,
        match_regex: "ERR".into(),
        severity: CustomLensSeverity::Danger,
        reason: "oob".into(),
    });
    assert!(validate_custom_lens_rules(&[bad_col_rule]).is_err());

    // 5. Reject invalid / oversized regex (compile-time NFA size cap)
    let bad_regex_rule = CustomLensRule {
        id: "r-bad".into(),
        name: "Bad Regex".into(),
        enabled: true,
        override_builtin: false,
        command_pattern: r"a{100000}".into(),
        parser_kind: CustomLensParserKind::DelimitedTable,
        row_regex: None,
        delimiter: Some(CustomLensDelimiter::Whitespace),
        custom_delimiter: None,
        has_header: false,
        max_columns: None,
        root_path: None,
        columns: vec![],
        anomaly_rules: vec![],
    };
    assert!(
        validate_custom_lens_rules(&[bad_regex_rule]).is_err(),
        "oversized regex exceeding 256 KiB NFA limit must be rejected"
    );
}

#[test]
fn zsh_prompt_sp_does_not_break_single_pane_git_log_lens() {
    use flip_core::shell_integration::osc::{CoreOscTracker, ShellIntegrationStatus};

    let mut tracker = CoreOscTracker::new(
        "sess-zsh-git".into(),
        None,
        ShellIntegrationStatus::Injecting,
    );
    let b64_cmd = "Z2l0IGxvZyAtLW9uZWxpbmUgLW4gMg=="; // `git log --oneline -n 2`
    let stream = format!(
        "\x1b]133;A\x07$ \x1b]133;B\x07\
         \x1b]1337;SetUserVar=flip_command={b64_cmd}\x07\
         \x1b]133;C\x07\
         \x1b[33m50eeaf7\x1b[m\x1b[33m (\x1b[m\x1b[1;36mHEAD\x1b[m\x1b[33m -> \x1b[m\x1b[1;32mmain\x1b[m\x1b[33m)\x1b[m fix CR findings\r\n\
         \x1b[33m5751536\x1b[m docs update\r\n\
         \x1b[1m\x1b[7m%\x1b[27m\x1b[1m\x1b[0m                                                  \r \r\
         \x1b]133;D;0\x07"
    );
    tracker.feed(stream.as_bytes());
    let blk = tracker.blocks.last().expect("block recorded");
    assert_eq!(blk.command, "git log --oneline -n 2");
    assert_eq!(blk.lens_kind, Some(ClusterLensKind::GitLog));
    assert_eq!(blk.lens_row_count, Some(2));
}
