use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;

use flip_core::bundle::{
    ExportOptions, ImportStrategy, export_bundle, export_hosts_list, import_bundle,
    preview_export_summary, preview_import_bundle, validate_bundle,
};
use flip_core::error::FlipError;
use flip_core::keychain::InMemoryKeychain;
use flip_core::paths::FlipPaths;
use flip_core::recording::{SessionRecorder, list_session_logs, read_session_log_events};
use flip_core::shell_integration::osc::{CommandBlock, CommandSource};
use flip_core::ssh::known_hosts::{
    LayeredHostKeyDecision, apply_known_hosts_file_import, preview_known_hosts_file_import,
    verify_host_key_layered,
};
use flip_core::ssh::putty_import::{apply_putty_reg_import, preview_putty_reg_import};
use flip_core::store::entities::{
    GroupInput, HostInput, IdentityInput, KeyStorageMode, PortForwardRuleRecord, ProxyConfig,
    ProxyType, SnippetInput, SshConfigData, SshKeyGenerateInput, SshKeyImportInput,
};
use flip_core::store::settings::parse_external_theme_json;
use flip_core::store::{Store, new_uuid_v7, now_iso_utc};
use ssh_key::PublicKey;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = PathBuf::from(format!("/tmp/fl-m5-{prefix}-{}", new_uuid_v7()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn m5_full_bundle_roundtrip_secrets_logs_history_remap_and_candidate_known_hosts() {
    let src_dir = temp_dir("src");
    let dst_dir = temp_dir("dst");
    let out_dir = temp_dir("out");

    let src_store = Arc::new(
        Store::open(
            &FlipPaths::from_data_dir(src_dir.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap(),
    );

    // 1. Nested groups with encrypted proxy password
    let g_root = src_store
        .save_group(&GroupInput {
            id: None,
            label: "Prod".into(),
            parent_group_id: None,
            ssh_config: SshConfigData {
                username: Some("deploy".into()),
                proxy: Some(ProxyConfig {
                    proxy_type: ProxyType::Socks5,
                    host: "proxy.corp".into(),
                    port: 1080,
                    username: Some("puser".into()),
                }),
                ..Default::default()
            },
            password: None,
            clear_password: false,
            proxy_password: Some("GRP_PROXY_SECRET_M5".into()),
            clear_proxy_password: false,
            ..Default::default()
        })
        .unwrap();

    let g_eu = src_store
        .save_group(&GroupInput {
            id: None,
            label: "Prod-EU".into(),
            parent_group_id: Some(g_root.id.clone()),
            ssh_config: SshConfigData {
                keepalive_interval_secs: Some(15),
                ..Default::default()
            },
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            ..Default::default()
        })
        .unwrap();

    // 2. Embedded SSH key (with passphrase) + file_ref SSH key pointing to missing file
    let k_emb = src_store
        .generate_ssh_key(&SshKeyGenerateInput {
            label: "prod-ed25519".into(),
            key_type: "ed25519".into(),
            passphrase: Some("KEY_PASS_M5".into()),
        })
        .unwrap();

    // Create a temporary real key file, import as file_ref, then remove it to test missing file_ref warning on import!
    let temp_key_path = out_dir.join("ephemeral_ref_key");
    {
        let (_, pem, _) = src_store.load_ssh_key_material(&k_emb.id).unwrap();
        // Generate a distinct key for file_ref so public keys don't collide
        let k_tmp = src_store
            .generate_ssh_key(&SshKeyGenerateInput {
                label: "tmp-gen".into(),
                key_type: "ed25519".into(),
                passphrase: None,
            })
            .unwrap();
        let (_, pem2, _) = src_store.load_ssh_key_material(&k_tmp.id).unwrap();
        fs::write(&temp_key_path, pem2.as_bytes()).unwrap();
        src_store.delete_ssh_key(&k_tmp.id).unwrap();
        let _ = pem;
    }
    let _k_ref = src_store
        .import_ssh_key(&SshKeyImportInput {
            label: "laptop-file-ref".into(),
            storage_mode: KeyStorageMode::FileRef,
            private_key_path: Some(temp_key_path.display().to_string()),
            private_key_pem: None,
            passphrase: None,
        })
        .unwrap();
    // Remove external key file so destination import MUST warn about missing file_ref
    fs::remove_file(&temp_key_path).unwrap();

    // 3. Identity with password + embedded key
    let ident = src_store
        .save_identity(&IdentityInput {
            id: None,
            label: "EU Ops".into(),
            username: "ops".into(),
            password: Some("IDENT_PASS_M5".into()),
            clear_password: false,
            ssh_key_id: Some(k_emb.id.clone()),
        })
        .unwrap();

    // 4. Snippet with tags
    let snippet = src_store
        .save_snippet(&SnippetInput {
            id: None,
            label: "Check Disk".into(),
            script: "df -h && echo ${host.label}".into(),
            folder: Some("Ops".into()),
            confirm_before_run: false,
            tags: vec!["ops".into(), "disk".into()],
        })
        .unwrap();

    // 5. Bastion host + Jump Chain + Target host (referencing group, identity, chain, startup snippet, proxy password)
    let bastion = src_store
        .save_host(&HostInput {
            id: None,
            label: "bastion-eu".into(),
            address: "10.10.0.1".into(),
            port: 2222,
            group_id: Some(g_root.id.clone()),
            ip_version: None,
            os_name: Some("linux".into()),
            ssh_config: SshConfigData {
                identity_id: Some(ident.id.clone()),
                ..Default::default()
            },
            password: None,
            clear_password: false,
            proxy_password: Some("HOST_PROXY_SECRET_M5".into()),
            clear_proxy_password: false,
            tags: vec!["bastion".into()],
            ..Default::default()
        })
        .unwrap();

    let chain = src_store
        .save_host_chain(None, "EU Jump Chain", std::slice::from_ref(&bastion.id))
        .unwrap();

    let app_host = src_store
        .save_host(&HostInput {
            id: None,
            label: "app-eu-01".into(),
            address: "10.20.1.50".into(),
            port: 22,
            group_id: Some(g_eu.id.clone()),
            ip_version: None,
            os_name: Some("ubuntu".into()),
            ssh_config: SshConfigData {
                identity_id: Some(ident.id.clone()),
                host_chain_id: Some(chain.id.clone()),
                startup_snippet_id: Some(snippet.id.clone()),
                ..Default::default()
            },
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec!["web".into(), "eu".into()],
            ..Default::default()
        })
        .unwrap();

    // 6. Port Forward Rule on app_host
    src_store
        .save_port_forward_rule(&PortForwardRuleRecord {
            id: new_uuid_v7(),
            host_id: app_host.id.clone(),
            rule_type: "local".into(),
            bind_address: "127.0.0.1".into(),
            local_port: 15432,
            target_host: Some("db.internal".into()),
            target_port: Some(5432),
            enabled: true,
            auto_start: false,
        })
        .unwrap();

    // 7. Known Host (source = app)
    src_store
        .upsert_app_known_host(
            "app-eu.internal",
            "",
            &k_emb.key_type,
            &k_emb.public_key,
            "app",
            false,
        )
        .unwrap();

    // 8. Custom Theme (parsed from Windows Terminal JSON!) + Custom Settings + Workspace + Named Secret
    let wt_theme_json = r##"{
        "name": "Dracula M5",
        "background": "#282a36",
        "foreground": "#f8f8f2",
        "red": "#ff5555",
        "green": "#50fa7b",
        "blue": "#bd93f9"
    }"##;
    let custom_theme = parse_external_theme_json(wt_theme_json).unwrap();
    src_store.save_custom_theme(&custom_theme).unwrap();

    let mut cfg = src_store.get_settings().unwrap();
    cfg.terminal.font_size = 15;
    cfg.appearance.language = "en".into();
    cfg.appearance.theme_id = custom_theme.id.clone();
    cfg.shortcuts.command_palette = "Mod+P".into();
    src_store.save_settings(&cfg).unwrap();

    let ws_json = serde_json::json!({
        "version": 1,
        "activeTabIndex": 0,
        "tabs": [{ "title": "app-eu-01", "root": { "kind": "pane", "hostId": app_host.id } }]
    })
    .to_string();
    src_store.save_active_workspace(&ws_json).unwrap();

    src_store
        .set_secret("OPENAI_KEY_M5", b"SK_TEST_SECRET_M5")
        .unwrap();

    // 9. Command History (normal + secret-filtered)
    src_store
        .record_command_block(&CommandBlock {
            id: new_uuid_v7(),
            block_seq: 1,
            session_id: "s1".into(),
            host_id: Some(app_host.id.clone()),
            command: "systemctl status nginx".into(),
            command_source: CommandSource::Osc1337,
            cwd: "/var/www".into(),
            exit_code: Some(0),
            started_at: now_iso_utc(),
            ended_at: Some(now_iso_utc()),
            duration_ms: 42,
            shell: Some("bash".into()),
            secret_filtered: false,
            ..Default::default()
        })
        .unwrap();
    src_store
        .record_command_block(&CommandBlock {
            id: new_uuid_v7(),
            block_seq: 2,
            session_id: "s1".into(),
            host_id: Some(app_host.id.clone()),
            command: "export API_TOKEN=SHOULD_NEVER_EXPORT_999".into(),
            command_source: CommandSource::Osc1337,
            cwd: "/var/www".into(),
            exit_code: Some(0),
            started_at: now_iso_utc(),
            ended_at: Some(now_iso_utc()),
            duration_ms: 5,
            shell: Some("bash".into()),
            secret_filtered: false,
            ..Default::default()
        })
        .unwrap();

    // 10. Encrypted Session Recording
    let mut rec = SessionRecorder::start(
        Arc::clone(&src_store),
        &src_dir,
        "s1",
        "app-eu-01",
        100,
        30,
        true,
        false,
    )
    .unwrap();
    rec.record_output("M5_RECORDED_PAYLOAD_中文🎉\r\n".as_bytes(), true)
        .unwrap();
    let src_log = rec.finish(Some(0)).unwrap();
    assert!(src_log.encrypted);

    // Verify Export Sensitive Summary counts
    let full_opts = ExportOptions {
        with_secrets: true,
        include_history: true,
        include_logs: true,
        plaintext_json: false,
    };
    let summary = preview_export_summary(&src_store, &src_dir, &full_opts).unwrap();
    assert_eq!(summary.identity_passwords, 1);
    assert_eq!(summary.proxy_passwords, 2);
    assert_eq!(summary.embedded_private_keys, 1);
    assert_eq!(summary.key_passphrases, 1);
    assert_eq!(summary.named_secrets, 1);
    assert_eq!(summary.encrypted_session_logs, 1);
    assert_eq!(summary.total_sensitive_items, 7);

    // §6.17: Exporting encrypted logs WITHOUT passphrase MUST fail (never silently skip!)
    let bad_logs_path = out_dir.join("logs-no-pass.flip");
    assert!(
        export_bundle(
            &src_store,
            &src_dir,
            &bad_logs_path,
            &ExportOptions {
                with_secrets: false,
                include_history: false,
                include_logs: true,
                plaintext_json: false,
            },
            None,
        )
        .is_err()
    );
    assert!(!bad_logs_path.exists());

    // Export full encrypted .flip bundle
    let enc_bundle_path = out_dir.join("full-backup.flip");
    let exp_res = export_bundle(
        &src_store,
        &src_dir,
        &enc_bundle_path,
        &full_opts,
        Some("m5-super-strong-pass"),
    )
    .unwrap();
    assert!(exp_res.encrypted);
    assert!(exp_res.authenticated);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&enc_bundle_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, ".flip bundle must be 0600");
    }

    // Security check: ZERO plaintext secrets anywhere in the encrypted .flip file!
    let raw_zip = fs::read(&enc_bundle_path).unwrap();
    for secret in [
        "GRP_PROXY_SECRET_M5",
        "HOST_PROXY_SECRET_M5",
        "IDENT_PASS_M5",
        "KEY_PASS_M5",
        "SK_TEST_SECRET_M5",
        "M5_RECORDED_PAYLOAD",
        "SHOULD_NEVER_EXPORT_999",
        "BEGIN OPENSSH PRIVATE KEY",
    ] {
        assert!(
            !raw_zip
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "secret '{secret}' leaked in plaintext inside encrypted .flip bundle!"
        );
    }

    // Export plaintext sanitized JSON & plaintext .flip & hosts CSV -> ZERO secrets!
    let plain_json_path = out_dir.join("sanitized.json");
    export_bundle(
        &src_store,
        &src_dir,
        &plain_json_path,
        &ExportOptions {
            with_secrets: false,
            include_history: false,
            include_logs: false,
            plaintext_json: true,
        },
        None,
    )
    .unwrap();
    let plain_text = fs::read_to_string(&plain_json_path).unwrap();
    for secret in [
        "GRP_PROXY_SECRET_M5",
        "HOST_PROXY_SECRET_M5",
        "IDENT_PASS_M5",
        "KEY_PASS_M5",
        "SK_TEST_SECRET_M5",
        "BEGIN OPENSSH PRIVATE KEY",
    ] {
        assert!(
            !plain_text.contains(secret),
            "plaintext JSON leaked secret '{secret}'!"
        );
    }

    let hosts_csv_path = out_dir.join("hosts.csv");
    export_hosts_list(&src_store, &hosts_csv_path, "csv").unwrap();
    let csv_text = fs::read_to_string(&hosts_csv_path).unwrap();
    assert!(csv_text.contains("app-eu-01,10.20.1.50,22"));

    // Validate encrypted bundle (correct passphrase OK, wrong passphrase rejected)
    let val = validate_bundle(&enc_bundle_path, Some("m5-super-strong-pass")).unwrap();
    assert!(val.valid);
    assert!(val.authenticated);
    assert!(val.encrypted);
    assert!(validate_bundle(&enc_bundle_path, Some("wrong-passphrase")).is_err());

    // Open fresh empty destination DB (with a brand new independent DEK!)
    let dst_store = Arc::new(
        Store::open(
            &FlipPaths::from_data_dir(dst_dir.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap(),
    );

    // Dry-run preview MUST NOT modify dst_store!
    let preview = preview_import_bundle(
        &dst_store,
        &enc_bundle_path,
        ImportStrategy::Merge,
        Some("m5-super-strong-pass"),
    )
    .unwrap();
    assert!(preview.authenticated);
    assert!(preview.totals.added >= 10);
    assert!(preview.id_mappings_count >= 10);
    assert!(
        preview
            .file_ref_missing_warnings
            .iter()
            .any(|w| w.contains("laptop-file-ref")),
        "missing file_ref key path must be reported in preview warnings"
    );
    assert!(
        dst_store.list_hosts().unwrap().is_empty(),
        "dry-run MUST NOT mutate DB!"
    );

    // Execute transactional import into fresh dst_store
    let exec = import_bundle(
        &dst_store,
        &dst_dir,
        &enc_bundle_path,
        ImportStrategy::Merge,
        Some("m5-super-strong-pass"),
    )
    .unwrap();
    assert!(exec.applied);

    // Verify ALL entities & remapped relationships
    let dst_groups = dst_store.list_groups().unwrap();
    let ng_root = dst_groups.iter().find(|g| g.label == "Prod").unwrap();
    let ng_eu = dst_groups.iter().find(|g| g.label == "Prod-EU").unwrap();
    assert_ne!(ng_root.id, g_root.id, "must allocate new local UUIDv7");
    assert_eq!(ng_eu.parent_group_id.as_deref(), Some(ng_root.id.as_str()));
    assert_eq!(
        dst_store
            .decrypt_proxy_password("groups", &ng_root.id)
            .unwrap()
            .unwrap()
            .as_str(),
        "GRP_PROXY_SECRET_M5"
    );

    let dst_keys = dst_store.list_ssh_keys().unwrap();
    assert_eq!(dst_keys.len(), 2);
    let nk_emb = dst_keys.iter().find(|k| k.label == "prod-ed25519").unwrap();
    assert_ne!(nk_emb.id, k_emb.id);
    let (_, npem, npass) = dst_store.load_ssh_key_material(&nk_emb.id).unwrap();
    assert!(npem.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert_eq!(npass.unwrap().as_str(), "KEY_PASS_M5");

    let dst_idents = dst_store.list_identities().unwrap();
    let nident = dst_idents.iter().find(|i| i.label == "EU Ops").unwrap();
    assert_eq!(nident.ssh_key_id.as_deref(), Some(nk_emb.id.as_str()));
    assert_eq!(
        dst_store
            .decrypt_identity_password(&nident.id)
            .unwrap()
            .unwrap()
            .as_str(),
        "IDENT_PASS_M5"
    );

    let dst_snippets = dst_store.list_snippets().unwrap();
    let nsnip = dst_snippets
        .iter()
        .find(|s| s.label == "Check Disk")
        .unwrap();
    assert_eq!(nsnip.tags, vec!["disk", "ops"]);

    let dst_hosts = dst_store.list_hosts().unwrap();
    let nbastion = dst_hosts.iter().find(|h| h.label == "bastion-eu").unwrap();
    let napp = dst_hosts.iter().find(|h| h.label == "app-eu-01").unwrap();
    assert_eq!(napp.group_id.as_deref(), Some(ng_eu.id.as_str()));
    assert_eq!(
        napp.ssh_config.identity_id.as_deref(),
        Some(nident.id.as_str())
    );
    assert_eq!(
        napp.ssh_config.startup_snippet_id.as_deref(),
        Some(nsnip.id.as_str())
    );
    assert_eq!(
        dst_store
            .decrypt_proxy_password("hosts", &nbastion.id)
            .unwrap()
            .unwrap()
            .as_str(),
        "HOST_PROXY_SECRET_M5"
    );

    let dst_chains = dst_store.list_host_chains().unwrap();
    let nchain = dst_chains
        .iter()
        .find(|c| c.label == "EU Jump Chain")
        .unwrap();
    assert_eq!(nchain.hop_host_ids, vec![nbastion.id.clone()]);
    assert_eq!(
        napp.ssh_config.host_chain_id.as_deref(),
        Some(nchain.id.as_str())
    );

    let dst_pfs = dst_store.list_port_forward_rules().unwrap();
    assert_eq!(dst_pfs.len(), 1);
    assert_eq!(dst_pfs[0].host_id, napp.id);
    assert_eq!(dst_pfs[0].local_port, 15432);

    // Verify Workspace layout hostId remapped to napp.id
    let dst_ws = dst_store.load_active_workspace().unwrap().unwrap();
    assert!(
        dst_ws.contains(&napp.id),
        "workspace hostId must remap to new UUID"
    );
    assert!(!dst_ws.contains(&app_host.id));

    // Verify Custom Theme, Settings, Shortcuts, Named Secret
    assert!(
        dst_store
            .list_themes()
            .unwrap()
            .iter()
            .any(|t| t.id == custom_theme.id)
    );
    let dst_cfg = dst_store.get_settings().unwrap();
    assert_eq!(dst_cfg.terminal.font_size, 15);
    assert_eq!(dst_cfg.appearance.language, "en");
    assert_eq!(dst_cfg.shortcuts.command_palette, "Mod+P");
    assert_eq!(
        dst_store
            .get_secret("OPENAI_KEY_M5")
            .unwrap()
            .unwrap()
            .as_slice(),
        b"SK_TEST_SECRET_M5"
    );

    // Verify FTS5 History remapped to napp.id and secret command excluded
    let hist = dst_store
        .search_command_history(Some("nginx"), Some(&napp.id), 20)
        .unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].command, "systemctl status nginx");

    // Verify Encrypted Session Recording re-wrapped under destination DEK plays back identically!
    let dst_logs = list_session_logs(&dst_store).unwrap();
    assert_eq!(dst_logs.len(), 1);
    let slice =
        read_session_log_events(&dst_store, &dst_dir, &dst_logs[0].id, None, None, None).unwrap();
    let out_text: String = slice.events.iter().map(|e| e.data.as_str()).collect();
    assert!(out_text.contains("M5_RECORDED_PAYLOAD_中文🎉"));

    // Verify Known Host imported as candidate (`source = 'import'`), NEVER auto-trusted!
    let dst_kh = dst_store.list_app_known_hosts().unwrap();
    assert_eq!(dst_kh.len(), 1);
    assert_eq!(dst_kh[0].source, "import");
    let pk: PublicKey = k_emb.public_key.parse().unwrap();
    assert_eq!(
        verify_host_key_layered(&dst_store, None, "app-eu.internal", 22, &pk).unwrap(),
        LayeredHostKeyDecision::NotFound {
            imported_candidate_match: true
        }
    );

    let _ = fs::remove_dir_all(&src_dir);
    let _ = fs::remove_dir_all(&dst_dir);
    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn m5_conflict_strategies_tamper_rejection_malicious_zip_and_rollback() {
    let src_dir = temp_dir("csrc");
    let dst_dir = temp_dir("cdst");
    let out_dir = temp_dir("cout");

    let src_store = Store::open(
        &FlipPaths::from_data_dir(src_dir.clone()),
        Arc::new(InMemoryKeychain::default()),
    )
    .unwrap();
    let dst_store = Store::open(
        &FlipPaths::from_data_dir(dst_dir.clone()),
        Arc::new(InMemoryKeychain::default()),
    )
    .unwrap();

    // Source has 2 hosts: colliding 10.0.0.10:22(ops) + brand-new 10.0.0.20:22(ops)
    src_store
        .save_host(&HostInput {
            id: None,
            label: "web-from-bundle".into(),
            address: "10.0.0.10".into(),
            port: 22,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some("ops".into()),
                ..Default::default()
            },
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();
    src_store
        .save_host(&HostInput {
            id: None,
            label: "web-brand-new".into(),
            address: "10.0.0.20".into(),
            port: 22,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some("ops".into()),
                ..Default::default()
            },
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();
    let mut scfg = src_store.get_settings().unwrap();
    scfg.terminal.font_size = 14;
    src_store.save_settings(&scfg).unwrap();

    let bundle_path = out_dir.join("conflict.flip");
    export_bundle(
        &src_store,
        &src_dir,
        &bundle_path,
        &ExportOptions {
            with_secrets: true,
            include_history: false,
            include_logs: false,
            plaintext_json: false,
        },
        Some("bundle-pass-123"),
    )
    .unwrap();

    // Local dst has colliding 10.0.0.10:22(ops) + extra local-only 10.0.0.99:22 + customized font_size=18
    dst_store
        .save_host(&HostInput {
            id: None,
            label: "web-local-keep".into(),
            address: "10.0.0.10".into(),
            port: 22,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: Some("ops".into()),
                ..Default::default()
            },
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();
    dst_store
        .save_host(&HostInput {
            id: None,
            label: "local-only-host".into(),
            address: "10.0.0.99".into(),
            port: 22,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData::default(),
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();
    let mut dcfg = dst_store.get_settings().unwrap();
    dcfg.terminal.font_size = 18;
    dst_store.save_settings(&dcfg).unwrap();

    // 1. Merge preserves local conflict & adds brand-new host
    let merge_res = import_bundle(
        &dst_store,
        &dst_dir,
        &bundle_path,
        ImportStrategy::Merge,
        Some("bundle-pass-123"),
    )
    .unwrap();
    assert!(merge_res.preview.totals.conflicts >= 2); // host + settings
    let after_merge = dst_store.list_hosts().unwrap();
    assert_eq!(after_merge.len(), 3);
    assert!(after_merge.iter().any(|h| h.label == "web-local-keep"));
    assert!(after_merge.iter().any(|h| h.label == "web-brand-new"));
    assert!(after_merge.iter().any(|h| h.label == "local-only-host"));
    assert_eq!(dst_store.get_settings().unwrap().terminal.font_size, 18);

    // 2. Replace updates colliding host + settings AND removes local-only-host
    let rep_res = import_bundle(
        &dst_store,
        &dst_dir,
        &bundle_path,
        ImportStrategy::Replace,
        Some("bundle-pass-123"),
    )
    .unwrap();
    assert!(rep_res.preview.totals.deleted >= 1);
    let after_replace = dst_store.list_hosts().unwrap();
    assert_eq!(after_replace.len(), 2);
    assert!(after_replace.iter().any(|h| h.label == "web-from-bundle"));
    assert!(!after_replace.iter().any(|h| h.label == "local-only-host"));
    assert_eq!(dst_store.get_settings().unwrap().terminal.font_size, 14);

    // 3. Tamper test A: modify data/hosts.json inside zip -> SHA-256 mismatch rejected!
    let tampered_data_path = out_dir.join("tampered-data.flip");
    {
        let mut orig = ZipArchive::new(File::open(&bundle_path).unwrap()).unwrap();
        let mut zw = ZipWriter::new(File::create(&tampered_data_path).unwrap());
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for i in 0..orig.len() {
            let mut e = orig.by_index(i).unwrap();
            let name = e.name().unwrap().into_owned();
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).unwrap();
            if name == "data/hosts.json" {
                buf.extend_from_slice(b" ");
            }
            zw.start_file(&name, opts).unwrap();
            zw.write_all(&buf).unwrap();
        }
        zw.finish().unwrap();
    }
    assert!(matches!(
        validate_bundle(&tampered_data_path, Some("bundle-pass-123")),
        Err(FlipError::Crypto(_))
    ));

    // 4. Tamper test B: tamper manifest.json (even with recomputed SHA-256!) -> HMAC rejects!
    let tampered_hmac_path = out_dir.join("tampered-hmac.flip");
    {
        let mut orig = ZipArchive::new(File::open(&bundle_path).unwrap()).unwrap();
        let mut zw = ZipWriter::new(File::create(&tampered_hmac_path).unwrap());
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for i in 0..orig.len() {
            let mut e = orig.by_index(i).unwrap();
            let name = e.name().unwrap().into_owned();
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).unwrap();
            if name == "manifest.json" {
                let mut val: serde_json::Value = serde_json::from_slice(&buf).unwrap();
                val["appVersion"] = serde_json::Value::String("9.9.9-evil".into());
                buf = serde_json::to_vec_pretty(&val).unwrap();
            }
            zw.start_file(&name, opts).unwrap();
            zw.write_all(&buf).unwrap();
        }
        zw.finish().unwrap();
    }
    assert!(matches!(
        validate_bundle(&tampered_hmac_path, Some("bundle-pass-123")),
        Err(FlipError::Crypto(_))
    ));

    // 5. Malicious path traversal zip (`../evil.json`) -> rejected!
    let traversal_path = out_dir.join("traversal.flip");
    {
        let mut zw = ZipWriter::new(File::create(&traversal_path).unwrap());
        let opts = SimpleFileOptions::default();
        zw.start_file("../evil.json", opts).unwrap();
        zw.write_all(b"{}").unwrap();
        zw.finish().unwrap();
    }
    assert!(matches!(
        validate_bundle(&traversal_path, None),
        Err(FlipError::InvalidArgument(_))
    ));

    // 6. Unknown formatVersion: 99 -> rejected!
    let unknown_ver_path = out_dir.join("unknown-ver.flip");
    {
        let mut zw = ZipWriter::new(File::create(&unknown_ver_path).unwrap());
        let opts = SimpleFileOptions::default();
        zw.start_file("manifest.json", opts).unwrap();
        zw.write_all(
            br#"{"formatVersion":99,"appVersion":"9.0.0","exportedAt":"1","encrypted":false,"includes":{"secrets":false,"history":false,"logs":false},"checksums":{}}"#,
        )
        .unwrap();
        zw.finish().unwrap();
    }
    assert!(matches!(
        validate_bundle(&unknown_ver_path, None),
        Err(FlipError::InvalidArgument(_))
    ));

    // 7. Corrupt / non-zip file -> rejected & dst_store untouched!
    let corrupt_path = out_dir.join("corrupt.flip");
    fs::write(&corrupt_path, b"NOT_A_ZIP_FILE").unwrap();
    assert!(
        import_bundle(
            &dst_store,
            &dst_dir,
            &corrupt_path,
            ImportStrategy::Replace,
            None
        )
        .is_err()
    );
    assert_eq!(dst_store.list_hosts().unwrap().len(), 2);

    // 8. CR Security regression: HMAC stripping on encrypted bundle MUST be rejected!
    let stripped_hmac_path = out_dir.join("stripped-hmac.flip");
    {
        let mut orig = ZipArchive::new(File::open(&bundle_path).unwrap()).unwrap();
        let mut zw = ZipWriter::new(File::create(&stripped_hmac_path).unwrap());
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for i in 0..orig.len() {
            let mut e = orig.by_index(i).unwrap();
            let name = e.name().unwrap().into_owned();
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).unwrap();
            if name == "manifest.json" {
                let mut val: serde_json::Value = serde_json::from_slice(&buf).unwrap();
                val.as_object_mut().unwrap().remove("hmac");
                buf = serde_json::to_vec_pretty(&val).unwrap();
            }
            zw.start_file(&name, opts).unwrap();
            zw.write_all(&buf).unwrap();
        }
        zw.finish().unwrap();
    }
    assert!(matches!(
        validate_bundle(&stripped_hmac_path, Some("bundle-pass-123")),
        Err(FlipError::Crypto(_))
    ));

    // 9. CR Security regression: Oversized untrusted Argon2id mKib (DoS/OOM) MUST be rejected!
    let evil_kdf_path = out_dir.join("evil-kdf.flip");
    {
        let mut orig = ZipArchive::new(File::open(&bundle_path).unwrap()).unwrap();
        let mut zw = ZipWriter::new(File::create(&evil_kdf_path).unwrap());
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for i in 0..orig.len() {
            let mut e = orig.by_index(i).unwrap();
            let name = e.name().unwrap().into_owned();
            let mut buf = Vec::new();
            e.read_to_end(&mut buf).unwrap();
            if name == "manifest.json" {
                let mut val: serde_json::Value = serde_json::from_slice(&buf).unwrap();
                val["kdf"]["mKib"] = serde_json::json!(2_000_000_000u32);
                buf = serde_json::to_vec_pretty(&val).unwrap();
            }
            zw.start_file(&name, opts).unwrap();
            zw.write_all(&buf).unwrap();
        }
        zw.finish().unwrap();
    }
    assert!(matches!(
        validate_bundle(&evil_kdf_path, Some("bundle-pass-123")),
        Err(FlipError::Crypto(_))
    ));

    let _ = fs::remove_dir_all(&src_dir);
    let _ = fs::remove_dir_all(&dst_dir);
    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn m5_putty_utf16_import_known_hosts_batch_and_custom_theme_lifecycle() {
    let dir = temp_dir("misc");
    let store = Store::open(
        &FlipPaths::from_data_dir(dir.clone()),
        Arc::new(InMemoryKeychain::default()),
    )
    .unwrap();

    // 1. PuTTY .reg UTF-16LE with BOM (standard Windows regedit export!)
    let reg_text = "\
Windows Registry Editor Version 5.00\r\n\
\r\n\
[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Default%20Settings]\r\n\
\"HostName\"=\"ignored.example\"\r\n\
\r\n\
[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Prod%20Web]\r\n\
\"Protocol\"=\"ssh\"\r\n\
\"HostName\"=\"web.prod.internal\"\r\n\
\"PortNumber\"=dword:000008ae\r\n\
\"UserName\"=\"ubuntu\"\r\n\
\"ProxyMethod\"=dword:00000002\r\n\
\"ProxyHost\"=\"127.0.0.1\"\r\n\
\"ProxyPort\"=dword:00000438\r\n\
\"PublicKeyFile\"=\"C:\\\\Users\\\\ops\\\\prod.ppk\"\r\n\
\"PortForwardings\"=\"L8080=127.0.0.1:80,D1080\"\r\n\
\r\n\
[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Serial%20COM1]\r\n\
\"Protocol\"=\"serial\"\r\n\
\"HostName\"=\"COM1\"\r\n";

    let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
    for unit in reg_text.encode_utf16() {
        utf16_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let reg_path = dir.join("putty.reg");
    fs::write(&reg_path, &utf16_bytes).unwrap();

    let prev = preview_putty_reg_import(&store, &reg_path.display().to_string()).unwrap();
    assert_eq!(prev.sessions.len(), 1);
    assert_eq!(prev.sessions[0].label, "Prod Web");
    assert_eq!(prev.sessions[0].port, 2222);
    assert_eq!(prev.sessions[0].port_forwards.len(), 2);
    assert!(prev.sessions[0].warnings.iter().any(|w| w.contains(".ppk")));

    let res = apply_putty_reg_import(&store, &reg_path.display().to_string()).unwrap();
    assert_eq!(res.imported_hosts, 1);
    assert_eq!(res.imported_port_forwards, 2);

    // Re-importing is idempotent
    let res2 = apply_putty_reg_import(&store, &reg_path.display().to_string()).unwrap();
    assert_eq!(res2.imported_hosts, 0);
    assert_eq!(res2.skipped_hosts, 1);

    // 2. Known Hosts explicit batch import + dedup + @revoked preservation
    let k1 = store
        .generate_ssh_key(&SshKeyGenerateInput {
            label: "kh1".into(),
            key_type: "ed25519".into(),
            passphrase: None,
        })
        .unwrap();
    let k2 = store
        .generate_ssh_key(&SshKeyGenerateInput {
            label: "kh2".into(),
            key_type: "ed25519".into(),
            passphrase: None,
        })
        .unwrap();
    let kh_file = dir.join("batch_known_hosts");
    fs::write(
        &kh_file,
        format!(
            "box1.internal {}\n@revoked bad.internal {}\n",
            k1.public_key, k2.public_key
        ),
    )
    .unwrap();

    let kh_prev =
        preview_known_hosts_file_import(&store, Some(&kh_file.display().to_string())).unwrap();
    assert_eq!(kh_prev.total_entries, 2);
    assert_eq!(kh_prev.new_entries, 2);

    let kh_res =
        apply_known_hosts_file_import(&store, Some(&kh_file.display().to_string()), true).unwrap();
    assert_eq!(kh_res.imported, 2);
    let kh_res2 =
        apply_known_hosts_file_import(&store, Some(&kh_file.display().to_string()), true).unwrap();
    assert_eq!(kh_res2.imported, 0);
    assert_eq!(kh_res2.skipped, 2);

    let pk2: PublicKey = k2.public_key.parse().unwrap();
    assert_eq!(
        verify_host_key_layered(&store, None, "bad.internal", 22, &pk2).unwrap(),
        LayeredHostKeyDecision::Revoked {
            source: "system".into()
        }
    );

    // 3. Custom Theme JSON import + CSS injection rejection + builtin protection + delete
    assert!(
        parse_external_theme_json(
            r##"{"name":"Evil","background":"#000000; } body { display: none;","foreground":"#ffffff"}"##,
        )
        .is_err(),
        "malicious CSS injection in theme color must be rejected"
    );
    let parsed = parse_external_theme_json(
        r##"{"name":"Nord Custom","background":"#2e3440","foreground":"#d8dee9","blue":"#88c0d0"}"##,
    )
    .unwrap();
    let saved_theme = store.save_custom_theme(&parsed).unwrap();
    assert!(!saved_theme.is_builtin);
    assert!(store.delete_custom_theme("flip-dark").is_err());
    store.delete_custom_theme(&saved_theme.id).unwrap();

    let _ = fs::remove_dir_all(&dir);
}
