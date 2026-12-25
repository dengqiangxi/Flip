use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use flip_core::bundle::{
    ExportOptions, ImportStrategy, export_bundle, import_bundle_for_sync,
    import_bundle_with_options,
};
use flip_core::keychain::InMemoryKeychain;
use flip_core::paths::FlipPaths;
use flip_core::ssh::config_import::{
    SshImportDuplicateStrategy, apply_ssh_config_import_with_options, preview_ssh_config_with_store,
};
use flip_core::store::entities::{
    HostEnvironment, HostInput, HostProtectionMode, KeyStorageMode, SshConfigData,
};
use flip_core::store::{Store, new_uuid_v7};
use rusqlite::Connection;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = PathBuf::from(format!("/tmp/fl-{prefix}-{}", new_uuid_v7()));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn v3_t4_schema_v7_migration_idempotency_and_index_query_plans() {
    let tmp = TempDirGuard::new("v3-t4-schema");
    let paths = FlipPaths::from_data_dir(tmp.0.join("data"));
    let kc = Arc::new(InMemoryKeychain::default());

    {
        let store = Store::open(
            &paths,
            Arc::clone(&kc) as Arc<dyn flip_core::keychain::KeychainBackend>,
        )
        .unwrap();
        let h = store
            .save_host(&HostInput {
                label: "fav-host".into(),
                address: "10.10.0.1".into(),
                port: 22,
                is_favorite: true,
                owner: Some("Payments SRE".into()),
                purpose: Some("Core gateway".into()),
                notes: Some("Logs in /var/log/pay".into()),
                ..Default::default()
            })
            .unwrap();
        assert!(h.is_favorite);
        assert_eq!(h.owner.as_deref(), Some("Payments SRE"));
        assert_eq!(h.purpose.as_deref(), Some("Core gateway"));
        assert_eq!(h.notes.as_deref(), Some("Logs in /var/log/pay"));
    }

    // Delete schema_migrations version=7 marker and reopen -> verify per-column & table guards are 100% idempotent
    {
        let conn = Connection::open(&paths.db_path).unwrap();
        conn.execute("DELETE FROM schema_migrations WHERE version = 7", [])
            .unwrap();
    }

    let store2 = Store::open(&paths, kc).unwrap();
    let hosts = store2.list_hosts().unwrap();
    assert_eq!(hosts.len(), 1);
    assert!(hosts[0].is_favorite);
    assert_eq!(hosts[0].owner.as_deref(), Some("Payments SRE"));

    // Verify Schema v7 marker restored and indexes are hit by SQLite query planner
    let conn = Connection::open(&paths.db_path).unwrap();
    let v7: i64 = conn
        .query_row(
            "SELECT version FROM schema_migrations WHERE version = 7",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(v7, 7);

    let plan_ckpt: String = conn
        .query_row(
            "EXPLAIN QUERY PLAN SELECT * FROM sftp_resume_checkpoints WHERE host_id = 'h1' AND direction = 'upload' AND local_path = '/a' AND remote_path = '/b'",
            [],
            |r| r.get(3),
        )
        .unwrap();
    assert!(
        plan_ckpt.contains("idx_sftp_resume_lookup"),
        "expected idx_sftp_resume_lookup in plan: {plan_ckpt}"
    );

    let plan_fav: String = conn
        .query_row(
            "EXPLAIN QUERY PLAN SELECT * FROM hosts ORDER BY is_favorite DESC, last_used_at DESC",
            [],
            |r| r.get(3),
        )
        .unwrap();
    assert!(
        plan_fav.contains("idx_hosts_favorite"),
        "expected idx_hosts_favorite in plan: {plan_fav}"
    );
}

#[test]
fn v3_t4_host_favorites_sorting_batch_tags_and_bundle_roundtrip() {
    let tmp = TempDirGuard::new("v3-t4-assets");
    let paths1 = FlipPaths::from_data_dir(tmp.0.join("data1"));
    let store1 = Store::open(&paths1, Arc::new(InMemoryKeychain::default())).unwrap();

    let h1 = store1
        .save_host(&HostInput {
            label: "alpha-normal".into(),
            address: "10.0.0.1".into(),
            port: 22,
            tags: vec!["web".into(), "legacy".into()],
            ..Default::default()
        })
        .unwrap();
    let h2 = store1
        .save_host(&HostInput {
            label: "zeta-star".into(),
            address: "10.0.0.2".into(),
            port: 22,
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Guarded),
            is_favorite: false,
            owner: Some("Alice".into()),
            purpose: Some("Billing API".into()),
            notes: Some("Deploy dir: /opt/billing".into()),
            tags: vec!["api".into()],
            ..Default::default()
        })
        .unwrap();

    // Toggle favorite on h2 -> h2 must sort before h1 in list_hosts()
    let starred = store1.toggle_host_favorite(&h2.id, true).unwrap();
    assert!(starred.is_favorite);
    let listed = store1.list_hosts().unwrap();
    assert_eq!(listed[0].id, h2.id, "favorite host must float to top");

    // Batch update tags: add "tier-1", remove "legacy"
    let touched = store1
        .batch_update_host_tags(
            &[h1.id.clone(), h2.id.clone(), "missing-id".into()],
            &["tier-1".into(), "  ".into()],
            &["legacy".into()],
        )
        .unwrap();
    assert_eq!(touched, 2);
    let h1_after = store1.get_host(&h1.id).unwrap();
    assert_eq!(h1_after.tags, vec!["tier-1", "web"]);
    let h2_after = store1.get_host(&h2.id).unwrap();
    assert_eq!(h2_after.tags, vec!["api", "tier-1"]);

    // Full .flip bundle export -> import into fresh store2 preserves all v0.3 asset fields
    let bundle_path = tmp.0.join("v3.flip");
    export_bundle(
        &store1,
        &paths1.data_dir,
        &bundle_path,
        &ExportOptions {
            with_secrets: false,
            include_history: false,
            include_logs: false,
            plaintext_json: false,
        },
        None,
    )
    .unwrap();

    let paths2 = FlipPaths::from_data_dir(tmp.0.join("data2"));
    let store2 = Store::open(&paths2, Arc::new(InMemoryKeychain::default())).unwrap();
    import_bundle_with_options(
        &store2,
        &paths2.data_dir,
        &bundle_path,
        ImportStrategy::Merge,
        None,
        false,
    )
    .unwrap();
    let imported = store2
        .list_hosts()
        .unwrap()
        .into_iter()
        .find(|h| h.label == "zeta-star")
        .unwrap();
    assert!(imported.is_favorite);
    assert_eq!(imported.owner.as_deref(), Some("Alice"));
    assert_eq!(imported.purpose.as_deref(), Some("Billing API"));
    assert_eq!(imported.notes.as_deref(), Some("Deploy dir: /opt/billing"));
    assert_eq!(imported.environment, Some(HostEnvironment::Prod));

    // Importing an older bundle (missing notes/owner/purpose/favorite) via Replace MUST NOT wipe local asset metadata!
    let paths3 = FlipPaths::from_data_dir(tmp.0.join("data3"));
    let store3 = Store::open(&paths3, Arc::new(InMemoryKeychain::default())).unwrap();
    store3
        .save_host(&HostInput {
            label: "zeta-star".into(),
            address: "10.0.0.2".into(),
            port: 22,
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Guarded),
            is_favorite: false,
            owner: None,
            purpose: None,
            notes: None,
            ..Default::default()
        })
        .unwrap();
    let legacy_bundle = tmp.0.join("legacy.flip");
    export_bundle(
        &store3,
        &paths3.data_dir,
        &legacy_bundle,
        &ExportOptions {
            with_secrets: false,
            include_history: false,
            include_logs: false,
            plaintext_json: false,
        },
        None,
    )
    .unwrap();
    import_bundle_with_options(
        &store2,
        &paths2.data_dir,
        &legacy_bundle,
        ImportStrategy::Replace,
        None,
        false,
    )
    .unwrap();
    let after_legacy_replace = store2
        .list_hosts()
        .unwrap()
        .into_iter()
        .find(|h| h.label == "zeta-star")
        .unwrap();
    assert!(after_legacy_replace.is_favorite);
    assert_eq!(after_legacy_replace.owner.as_deref(), Some("Alice"));
    assert_eq!(after_legacy_replace.purpose.as_deref(), Some("Billing API"));
    assert_eq!(
        after_legacy_replace.notes.as_deref(),
        Some("Deploy dir: /opt/billing")
    );

    // iCloud sync merge (`import_bundle_for_sync`): newer remote asset metadata merges in
    // while local stricter governance (Prod + StrictReadonly) is NEVER downgraded.
    let paths4 = FlipPaths::from_data_dir(tmp.0.join("data4"));
    let store4 = Store::open(&paths4, Arc::new(InMemoryKeychain::default())).unwrap();
    let local_h = store4
        .save_host(&HostInput {
            label: "sync-node".into(),
            address: "10.0.9.9".into(),
            port: 22,
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::StrictReadonly),
            is_favorite: false,
            owner: None,
            purpose: Some("Old purpose".into()),
            notes: None,
            ..Default::default()
        })
        .unwrap();
    // Backdate local updated_at deterministically (now_iso_utc has 1-second resolution)
    {
        let conn = Connection::open(&paths4.db_path).unwrap();
        conn.execute(
            "UPDATE hosts SET updated_at = '1700000000' WHERE id = ?1",
            [&local_h.id],
        )
        .unwrap();
    }
    let paths5 = FlipPaths::from_data_dir(tmp.0.join("data5"));
    let store5 = Store::open(&paths5, Arc::new(InMemoryKeychain::default())).unwrap();
    store5
        .save_host(&HostInput {
            label: "sync-node".into(),
            address: "10.0.9.9".into(),
            port: 22,
            environment: Some(HostEnvironment::Dev),
            protection_mode: Some(HostProtectionMode::Standard),
            is_favorite: true,
            owner: Some("Payments Team".into()),
            purpose: Some("Updated purpose".into()),
            notes: Some("Synced runbook".into()),
            ..Default::default()
        })
        .unwrap();
    let sync_bundle = tmp.0.join("sync-remote.flip");
    export_bundle(
        &store5,
        &paths5.data_dir,
        &sync_bundle,
        &ExportOptions {
            with_secrets: false,
            include_history: false,
            include_logs: false,
            plaintext_json: false,
        },
        None,
    )
    .unwrap();
    let sync_res = import_bundle_for_sync(&store4, &paths4.data_dir, &sync_bundle, None).unwrap();
    assert!(
        sync_res
            .preview
            .warnings
            .iter()
            .any(|w| w.contains("sync governance conflict"))
    );
    let merged = store4.get_host(&local_h.id).unwrap();
    assert_eq!(merged.environment, Some(HostEnvironment::Prod));
    assert_eq!(
        merged.protection_mode,
        Some(HostProtectionMode::StrictReadonly)
    );
    assert!(merged.is_favorite);
    assert_eq!(merged.owner.as_deref(), Some("Payments Team"));
    assert_eq!(merged.purpose.as_deref(), Some("Updated purpose"));
    assert_eq!(merged.notes.as_deref(), Some("Synced runbook"));
}

#[test]
fn v3_t4_ssh_config_import_duplicate_detection_and_strategies_preserve_governance() {
    let tmp = TempDirGuard::new("v3-t4-sshimport");
    let paths = FlipPaths::from_data_dir(tmp.0.join("data"));
    let store = Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap();

    // Seed two existing hosts:
    // 1) prod-web (will match by label) with PROD + StrictReadonly + favorite + notes + owner + custom ssh_config
    let existing_prod = store
        .save_host(&HostInput {
            label: "prod-web".into(),
            address: "10.0.1.10".into(),
            port: 22,
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::StrictReadonly),
            is_favorite: true,
            owner: Some("Core SRE".into()),
            purpose: Some("Primary ingress".into()),
            notes: Some("Do NOT lose notes".into()),
            ssh_config: SshConfigData {
                charset: Some("UTF-8".into()),
                env_variables: vec![("APP_ENV".into(), "prod".into())],
                auto_reconnect: Some(true),
                ..Default::default()
            },
            tags: vec!["core".into()],
            ..Default::default()
        })
        .unwrap();

    // 2) edge-local (will match by normalized endpoint 10.0.2.20:2222 + user ops)
    let existing_edge = store
        .save_host(&HostInput {
            label: "edge-local".into(),
            address: "10.0.2.20".into(),
            port: 2222,
            environment: Some(HostEnvironment::Staging),
            ssh_config: SshConfigData {
                username: Some("ops".into()),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();

    let cfg_path = tmp.0.join("ssh_config");
    fs::write(
        &cfg_path,
        "\
Host prod-web
  HostName 10.0.1.99
  Port 2200
  User deploy
  ServerAliveInterval 45
  LocalForward 127.0.0.1:8080 127.0.0.1:80

Host edge-from-ssh
  HostName 10.0.2.20
  Port 2222
  User ops
  ProxyCommand nc %h %p

Host brand-new
  HostName 10.0.3.30
  User ubuntu
",
    )
    .unwrap();

    // 1. Preview detects BOTH label duplicate and endpoint duplicate with diffFields
    let preview = preview_ssh_config_with_store(&store, Some(&cfg_path), Some(&tmp.0)).unwrap();
    assert_eq!(preview.hosts.len(), 3);

    let p_prod = preview
        .hosts
        .iter()
        .find(|h| h.alias == "prod-web")
        .unwrap();
    let dm_prod = p_prod
        .duplicate_match
        .as_ref()
        .expect("label duplicate match");
    assert_eq!(dm_prod.existing_host_id, existing_prod.id);
    assert_eq!(dm_prod.match_kind, "label");
    assert!(dm_prod.diff_fields.contains(&"address".to_string()));
    assert!(dm_prod.diff_fields.contains(&"port".to_string()));
    assert!(dm_prod.diff_fields.contains(&"username".to_string()));

    let p_edge = preview
        .hosts
        .iter()
        .find(|h| h.alias == "edge-from-ssh")
        .unwrap();
    let dm_edge = p_edge
        .duplicate_match
        .as_ref()
        .expect("endpoint duplicate match");
    assert_eq!(dm_edge.existing_host_id, existing_edge.id);
    assert_eq!(dm_edge.match_kind, "endpoint");
    assert!(dm_edge.diff_fields.contains(&"proxyCommand".to_string()));

    let p_new = preview
        .hosts
        .iter()
        .find(|h| h.alias == "brand-new")
        .unwrap();
    assert!(p_new.duplicate_match.is_none());

    // 2. Skip (safe default): imports only brand-new, skips both duplicates untouched
    let r_skip = apply_ssh_config_import_with_options(
        &store,
        Some(&cfg_path),
        Some(&tmp.0),
        None,
        KeyStorageMode::FileRef,
        SshImportDuplicateStrategy::Skip,
        None,
    )
    .unwrap();
    assert_eq!(r_skip.hosts_imported, 1);
    assert_eq!(r_skip.hosts_skipped, 2);
    assert_eq!(
        store.get_host(&existing_prod.id).unwrap().address,
        "10.0.1.10"
    );

    // 3. Merge on prod-web & edge-from-ssh: fills missing username/keepalive/proxyCommand
    //    WITHOUT changing prod-web address/port, governance, favorites, notes, or existing tags
    let r_merge = apply_ssh_config_import_with_options(
        &store,
        Some(&cfg_path),
        Some(&tmp.0),
        Some(&["prod-web".into(), "edge-from-ssh".into()]),
        KeyStorageMode::FileRef,
        SshImportDuplicateStrategy::Merge,
        None,
    )
    .unwrap();
    assert_eq!(r_merge.hosts_merged, 2);
    let prod_merged = store.get_host(&existing_prod.id).unwrap();
    assert_eq!(prod_merged.address, "10.0.1.10");
    assert_eq!(prod_merged.port, 22);
    assert_eq!(prod_merged.ssh_config.username.as_deref(), Some("deploy"));
    assert_eq!(prod_merged.ssh_config.keepalive_interval_secs, Some(45));
    assert_eq!(prod_merged.environment, Some(HostEnvironment::Prod));
    assert_eq!(
        prod_merged.protection_mode,
        Some(HostProtectionMode::StrictReadonly)
    );
    assert!(prod_merged.is_favorite);
    assert_eq!(prod_merged.owner.as_deref(), Some("Core SRE"));
    assert_eq!(prod_merged.notes.as_deref(), Some("Do NOT lose notes"));
    assert!(prod_merged.tags.contains(&"core".to_string()));
    assert!(prod_merged.tags.contains(&"ssh-config".to_string()));

    let edge_merged = store.get_host(&existing_edge.id).unwrap();
    assert_eq!(
        edge_merged.ssh_config.proxy_command.as_deref(),
        Some("nc %h %p")
    );
    assert_eq!(edge_merged.environment, Some(HostEnvironment::Staging));

    // 4. Per-alias Overwrite on prod-web: updates address/port to 10.0.1.99:2200 while STILL
    //    preserving PROD, StrictReadonly, favorite, owner, and notes!
    let mut per_alias = BTreeMap::new();
    per_alias.insert(
        "prod-web".to_string(),
        SshImportDuplicateStrategy::Overwrite,
    );
    let r_over = apply_ssh_config_import_with_options(
        &store,
        Some(&cfg_path),
        Some(&tmp.0),
        Some(&["prod-web".into()]),
        KeyStorageMode::FileRef,
        SshImportDuplicateStrategy::Skip,
        Some(&per_alias),
    )
    .unwrap();
    assert_eq!(r_over.hosts_overwritten, 1);
    let prod_over = store.get_host(&existing_prod.id).unwrap();
    assert_eq!(prod_over.address, "10.0.1.99");
    assert_eq!(prod_over.port, 2200);
    assert_eq!(prod_over.environment, Some(HostEnvironment::Prod));
    assert_eq!(
        prod_over.protection_mode,
        Some(HostProtectionMode::StrictReadonly)
    );
    assert!(prod_over.is_favorite);
    assert_eq!(prod_over.owner.as_deref(), Some("Core SRE"));
    assert_eq!(prod_over.notes.as_deref(), Some("Do NOT lose notes"));
    // CR fix: Overwrite preserves non-ssh-config fields like charset/env_variables/auto_reconnect
    assert_eq!(prod_over.ssh_config.charset.as_deref(), Some("UTF-8"));
    assert_eq!(
        prod_over.ssh_config.env_variables,
        vec![("APP_ENV".to_string(), "prod".to_string())]
    );
    assert_eq!(prod_over.ssh_config.auto_reconnect, Some(true));
    // CR fix: Port-forward rules are deduplicated across Merge + Overwrite (still only 1 rule)
    let prod_forwards: Vec<_> = store
        .list_port_forward_rules()
        .unwrap()
        .into_iter()
        .filter(|r| r.host_id == existing_prod.id)
        .collect();
    assert_eq!(prod_forwards.len(), 1);
    assert_eq!(r_over.forwards_created, 0);
}
