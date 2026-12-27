use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::bundle::{
    ExportOptions, ImportExecutionResult, export_bundle_v2, import_bundle_for_sync,
};
use crate::error::{FlipError, FlipResult};
use crate::paths::set_mode_0600;
use crate::store::{Store, new_uuid_v7, now_iso_utc};

pub const ICLOUD_SYNC_PASSPHRASE_SECRET: &str = "__flip_icloud_sync_passphrase__";
pub const SYNC_BUNDLE_FILENAME: &str = "flip-sync.flip";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IcloudSyncStatus {
    pub enabled: bool,
    pub folder_path: String,
    pub icloud_drive_available: bool,
    pub folder_exists: bool,
    pub remote_bundle_exists: bool,
    pub remote_bundle_bytes: u64,
    pub remote_bundle_sha256: Option<String>,
    pub remote_updated_at: Option<String>,
    pub has_sync_passphrase: bool,
    pub vault_unlocked: bool,
    pub last_sync_at: Option<String>,
    pub last_sync_status: Option<String>,
    pub last_bundle_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IcloudSyncReport {
    /// `"pushed"` | `"pulled"` | `"merged"` | `"noop"`
    pub direction: String,
    pub bundle_path: String,
    pub bundle_sha256: String,
    pub bytes: u64,
    pub conflict_backup_path: Option<String>,
    pub import_result: Option<ImportExecutionResult>,
    pub synced_at: String,
}

fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(path)
}

fn sha256_file(path: &Path) -> FlipResult<(String, u64)> {
    crate::updater::sha256_file(path).map_err(|e| {
        FlipError::Storage(format!(
            "failed to read sync bundle {}: {e}",
            path.display()
        ))
    })
}

fn file_mtime_secs(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let secs = modified.duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(secs.to_string())
}

pub fn set_icloud_sync_passphrase(store: &Store, passphrase: &str) -> FlipResult<()> {
    let trimmed = passphrase.trim();
    if trimmed.len() < 8 {
        return Err(FlipError::InvalidArgument(
            "iCloud sync passphrase must be at least 8 characters".into(),
        ));
    }
    store.set_secret(ICLOUD_SYNC_PASSPHRASE_SECRET, trimmed.as_bytes())
}

pub fn clear_icloud_sync_passphrase(store: &Store) -> FlipResult<()> {
    store.delete_secret(ICLOUD_SYNC_PASSPHRASE_SECRET)
}

pub fn has_icloud_sync_passphrase(store: &Store) -> bool {
    store
        .list_secret_names()
        .map(|names| names.iter().any(|n| n == ICLOUD_SYNC_PASSPHRASE_SECRET))
        .unwrap_or(false)
}

fn load_sync_passphrase(store: &Store, explicit: Option<&str>) -> FlipResult<String> {
    if let Some(p) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(p.to_string());
    }
    let raw = store
        .get_secret(ICLOUD_SYNC_PASSPHRASE_SECRET)?
        .ok_or_else(|| {
            FlipError::InvalidArgument(
                "iCloud sync passphrase is not configured yet (set a sync passphrase first)".into(),
            )
        })?;
    String::from_utf8(raw.to_vec())
        .map_err(|_| FlipError::Crypto("stored sync passphrase is not valid UTF-8".into()))
}

pub fn inspect_icloud_sync(store: &Store) -> FlipResult<IcloudSyncStatus> {
    let cfg = store.get_settings()?.icloud_sync;
    let folder = expand_tilde(&cfg.folder_path);
    let icloud_root = dirs::home_dir().map(|h| {
        h.join("Library")
            .join("Mobile Documents")
            .join("com~apple~CloudDocs")
    });
    let icloud_drive_available = icloud_root.as_ref().map(|p| p.is_dir()).unwrap_or(false);
    let bundle_path = folder.join(SYNC_BUNDLE_FILENAME);
    let (remote_bundle_exists, remote_bundle_bytes, remote_bundle_sha256, remote_updated_at) =
        if bundle_path.is_file() {
            match sha256_file(&bundle_path) {
                Ok((sha, bytes)) => (true, bytes, Some(sha), file_mtime_secs(&bundle_path)),
                Err(_) => (true, 0, None, file_mtime_secs(&bundle_path)),
            }
        } else {
            (false, 0, None, None)
        };

    Ok(IcloudSyncStatus {
        enabled: cfg.enabled,
        folder_path: folder.display().to_string(),
        icloud_drive_available,
        folder_exists: folder.is_dir(),
        remote_bundle_exists,
        remote_bundle_bytes,
        remote_bundle_sha256,
        remote_updated_at,
        has_sync_passphrase: has_icloud_sync_passphrase(store),
        vault_unlocked: store.vault_status().unlocked,
        last_sync_at: cfg.last_sync_at,
        last_sync_status: cfg.last_sync_status,
        last_bundle_sha256: cfg.last_bundle_sha256,
    })
}

fn update_sync_metadata(store: &Store, status_msg: &str, sha256: Option<String>) -> FlipResult<()> {
    let mut all = store.get_settings()?;
    all.icloud_sync.last_sync_at = Some(now_iso_utc());
    all.icloud_sync.last_sync_status = Some(status_msg.to_string());
    if sha256.is_some() {
        all.icloud_sync.last_bundle_sha256 = sha256;
    }
    store.save_settings(&all)
}

fn bundle_version(path: &Path) -> FlipResult<Option<String>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(meta) if meta.is_file() => sha256_file(path).map(|(digest, _)| Some(digest)),
        Ok(_) => Err(FlipError::Storage(
            "Expected a regular sync bundle file".into(),
        )),
    }
}

/// Push local state as an E2EE `.flip` bundle into the iCloud Drive sync folder atomically.
pub fn icloud_sync_push(
    store: &Store,
    data_dir: &Path,
    passphrase_override: Option<&str>,
) -> FlipResult<IcloudSyncReport> {
    let dest =
        expand_tilde(&store.get_settings()?.icloud_sync.folder_path).join(SYNC_BUNDLE_FILENAME);
    push_checked(
        store,
        data_dir,
        passphrase_override,
        &dest,
        bundle_version(&dest)?,
    )
}

fn push_checked(
    store: &Store,
    data_dir: &Path,
    passphrase_override: Option<&str>,
    dest: &Path,
    expected: Option<String>,
) -> FlipResult<IcloudSyncReport> {
    let cfg = store.get_settings()?.icloud_sync;
    let folder = expand_tilde(&cfg.folder_path);
    fs::create_dir_all(&folder).map_err(|e| {
        FlipError::Storage(format!(
            "failed to create iCloud sync folder {}: {e}",
            folder.display()
        ))
    })?;

    let pass = load_sync_passphrase(store, passphrase_override)?;
    if dest != folder.join(SYNC_BUNDLE_FILENAME) || bundle_version(dest)? != expected {
        return Err(FlipError::Storage(
            "Sync target changed. Retry sync.".into(),
        ));
    }
    let mut conflict_backup_path = None;

    if expected.is_some() && cfg.last_bundle_sha256 != expected {
        let backup = folder.join(format!("flip-sync.conflict-{}.flip", new_uuid_v7()));
        fs::copy(dest, &backup)?;
        set_mode_0600(&backup)?;
        if bundle_version(&backup)? != expected {
            return Err(FlipError::Storage(
                "Sync backup does not match the remote bundle".into(),
            ));
        }
        conflict_backup_path = Some(backup.display().to_string());
    }

    let tmp_path = folder.join(format!(".{SYNC_BUNDLE_FILENAME}.{}.tmp", new_uuid_v7()));
    let opts = ExportOptions {
        with_secrets: cfg.include_secrets,
        include_history: cfg.include_history,
        include_logs: false,
        plaintext_json: false,
    };

    let result = (|| {
        export_bundle_v2(store, data_dir, &tmp_path, &opts, &pass)?;
        set_mode_0600(&tmp_path)?;
        let version = sha256_file(&tmp_path)?;
        if bundle_version(dest)? != expected {
            return Err(FlipError::Storage(
                "Sync bundle changed during export. Retry sync.".into(),
            ));
        }
        if expected.is_none() {
            crate::paths::rename_exclusive(&tmp_path, dest)?;
        } else {
            fs::rename(&tmp_path, dest)?;
        }
        Ok::<_, FlipError>(version)
    })();
    let _ = fs::remove_file(&tmp_path);
    let (sha, bytes) = result?;
    let synced_at = now_iso_utc();
    update_sync_metadata(store, "pushed", Some(sha.clone()))?;

    Ok(IcloudSyncReport {
        direction: "pushed".into(),
        bundle_path: dest.display().to_string(),
        bundle_sha256: sha,
        bytes,
        conflict_backup_path,
        import_result: None,
        synced_at,
    })
}

/// Pull and merge the E2EE `.flip` bundle from the iCloud Drive sync folder into local DB.
pub fn icloud_sync_pull(
    store: &Store,
    data_dir: &Path,
    passphrase_override: Option<&str>,
) -> FlipResult<IcloudSyncReport> {
    let cfg = store.get_settings()?.icloud_sync;
    let folder = expand_tilde(&cfg.folder_path);
    let src = folder.join(SYNC_BUNDLE_FILENAME);
    if !src.is_file() {
        return Err(FlipError::NotFound(format!(
            "no sync bundle found at {}",
            src.display()
        )));
    }
    let pass = load_sync_passphrase(store, passphrase_override)?;
    let local_sync_cfg = cfg.clone();
    let (sha, bytes) = sha256_file(&src)?;
    let import_res = import_bundle_for_sync(store, data_dir, &src, Some(&pass))?;
    // Preserve machine-local iCloud folder path & sync toggles after importing remote settings
    let mut restored = store.get_settings()?;
    restored.icloud_sync = local_sync_cfg;
    store.save_settings(&restored)?;
    let synced_at = now_iso_utc();
    update_sync_metadata(store, "pulled", Some(sha.clone()))?;

    Ok(IcloudSyncReport {
        direction: "pulled".into(),
        bundle_path: src.display().to_string(),
        bundle_sha256: sha,
        bytes,
        conflict_backup_path: None,
        import_result: Some(import_res),
        synced_at,
    })
}

/// Bidirectional E2EE sync:
/// 1. If remote `flip-sync.flip` exists and its SHA-256 differs from our last synced SHA, merge it into local DB first.
/// 2. Re-export the merged local DB atomically back to `flip-sync.flip` so other Macs receive our changes too.
pub fn icloud_sync_now(
    store: &Store,
    data_dir: &Path,
    passphrase_override: Option<&str>,
) -> FlipResult<IcloudSyncReport> {
    let cfg = store.get_settings()?.icloud_sync;
    let folder = expand_tilde(&cfg.folder_path);
    let dest = folder.join(SYNC_BUNDLE_FILENAME);
    let pass = load_sync_passphrase(store, passphrase_override)?;

    let mut import_res: Option<ImportExecutionResult> = None;
    let mut pulled_remote = false;
    let expected = bundle_version(&dest)?;
    if let Some(remote_sha) = expected.clone()
        && cfg.last_bundle_sha256.as_deref() != Some(remote_sha.as_str())
    {
        let local_sync_cfg = cfg.clone();
        import_res = Some(import_bundle_for_sync(store, data_dir, &dest, Some(&pass))?);
        // Preserve machine-local iCloud folder path & sync preferences before pushing merged state
        let mut restored = store.get_settings()?;
        restored.icloud_sync = local_sync_cfg;
        store.save_settings(&restored)?;
        pulled_remote = true;
        // Record remote SHA before pushing merged state so push doesn't emit a false conflict copy
        update_sync_metadata(store, "merging", Some(remote_sha))?;
    }

    let mut report = push_checked(store, data_dir, Some(&pass), &dest, expected)?;
    if pulled_remote {
        report.direction = "merged".into();
        report.import_result = import_res;
        update_sync_metadata(store, "merged", Some(report.bundle_sha256.clone()))?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;
    use crate::store::entities::{HostInput, SshConfigData};

    #[cfg(unix)]
    #[test]
    fn regression_sync_preserves_unreadable_bundle() {
        let base = std::env::temp_dir().join(format!("flip-sync-{}", crate::store::new_uuid_v7()));
        let folder = base.join("drive");
        fs::create_dir_all(&folder).unwrap();
        let store = Store::open(
            &FlipPaths::from_data_dir(base.join("local")),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap();
        let mut settings = store.get_settings().unwrap();
        settings.icloud_sync.enabled = true;
        settings.icloud_sync.folder_path = folder.display().to_string();
        store.save_settings(&settings).unwrap();
        // A missing iCloud file target must not be treated as an absent sync path.
        let path = folder.join(SYNC_BUNDLE_FILENAME);
        std::os::unix::fs::symlink(folder.join("not-downloaded"), &path).unwrap();
        let out = icloud_sync_now(&store, &base.join("local"), Some("sync-test-passphrase"));
        assert!(path.is_symlink() && out.is_err());
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"prior").unwrap();
        let before = bundle_version(&path).unwrap();
        fs::write(&path, b"newer").unwrap();
        let stale = push_checked(
            &store,
            &base.join("local"),
            Some("sync-test-passphrase"),
            &path,
            before,
        );
        assert!(stale.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"newer");
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn icloud_folder_e2ee_two_machine_sync_roundtrip() {
        let base = std::env::temp_dir().join(format!("fl-sync-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let mac_a_dir = base.join("mac_a");
        let mac_b_dir = base.join("mac_b");
        let icloud_dir = base.join("icloud_drive_flip");
        fs::create_dir_all(&icloud_dir).unwrap();

        let store_a = Store::open(
            &FlipPaths::from_data_dir(mac_a_dir.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap();
        let store_b = Store::open(
            &FlipPaths::from_data_dir(mac_b_dir.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap();

        // Configure same iCloud folder & sync passphrase on both Macs
        for st in [&store_a, &store_b] {
            let mut s = st.get_settings().unwrap();
            s.icloud_sync.enabled = true;
            s.icloud_sync.folder_path = icloud_dir.display().to_string();
            s.icloud_sync.include_secrets = true;
            st.save_settings(&s).unwrap();
            set_icloud_sync_passphrase(st, "super-secret-icloud-sync-pass-2035").unwrap();
        }

        // Mac A adds Host A + secret and pushes
        store_a
            .save_host(&HostInput {
                id: None,
                label: "prod-web-01".into(),
                address: "10.0.1.10".into(),
                port: 22,
                group_id: None,
                ip_version: None,
                os_name: None,
                ssh_config: SshConfigData {
                    username: Some("deploy".into()),
                    ..Default::default()
                },
                proxy_password: None,
                clear_proxy_password: false,
                tags: vec!["prod".into()],
                ..Default::default()
            })
            .unwrap();
        store_a
            .set_secret("API_SYNC_SENTINEL", b"SECRET_VALUE_ZERO_PLAINTEXT_999")
            .unwrap();

        let push_a = icloud_sync_now(&store_a, &mac_a_dir, None).unwrap();
        assert_eq!(push_a.direction, "pushed");

        // Ensure bundle on iCloud Drive contains ZERO plaintext secret
        let raw_bundle = fs::read(icloud_dir.join(SYNC_BUNDLE_FILENAME)).unwrap();
        assert!(
            !raw_bundle
                .windows(b"SECRET_VALUE_ZERO_PLAINTEXT_999".len())
                .any(|w| w == b"SECRET_VALUE_ZERO_PLAINTEXT_999"),
            "sync bundle leaked plaintext secret"
        );

        // Mac B adds Host B locally, then runs bidirectional sync
        store_b
            .save_host(&HostInput {
                id: None,
                label: "staging-db-01".into(),
                address: "10.0.2.20".into(),
                port: 2222,
                group_id: None,
                ip_version: None,
                os_name: None,
                ssh_config: SshConfigData::default(),
                proxy_password: None,
                clear_proxy_password: false,
                tags: vec!["staging".into()],
                ..Default::default()
            })
            .unwrap();

        // Verify machine-local folder_path is NOT clobbered by remote settings during cross-Mac pull!
        let alt_icloud = base.join("icloud_drive_symlink_alias");
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&icloud_dir, &alt_icloud);
            let mut sb = store_b.get_settings().unwrap();
            sb.icloud_sync.folder_path = alt_icloud.display().to_string();
            store_b.save_settings(&sb).unwrap();
        }

        let sync_b = icloud_sync_now(&store_b, &mac_b_dir, None).unwrap();
        assert_eq!(sync_b.direction, "merged");
        #[cfg(unix)]
        assert_eq!(
            store_b.get_settings().unwrap().icloud_sync.folder_path,
            alt_icloud.display().to_string(),
            "remote bundle clobbered machine-local iCloud folder path"
        );
        let hosts_b = store_b.list_hosts().unwrap();
        assert_eq!(hosts_b.len(), 2);
        assert!(hosts_b.iter().any(|h| h.label == "prod-web-01"));
        assert!(hosts_b.iter().any(|h| h.label == "staging-db-01"));

        // Mac A syncs again and receives Mac B's host!
        let sync_a2 = icloud_sync_now(&store_a, &mac_a_dir, None).unwrap();
        assert_eq!(sync_a2.direction, "merged");
        let hosts_a = store_a.list_hosts().unwrap();
        assert_eq!(hosts_a.len(), 2);
        assert!(hosts_a.iter().any(|h| h.label == "staging-db-01"));

        // Verify Bundle v2 full-payload encryption: zero plaintext hostnames/IPs in iCloud zip!
        let raw_v2 = fs::read(icloud_dir.join(SYNC_BUNDLE_FILENAME)).unwrap();
        assert!(
            !raw_v2
                .windows(b"prod-web-01".len())
                .any(|w| w == b"prod-web-01"),
            "v2 sync bundle leaked plaintext host label"
        );
        assert!(
            !raw_v2
                .windows(b"10.0.1.10".len())
                .any(|w| w == b"10.0.1.10"),
            "v2 sync bundle leaked plaintext IP address"
        );
        let validation = crate::bundle::validate_bundle(
            &icloud_dir.join(SYNC_BUNDLE_FILENAME),
            Some("super-secret-icloud-sync-pass-2035"),
        )
        .unwrap();
        assert_eq!(
            validation.format_version,
            crate::bundle::BUNDLE_FORMAT_VERSION_V2
        );
        assert!(validation.encrypted);
        assert!(validation.authenticated);

        // LWW tombstone test: Mac B deletes `prod-web-01`, syncs -> Mac A syncs ->
        // `prod-web-01` is removed on Mac A and NEVER resurrects across subsequent syncs!
        let prod_id_b = store_b
            .list_hosts()
            .unwrap()
            .into_iter()
            .find(|h| h.label == "prod-web-01")
            .unwrap()
            .id;
        store_b.delete_host(&prod_id_b).unwrap();
        assert_eq!(store_b.list_hosts().unwrap().len(), 1);
        assert!(!store_b.list_sync_tombstones().unwrap().is_empty());

        let sync_b_del = icloud_sync_now(&store_b, &mac_b_dir, None).unwrap();
        assert_eq!(sync_b_del.direction, "merged");
        assert!(
            !store_b
                .list_hosts()
                .unwrap()
                .iter()
                .any(|h| h.label == "prod-web-01"),
            "deleted host resurrected on Mac B during sync!"
        );

        let sync_a_del = icloud_sync_now(&store_a, &mac_a_dir, None).unwrap();
        assert_eq!(sync_a_del.direction, "merged");
        let hosts_a_after = store_a.list_hosts().unwrap();
        assert_eq!(hosts_a_after.len(), 1);
        assert_eq!(hosts_a_after[0].label, "staging-db-01");

        // Backward compatibility: legacy v1 bundle can still be pulled by sync.
        let v1_path = icloud_dir.join(SYNC_BUNDLE_FILENAME);
        crate::bundle::export_bundle(
            &store_a,
            &mac_a_dir,
            &v1_path,
            &ExportOptions {
                with_secrets: true,
                include_history: false,
                include_logs: false,
                plaintext_json: false,
            },
            Some("super-secret-icloud-sync-pass-2035"),
        )
        .unwrap();
        let v1_val =
            crate::bundle::validate_bundle(&v1_path, Some("super-secret-icloud-sync-pass-2035"))
                .unwrap();
        assert_eq!(v1_val.format_version, crate::bundle::BUNDLE_FORMAT_VERSION);
        let pull_v1 = icloud_sync_pull(&store_b, &mac_b_dir, None).unwrap();
        assert_eq!(pull_v1.direction, "pulled");

        let _ = fs::remove_dir_all(&base);
    }
}
