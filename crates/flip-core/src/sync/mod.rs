pub mod git;
pub mod s3;
pub mod team_catalog;
pub mod webdav;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::bundle::{
    ExportOptions, ImportExecutionResult, export_bundle_v2, import_bundle_for_sync,
};
use crate::error::{FlipError, FlipResult};
use crate::paths::{rename_exclusive, set_mode_0600, set_mode_0700};
use crate::store::settings::{IcloudSyncSettings, SyncTransportKind};
use crate::store::{Store, new_uuid_v7, now_iso_utc};

pub const ICLOUD_SYNC_PASSPHRASE_SECRET: &str = "__flip_icloud_sync_passphrase__";
pub const SYNC_GIT_TOKEN_SECRET: &str = "__flip_sync_git_token__";
pub const SYNC_WEBDAV_SECRET: &str = "__flip_sync_webdav_secret__";
pub const SYNC_S3_SECRET_KEY: &str = "__flip_sync_s3_secret_key__";
pub const SYNC_BUNDLE_FILENAME: &str = "flip-sync.flip";
/// Safety cap on downloaded remote E2EE sync bundles (64 MiB).
pub const MAX_SYNC_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct RemoteBundleMeta {
    pub exists: bool,
    pub bytes: u64,
    pub sha256: Option<String>,
    pub updated_at: Option<String>,
    pub location_label: String,
}

#[derive(Debug, Clone)]
pub struct PushOutcome {
    pub location_label: String,
    pub sha256: String,
    pub bytes: u64,
    pub conflict_backup_path: Option<String>,
}

/// Pluggable storage transport for Flip's E2EE `flip-sync.flip` bundle.
/// All cryptographic confidentiality/authenticity stays inside the v2 `.flip` bundle;
/// transports only handle authenticated transfer and optimistic concurrency checks.
pub trait SyncTransport: Send + Sync {
    fn kind(&self) -> SyncTransportKind;
    fn location_label(&self) -> String;
    fn inspect(&self) -> FlipResult<RemoteBundleMeta>;
    fn download_to(&self, local_dest: &Path) -> FlipResult<RemoteBundleMeta>;
    fn upload_from(
        &self,
        local_src: &Path,
        expected_remote_sha: Option<&str>,
        last_known_sha: Option<&str>,
    ) -> FlipResult<PushOutcome>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IcloudSyncStatus {
    pub enabled: bool,
    pub transport: SyncTransportKind,
    pub location_label: String,
    pub folder_path: String,
    pub icloud_drive_available: bool,
    pub folder_exists: bool,
    pub remote_bundle_exists: bool,
    pub remote_bundle_bytes: u64,
    pub remote_bundle_sha256: Option<String>,
    pub remote_updated_at: Option<String>,
    pub has_sync_passphrase: bool,
    pub has_transport_secret: bool,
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
    pub transport: SyncTransportKind,
    pub bundle_path: String,
    pub bundle_sha256: String,
    pub bytes: u64,
    pub conflict_backup_path: Option<String>,
    pub import_result: Option<ImportExecutionResult>,
    pub synced_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncTransportTestResult {
    pub ok: bool,
    pub transport: SyncTransportKind,
    pub location_label: String,
    pub remote_bundle_exists: bool,
    pub remote_bundle_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_bundle_sha256: Option<String>,
    pub latency_ms: u64,
    pub message: String,
}

pub(crate) fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(path)
}

pub(crate) fn ensure_dir_0700(dir: &Path) -> FlipResult<()> {
    fs::create_dir_all(dir)?;
    set_mode_0700(dir)?;
    Ok(())
}

pub(crate) fn sha256_file(path: &Path) -> FlipResult<(String, u64)> {
    crate::updater::sha256_file(path).map_err(|e| {
        FlipError::Storage(format!(
            "failed to read sync bundle {}: {e}",
            path.display()
        ))
    })
}

pub(crate) fn run_sync_future<T: Send + 'static>(
    fut: impl std::future::Future<Output = FlipResult<T>> + Send + 'static,
) -> FlipResult<T> {
    static SYNC_RT: std::sync::OnceLock<Result<tokio::runtime::Runtime, String>> =
        std::sync::OnceLock::new();
    let rt = match SYNC_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("flip-sync-http")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())
    }) {
        Ok(rt) => rt,
        Err(e) => return Err(FlipError::Storage(format!("sync runtime init failed: {e}"))),
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(move || rt.block_on(fut))
            .join()
            .map_err(|_| FlipError::Storage("sync worker thread panicked".into()))?
    } else {
        rt.block_on(fut)
    }
}

/// Validate an HTTP(S) sync endpoint URL: allows `https://...` or strict loopback `http://`.
pub(crate) fn validate_sync_http_endpoint(raw: &str, label: &str) -> FlipResult<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(FlipError::InvalidArgument(format!(
            "{label} endpoint URL must be 1..=1024 characters"
        )));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(FlipError::InvalidArgument(format!(
            "{label} endpoint URL must not contain whitespace or control characters"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(FlipError::InvalidArgument(format!(
                "invalid HTTPS {label} endpoint URL (do not embed credentials in URL)"
            )));
        }
        return Ok(trimmed.to_string());
    }
    if crate::mcp::is_strict_loopback_http_url(trimmed) {
        return Ok(trimmed.to_string());
    }
    Err(FlipError::InvalidArgument(format!(
        "{label} endpoint URL must use https:// (plaintext http:// is only allowed on loopback 127.0.0.1 / localhost / [::1])"
    )))
}

/// Validate a relative remote path / S3 object key (no `..`, no control chars, no leading `/`).
pub(crate) fn validate_sync_remote_path(raw: &str, label: &str) -> FlipResult<String> {
    let trimmed = raw.trim().trim_start_matches('/');
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(FlipError::InvalidArgument(format!(
            "{label} must be 1..=512 characters"
        )));
    }
    if trimmed.chars().any(|c| c.is_control()) || trimmed.contains('\\') {
        return Err(FlipError::InvalidArgument(format!(
            "{label} must use forward slashes without control characters"
        )));
    }
    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() || segments.iter().any(|s| *s == "." || *s == "..") {
        return Err(FlipError::InvalidArgument(format!(
            "{label} must not contain '.' or '..' segments"
        )));
    }
    Ok(segments.join("/"))
}

fn file_mtime_secs(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let secs = modified.duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(secs.to_string())
}

fn bundle_version(path: &Path) -> FlipResult<Option<String>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => Err(FlipError::Storage(
            "Expected a regular sync bundle file".into(),
        )),
        Ok(_) => sha256_file(path).map(|(digest, _)| Some(digest)),
    }
}

/// Local folder / iCloud Drive transport preserving existing atomic rename & symlink guards.
pub struct FolderSyncTransport {
    folder: PathBuf,
}

impl FolderSyncTransport {
    pub fn new(folder_path: &str) -> Self {
        Self {
            folder: expand_tilde(folder_path),
        }
    }

    fn bundle_path(&self) -> PathBuf {
        self.folder.join(SYNC_BUNDLE_FILENAME)
    }
}

impl SyncTransport for FolderSyncTransport {
    fn kind(&self) -> SyncTransportKind {
        SyncTransportKind::Folder
    }

    fn location_label(&self) -> String {
        self.bundle_path().display().to_string()
    }

    fn inspect(&self) -> FlipResult<RemoteBundleMeta> {
        let dest = self.bundle_path();
        match fs::symlink_metadata(&dest) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RemoteBundleMeta {
                exists: false,
                bytes: 0,
                sha256: None,
                updated_at: None,
                location_label: self.location_label(),
            }),
            Err(e) => Err(e.into()),
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => Err(
                FlipError::Storage("Expected a regular sync bundle file".into()),
            ),
            Ok(_) => {
                let (sha, bytes) = sha256_file(&dest)?;
                Ok(RemoteBundleMeta {
                    exists: true,
                    bytes,
                    sha256: Some(sha),
                    updated_at: file_mtime_secs(&dest),
                    location_label: self.location_label(),
                })
            }
        }
    }

    fn download_to(&self, local_dest: &Path) -> FlipResult<RemoteBundleMeta> {
        let src = self.bundle_path();
        let meta = self.inspect()?;
        if !meta.exists {
            return Err(FlipError::NotFound(format!(
                "no sync bundle found at {}",
                src.display()
            )));
        }
        fs::copy(&src, local_dest)?;
        set_mode_0600(local_dest)?;
        Ok(meta)
    }

    fn upload_from(
        &self,
        local_src: &Path,
        expected_remote_sha: Option<&str>,
        last_known_sha: Option<&str>,
    ) -> FlipResult<PushOutcome> {
        fs::create_dir_all(&self.folder).map_err(|e| {
            FlipError::Storage(format!(
                "failed to create sync folder {}: {e}",
                self.folder.display()
            ))
        })?;
        let dest = self.bundle_path();
        let current = bundle_version(&dest)?;
        if current.as_deref() != expected_remote_sha {
            return Err(FlipError::Storage(
                "Sync target changed. Retry sync.".into(),
            ));
        }

        let mut conflict_backup_path = None;
        if let Some(ref cur_sha) = current
            && last_known_sha != Some(cur_sha.as_str())
        {
            let backup = self
                .folder
                .join(format!("flip-sync.conflict-{}.flip", new_uuid_v7()));
            fs::copy(&dest, &backup)?;
            set_mode_0600(&backup)?;
            if bundle_version(&backup)?.as_deref() != Some(cur_sha.as_str()) {
                return Err(FlipError::Storage(
                    "Sync backup does not match the remote bundle".into(),
                ));
            }
            conflict_backup_path = Some(backup.display().to_string());
        }

        let tmp_path = self
            .folder
            .join(format!(".{SYNC_BUNDLE_FILENAME}.{}.tmp", new_uuid_v7()));
        let res = (|| -> FlipResult<(String, u64)> {
            fs::copy(local_src, &tmp_path)?;
            set_mode_0600(&tmp_path)?;
            let version = sha256_file(&tmp_path)?;
            if bundle_version(&dest)?.as_deref() != expected_remote_sha {
                return Err(FlipError::Storage(
                    "Sync bundle changed during export. Retry sync.".into(),
                ));
            }
            if expected_remote_sha.is_none() {
                rename_exclusive(&tmp_path, &dest)?;
            } else {
                fs::rename(&tmp_path, &dest)?;
            }
            Ok(version)
        })();
        let _ = fs::remove_file(&tmp_path);
        let (sha, bytes) = res?;
        Ok(PushOutcome {
            location_label: self.location_label(),
            sha256: sha,
            bytes,
            conflict_backup_path,
        })
    }
}

pub fn transport_secret_name(transport: SyncTransportKind) -> Option<&'static str> {
    match transport {
        SyncTransportKind::Folder => None,
        SyncTransportKind::Git => Some(SYNC_GIT_TOKEN_SECRET),
        SyncTransportKind::Webdav => Some(SYNC_WEBDAV_SECRET),
        SyncTransportKind::S3 => Some(SYNC_S3_SECRET_KEY),
    }
}

pub fn parse_transport_kind(raw: &str) -> FlipResult<SyncTransportKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "folder" | "icloud" => Ok(SyncTransportKind::Folder),
        "git" => Ok(SyncTransportKind::Git),
        "webdav" => Ok(SyncTransportKind::Webdav),
        "s3" | "r2" => Ok(SyncTransportKind::S3),
        other => Err(FlipError::InvalidArgument(format!(
            "unsupported sync transport '{other}'; expected folder, git, webdav, or s3"
        ))),
    }
}

pub fn set_sync_transport_secret(store: &Store, transport: &str, secret: &str) -> FlipResult<()> {
    let kind = parse_transport_kind(transport)?;
    let Some(secret_name) = transport_secret_name(kind) else {
        return Err(FlipError::InvalidArgument(
            "Folder sync transport does not use a remote credential secret".into(),
        ));
    };
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err(FlipError::InvalidArgument(
            "Sync transport credential must not be empty".into(),
        ));
    }
    store.set_secret(secret_name, trimmed.as_bytes())
}

pub fn clear_sync_transport_secret(store: &Store, transport: &str) -> FlipResult<()> {
    let kind = parse_transport_kind(transport)?;
    let Some(secret_name) = transport_secret_name(kind) else {
        return Ok(());
    };
    store.delete_secret(secret_name)
}

pub fn has_sync_transport_secret(store: &Store, transport: SyncTransportKind) -> bool {
    let Some(secret_name) = transport_secret_name(transport) else {
        return false;
    };
    store
        .list_secret_names()
        .map(|names| names.iter().any(|n| n == secret_name))
        .unwrap_or(false)
}

fn load_optional_transport_secret(
    store: &Store,
    transport: SyncTransportKind,
) -> FlipResult<Option<Zeroizing<String>>> {
    let Some(secret_name) = transport_secret_name(transport) else {
        return Ok(None);
    };
    let Some(raw) = store.get_secret(secret_name)? else {
        return Ok(None);
    };
    let s = String::from_utf8(raw.to_vec())
        .map_err(|_| FlipError::Crypto("stored sync transport secret is not valid UTF-8".into()))?;
    Ok(Some(Zeroizing::new(s)))
}

fn build_transport(
    store: &Store,
    cfg: &IcloudSyncSettings,
    data_dir: &Path,
) -> FlipResult<Box<dyn SyncTransport>> {
    match cfg.transport {
        SyncTransportKind::Folder => Ok(Box::new(FolderSyncTransport::new(&cfg.folder_path))),
        SyncTransportKind::Git => {
            let token = load_optional_transport_secret(store, SyncTransportKind::Git)?;
            Ok(Box::new(git::GitSyncTransport::new(
                cfg.git.clone(),
                token,
                data_dir.to_path_buf(),
            )?))
        }
        SyncTransportKind::Webdav => {
            let secret = load_optional_transport_secret(store, SyncTransportKind::Webdav)?;
            Ok(Box::new(webdav::WebDavSyncTransport::new(
                cfg.webdav.clone(),
                secret,
            )?))
        }
        SyncTransportKind::S3 => {
            let secret = load_optional_transport_secret(store, SyncTransportKind::S3)?;
            Ok(Box::new(s3::S3SyncTransport::new(cfg.s3.clone(), secret)?))
        }
    }
}

pub fn set_icloud_sync_passphrase(store: &Store, passphrase: &str) -> FlipResult<()> {
    let trimmed = passphrase.trim();
    if trimmed.len() < 8 {
        return Err(FlipError::InvalidArgument(
            "Sync passphrase must be at least 8 characters".into(),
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

fn load_sync_passphrase(store: &Store, explicit: Option<&str>) -> FlipResult<Zeroizing<String>> {
    if let Some(p) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Zeroizing::new(p.to_string()));
    }
    let raw = store
        .get_secret(ICLOUD_SYNC_PASSPHRASE_SECRET)?
        .ok_or_else(|| {
            FlipError::InvalidArgument(
                "Sync passphrase is not configured yet (set a sync passphrase first)".into(),
            )
        })?;
    let s = String::from_utf8(raw.to_vec())
        .map_err(|_| FlipError::Crypto("stored sync passphrase is not valid UTF-8".into()))?;
    Ok(Zeroizing::new(s))
}

fn describe_configured_location(cfg: &IcloudSyncSettings) -> String {
    match cfg.transport {
        SyncTransportKind::Folder => expand_tilde(&cfg.folder_path)
            .join(SYNC_BUNDLE_FILENAME)
            .display()
            .to_string(),
        SyncTransportKind::Git => {
            if cfg.git.repo_url.trim().is_empty() {
                "git:(not configured)".into()
            } else {
                format!(
                    "git:{}#{} ({})",
                    cfg.git.repo_url.trim(),
                    cfg.git.branch.trim(),
                    cfg.git.file_path.trim()
                )
            }
        }
        SyncTransportKind::Webdav => {
            if cfg.webdav.endpoint_url.trim().is_empty() {
                "webdav:(not configured)".into()
            } else {
                format!(
                    "webdav:{}/{}",
                    cfg.webdav.endpoint_url.trim().trim_end_matches('/'),
                    cfg.webdav.remote_path.trim().trim_start_matches('/')
                )
            }
        }
        SyncTransportKind::S3 => {
            if cfg.s3.bucket.trim().is_empty() {
                "s3:(not configured)".into()
            } else {
                format!(
                    "s3://{}/{}",
                    cfg.s3.bucket.trim(),
                    cfg.s3.object_key.trim().trim_start_matches('/')
                )
            }
        }
    }
}

/// Inspect local sync configuration & status without triggering network I/O for remote transports
/// (folder transport inspects local filesystem directly; remote transports report status via `test_sync_transport`).
pub fn inspect_icloud_sync(store: &Store) -> FlipResult<IcloudSyncStatus> {
    let cfg = store.get_settings()?.icloud_sync;
    let folder = expand_tilde(&cfg.folder_path);
    let icloud_root = dirs::home_dir().map(|h| {
        h.join("Library")
            .join("Mobile Documents")
            .join("com~apple~CloudDocs")
    });
    let icloud_drive_available = icloud_root.as_ref().map(|p| p.is_dir()).unwrap_or(false);

    let (remote_bundle_exists, remote_bundle_bytes, remote_bundle_sha256, remote_updated_at) =
        if cfg.transport == SyncTransportKind::Folder {
            let bundle_path = folder.join(SYNC_BUNDLE_FILENAME);
            if bundle_path.is_file() {
                match sha256_file(&bundle_path) {
                    Ok((sha, bytes)) => (true, bytes, Some(sha), file_mtime_secs(&bundle_path)),
                    Err(_) => (true, 0, None, file_mtime_secs(&bundle_path)),
                }
            } else {
                (false, 0, None, None)
            }
        } else {
            (
                cfg.last_bundle_sha256.is_some(),
                0,
                cfg.last_bundle_sha256.clone(),
                cfg.last_sync_at.clone(),
            )
        };

    let location_label = describe_configured_location(&cfg);
    let has_transport_secret = has_sync_transport_secret(store, cfg.transport);

    Ok(IcloudSyncStatus {
        enabled: cfg.enabled,
        transport: cfg.transport,
        location_label,
        folder_path: folder.display().to_string(),
        icloud_drive_available,
        folder_exists: folder.is_dir(),
        remote_bundle_exists,
        remote_bundle_bytes,
        remote_bundle_sha256,
        remote_updated_at,
        has_sync_passphrase: has_icloud_sync_passphrase(store),
        has_transport_secret,
        vault_unlocked: store.vault_status().unlocked,
        last_sync_at: cfg.last_sync_at,
        last_sync_status: cfg.last_sync_status,
        last_bundle_sha256: cfg.last_bundle_sha256,
    })
}

/// Live connectivity & remote bundle probe for the currently configured `SyncTransport`.
pub fn test_sync_transport(store: &Store, data_dir: &Path) -> FlipResult<SyncTransportTestResult> {
    let started = Instant::now();
    let cfg = store.get_settings()?.icloud_sync;
    let transport = build_transport(store, &cfg, data_dir)?;
    let meta = transport.inspect()?;
    let latency_ms = started.elapsed().as_millis() as u64;
    let msg = if meta.exists {
        format!(
            "Connected to {} ({} bytes, remote bundle found).",
            meta.location_label, meta.bytes
        )
    } else {
        format!(
            "Connected to {} (ready for initial encrypted push).",
            meta.location_label
        )
    };
    Ok(SyncTransportTestResult {
        ok: true,
        transport: transport.kind(),
        location_label: meta.location_label,
        remote_bundle_exists: meta.exists,
        remote_bundle_bytes: meta.bytes,
        remote_bundle_sha256: meta.sha256,
        latency_ms,
        message: msg,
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

fn staging_dir(data_dir: &Path) -> FlipResult<PathBuf> {
    let dir = data_dir.join("sync").join("staging");
    ensure_dir_0700(&dir)?;
    Ok(dir)
}

fn push_via_transport(
    store: &Store,
    data_dir: &Path,
    transport: &dyn SyncTransport,
    cfg: &IcloudSyncSettings,
    pass: &str,
    expected_remote_sha: Option<&str>,
) -> FlipResult<IcloudSyncReport> {
    let stage = staging_dir(data_dir)?;
    let local_export = stage.join(format!("export-{}.flip", new_uuid_v7()));
    let opts = ExportOptions {
        with_secrets: cfg.include_secrets,
        include_history: cfg.include_history,
        include_logs: false,
        plaintext_json: false,
    };

    let outcome_res = (|| -> FlipResult<PushOutcome> {
        export_bundle_v2(store, data_dir, &local_export, &opts, pass)?;
        set_mode_0600(&local_export)?;
        transport.upload_from(
            &local_export,
            expected_remote_sha,
            cfg.last_bundle_sha256.as_deref(),
        )
    })();
    let _ = fs::remove_file(&local_export);
    let outcome = outcome_res?;
    let synced_at = now_iso_utc();
    update_sync_metadata(store, "pushed", Some(outcome.sha256.clone()))?;

    Ok(IcloudSyncReport {
        direction: "pushed".into(),
        transport: transport.kind(),
        bundle_path: outcome.location_label,
        bundle_sha256: outcome.sha256,
        bytes: outcome.bytes,
        conflict_backup_path: outcome.conflict_backup_path,
        import_result: None,
        synced_at,
    })
}

/// Push local state as an E2EE `.flip` bundle through the active `SyncTransport`.
pub fn icloud_sync_push(
    store: &Store,
    data_dir: &Path,
    passphrase_override: Option<&str>,
) -> FlipResult<IcloudSyncReport> {
    let cfg = store.get_settings()?.icloud_sync;
    let pass = load_sync_passphrase(store, passphrase_override)?;
    let transport = build_transport(store, &cfg, data_dir)?;
    let current = transport.inspect()?;
    push_via_transport(
        store,
        data_dir,
        transport.as_ref(),
        &cfg,
        &pass,
        current.sha256.as_deref(),
    )
}

/// Pull and merge the E2EE `.flip` bundle from the active `SyncTransport` into local DB.
pub fn icloud_sync_pull(
    store: &Store,
    data_dir: &Path,
    passphrase_override: Option<&str>,
) -> FlipResult<IcloudSyncReport> {
    let cfg = store.get_settings()?.icloud_sync;
    let pass = load_sync_passphrase(store, passphrase_override)?;
    let transport = build_transport(store, &cfg, data_dir)?;
    let stage = staging_dir(data_dir)?;
    let local_download = stage.join(format!("pull-{}.flip", new_uuid_v7()));

    let res = (|| -> FlipResult<IcloudSyncReport> {
        let meta = transport.download_to(&local_download)?;
        let (sha, bytes) = sha256_file(&local_download)?;
        let local_sync_cfg = cfg.clone();
        let import_res = import_bundle_for_sync(store, data_dir, &local_download, Some(&pass))?;
        // Preserve machine-local transport settings after importing remote settings
        let mut restored = store.get_settings()?;
        restored.icloud_sync = local_sync_cfg;
        store.save_settings(&restored)?;
        let synced_at = now_iso_utc();
        update_sync_metadata(store, "pulled", Some(sha.clone()))?;

        Ok(IcloudSyncReport {
            direction: "pulled".into(),
            transport: transport.kind(),
            bundle_path: meta.location_label,
            bundle_sha256: sha,
            bytes,
            conflict_backup_path: None,
            import_result: Some(import_res),
            synced_at,
        })
    })();
    let _ = fs::remove_file(&local_download);
    res
}

/// Bidirectional E2EE sync across any `SyncTransport`:
/// 1. If remote `flip-sync.flip` exists and its SHA-256 differs from our last synced SHA, download & merge first.
/// 2. Re-export the merged local DB and upload with optimistic SHA check so other machines receive our changes.
pub fn icloud_sync_now(
    store: &Store,
    data_dir: &Path,
    passphrase_override: Option<&str>,
) -> FlipResult<IcloudSyncReport> {
    let mut cfg = store.get_settings()?.icloud_sync;
    let pass = load_sync_passphrase(store, passphrase_override)?;
    let transport = build_transport(store, &cfg, data_dir)?;

    let remote = transport.inspect()?;
    let mut expected_remote_sha = remote.sha256.clone();
    let mut import_res: Option<ImportExecutionResult> = None;
    let mut pulled_remote = false;

    if let Some(remote_sha) = remote.sha256.clone()
        && cfg.last_bundle_sha256.as_deref() != Some(remote_sha.as_str())
    {
        let stage = staging_dir(data_dir)?;
        let local_download = stage.join(format!("merge-{}.flip", new_uuid_v7()));
        let merge_res = (|| -> FlipResult<(ImportExecutionResult, Option<String>)> {
            let dl_meta = transport.download_to(&local_download)?;
            let local_sync_cfg = cfg.clone();
            let res = import_bundle_for_sync(store, data_dir, &local_download, Some(&pass))?;
            // Preserve machine-local sync transport config before pushing merged state
            let mut restored = store.get_settings()?;
            restored.icloud_sync = local_sync_cfg;
            store.save_settings(&restored)?;
            Ok((res, dl_meta.sha256))
        })();
        let _ = fs::remove_file(&local_download);
        let (res, dl_sha) = merge_res?;
        import_res = Some(res);
        pulled_remote = true;
        let merged_sha = dl_sha.unwrap_or(remote_sha);
        expected_remote_sha = Some(merged_sha.clone());
        update_sync_metadata(store, "merging", Some(merged_sha.clone()))?;
        cfg.last_bundle_sha256 = Some(merged_sha);
    }

    let mut report = push_via_transport(
        store,
        data_dir,
        transport.as_ref(),
        &cfg,
        &pass,
        expected_remote_sha.as_deref(),
    )?;
    if pulled_remote {
        report.direction = "merged".into();
        report.import_result = import_res;
        update_sync_metadata(store, "merged", Some(report.bundle_sha256.clone()))?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::process::Command;
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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
        let transport = FolderSyncTransport::new(&folder.display().to_string());
        let cfg = store.get_settings().unwrap().icloud_sync;
        let stale = push_via_transport(
            &store,
            &base.join("local"),
            &transport,
            &cfg,
            "sync-test-passphrase",
            before.as_deref(),
        );
        assert!(stale.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"newer");
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn icloud_folder_e2ee_two_machine_sync_roundtrip() {
        let base = std::env::temp_dir().join(format!("fl-sync-test-{}", new_uuid_v7()));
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

        for st in [&store_a, &store_b] {
            let mut s = st.get_settings().unwrap();
            s.icloud_sync.enabled = true;
            s.icloud_sync.transport = SyncTransportKind::Folder;
            s.icloud_sync.folder_path = icloud_dir.display().to_string();
            s.icloud_sync.include_secrets = true;
            st.save_settings(&s).unwrap();
            set_icloud_sync_passphrase(st, "super-secret-icloud-sync-pass-2035").unwrap();
        }

        store_a
            .save_host(&HostInput {
                id: None,
                label: "prod-web-01".into(),
                address: "10.0.1.10".into(),
                port: 22,
                ssh_config: SshConfigData {
                    username: Some("deploy".into()),
                    ..Default::default()
                },
                tags: vec!["prod".into()],
                ..Default::default()
            })
            .unwrap();
        store_a
            .set_secret("API_SYNC_SENTINEL", b"SECRET_VALUE_ZERO_PLAINTEXT_999")
            .unwrap();

        let push_a = icloud_sync_now(&store_a, &mac_a_dir, None).unwrap();
        assert_eq!(push_a.direction, "pushed");

        let raw_bundle = fs::read(icloud_dir.join(SYNC_BUNDLE_FILENAME)).unwrap();
        assert!(
            !raw_bundle
                .windows(b"SECRET_VALUE_ZERO_PLAINTEXT_999".len())
                .any(|w| w == b"SECRET_VALUE_ZERO_PLAINTEXT_999"),
            "sync bundle leaked plaintext secret"
        );

        store_b
            .save_host(&HostInput {
                id: None,
                label: "staging-db-01".into(),
                address: "10.0.2.20".into(),
                port: 2222,
                tags: vec!["staging".into()],
                ..Default::default()
            })
            .unwrap();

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
        );
        assert_eq!(store_b.list_hosts().unwrap().len(), 2);

        let sync_a2 = icloud_sync_now(&store_a, &mac_a_dir, None).unwrap();
        assert_eq!(sync_a2.direction, "merged");
        assert_eq!(store_a.list_hosts().unwrap().len(), 2);

        // LWW tombstone test
        let prod_id_b = store_b
            .list_hosts()
            .unwrap()
            .into_iter()
            .find(|h| h.label == "prod-web-01")
            .unwrap()
            .id;
        store_b.delete_host(&prod_id_b).unwrap();
        let sync_b_del = icloud_sync_now(&store_b, &mac_b_dir, None).unwrap();
        assert_eq!(sync_b_del.direction, "merged");
        let sync_a_del = icloud_sync_now(&store_a, &mac_a_dir, None).unwrap();
        assert_eq!(sync_a_del.direction, "merged");
        let hosts_a_after = store_a.list_hosts().unwrap();
        assert_eq!(hosts_a_after.len(), 1);
        assert_eq!(hosts_a_after[0].label, "staging-db-01");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn git_sync_transport_two_machine_e2ee_roundtrip() {
        let base = std::env::temp_dir().join(format!("flip-git-sync-{}", new_uuid_v7()));
        let bare_repo = base.join("remote.git");
        let dev_a = base.join("dev_a");
        let dev_b = base.join("dev_b");
        fs::create_dir_all(&bare_repo).unwrap();

        let status = Command::new("git")
            .args(["init", "--bare", "-q"])
            .arg(&bare_repo)
            .status()
            .expect("git CLI must be available in test environment");
        assert!(status.success());

        let store_a = Store::open(
            &FlipPaths::from_data_dir(dev_a.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap();
        let store_b = Store::open(
            &FlipPaths::from_data_dir(dev_b.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap();

        for st in [&store_a, &store_b] {
            let mut s = st.get_settings().unwrap();
            s.icloud_sync.enabled = true;
            s.icloud_sync.transport = SyncTransportKind::Git;
            s.icloud_sync.git.repo_url = bare_repo.display().to_string();
            s.icloud_sync.git.branch = "sync-main".into();
            s.icloud_sync.git.file_path = "vault/flip-sync.flip".into();
            st.save_settings(&s).unwrap();
            set_icloud_sync_passphrase(st, "git-sync-e2ee-passphrase-2026").unwrap();
        }

        // Probe before initial push
        let probe0 = test_sync_transport(&store_a, &dev_a).unwrap();
        assert!(probe0.ok);
        assert!(!probe0.remote_bundle_exists);

        // Machine A saves host + pushes to Git
        store_a
            .save_host(&HostInput {
                label: "git-edge-01".into(),
                address: "10.9.0.1".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();
        let rep_a = icloud_sync_now(&store_a, &dev_a, None).unwrap();
        assert_eq!(rep_a.direction, "pushed");
        assert_eq!(rep_a.transport, SyncTransportKind::Git);

        // Machine B probes, sees bundle, adds its own host, and merges bidirectionally
        let probe1 = test_sync_transport(&store_b, &dev_b).unwrap();
        assert!(probe1.ok);
        assert!(probe1.remote_bundle_exists);
        assert_eq!(
            probe1.remote_bundle_sha256.as_deref(),
            Some(rep_a.bundle_sha256.as_str())
        );

        store_b
            .save_host(&HostInput {
                label: "git-worker-02".into(),
                address: "10.9.0.2".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();
        let rep_b = icloud_sync_now(&store_b, &dev_b, None).unwrap();
        assert_eq!(rep_b.direction, "merged");
        assert_eq!(store_b.list_hosts().unwrap().len(), 2);

        // Machine A syncs again and gets git-worker-02
        let rep_a2 = icloud_sync_now(&store_a, &dev_a, None).unwrap();
        assert_eq!(rep_a2.direction, "merged");
        let hosts_a = store_a.list_hosts().unwrap();
        assert_eq!(hosts_a.len(), 2);
        assert!(hosts_a.iter().any(|h| h.label == "git-worker-02"));

        let _ = fs::remove_dir_all(&base);
    }

    async fn spawn_mock_object_server(
        required_auth_prefix: &'static str,
    ) -> (
        String,
        Arc<Mutex<HashMap<String, Vec<u8>>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let objects_srv = Arc::clone(&objects);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let objects_conn = Arc::clone(&objects_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = header_str.lines();
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("/").to_string();

                    let mut content_len: usize = 0;
                    let mut auth_header = String::new();
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            if kl == "content-length" {
                                content_len = v.trim().parse().unwrap_or(0);
                            } else if kl == "authorization" {
                                auth_header = v.trim().to_string();
                            }
                        }
                    }
                    while buf.len() < header_end + content_len {
                        let n = match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = buf[header_end..buf.len().min(header_end + content_len)].to_vec();

                    if !auth_header.starts_with(required_auth_prefix) {
                        let _ = sock
                            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }

                    match method {
                        "GET" => {
                            let maybe = objects_conn.lock().unwrap().get(&path).cloned();
                            match maybe {
                                Some(data) => {
                                    let resp = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        data.len()
                                    );
                                    let _ = sock.write_all(resp.as_bytes()).await;
                                    let _ = sock.write_all(&data).await;
                                }
                                None => {
                                    let _ = sock
                                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                        .await;
                                }
                            }
                        }
                        "PUT" => {
                            objects_conn.lock().unwrap().insert(path, body);
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                        _ => {
                            let _ = sock
                                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });
        (format!("http://{addr}"), objects, handle)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn webdav_and_s3_sync_transports_loopback_e2ee_roundtrip() {
        // 1. Verify AWS SigV4 date formatting & header structure deterministically
        let (amz_date, date_stamp) = s3::format_amz_date(1_700_000_000);
        assert_eq!(date_stamp, "20231114");
        assert_eq!(amz_date, "20231114T221320Z");
        let signed = s3::sign_s3_request(
            "GET",
            "127.0.0.1:9000",
            "/flip-bucket/flip-sync.flip",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "auto",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            1_700_000_000,
        )
        .unwrap();
        let auth_str = signed.get("authorization").unwrap().to_str().unwrap();
        assert!(auth_str.starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20231114/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));

        // 2. WebDAV loopback end-to-end roundtrip
        let (dav_url, dav_objs, dav_srv) = spawn_mock_object_server("Basic ").await;
        let base = std::env::temp_dir().join(format!("flip-http-sync-{}", new_uuid_v7()));
        let dir_a = base.join("dav_a");
        let dir_b = base.join("dav_b");

        let store_a = Store::open(
            &FlipPaths::from_data_dir(dir_a.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap();
        let store_b = Store::open(
            &FlipPaths::from_data_dir(dir_b.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap();

        for st in [&store_a, &store_b] {
            let mut s = st.get_settings().unwrap();
            s.icloud_sync.enabled = true;
            s.icloud_sync.transport = SyncTransportKind::Webdav;
            s.icloud_sync.webdav.endpoint_url = format!("{dav_url}/remote.php/dav/files/dev");
            s.icloud_sync.webdav.remote_path = "flip/flip-sync.flip".into();
            s.icloud_sync.webdav.username = Some("dev".into());
            s.icloud_sync.webdav.auth_mode = "basic".into();
            st.save_settings(&s).unwrap();
            set_icloud_sync_passphrase(st, "webdav-e2ee-pass-2026").unwrap();
            set_sync_transport_secret(st, "webdav", "dav-app-password-secret").unwrap();
        }

        store_a
            .save_host(&HostInput {
                label: "nas-node-01".into(),
                address: "10.20.0.1".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();

        let dav_push = icloud_sync_now(&store_a, &dir_a, None).unwrap();
        assert_eq!(dav_push.direction, "pushed");
        assert_eq!(dav_push.transport, SyncTransportKind::Webdav);
        assert!(
            dav_objs
                .lock()
                .unwrap()
                .contains_key("/remote.php/dav/files/dev/flip/flip-sync.flip")
        );

        let dav_pull = icloud_sync_pull(&store_b, &dir_b, None).unwrap();
        assert_eq!(dav_pull.direction, "pulled");
        assert_eq!(store_b.list_hosts().unwrap()[0].label, "nas-node-01");
        dav_srv.abort();

        // 3. S3 loopback end-to-end roundtrip
        let (s3_url, s3_objs, s3_srv) = spawn_mock_object_server("AWS4-HMAC-SHA256 ").await;
        for st in [&store_a, &store_b] {
            let mut s = st.get_settings().unwrap();
            s.icloud_sync.transport = SyncTransportKind::S3;
            s.icloud_sync.last_bundle_sha256 = None;
            s.icloud_sync.s3.endpoint_url = s3_url.clone();
            s.icloud_sync.s3.region = "auto".into();
            s.icloud_sync.s3.bucket = "flip-vault".into();
            s.icloud_sync.s3.object_key = "personal/flip-sync.flip".into();
            s.icloud_sync.s3.access_key_id = "R2ACCESSKEY".into();
            s.icloud_sync.s3.force_path_style = true;
            st.save_settings(&s).unwrap();
            set_sync_transport_secret(st, "s3", "R2SECRETKEY123456").unwrap();
        }
        store_b
            .save_host(&HostInput {
                label: "r2-edge-02".into(),
                address: "10.30.0.2".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();
        let s3_push = icloud_sync_now(&store_b, &dir_b, None).unwrap();
        assert_eq!(s3_push.direction, "pushed");
        assert!(
            s3_objs
                .lock()
                .unwrap()
                .contains_key("/flip-vault/personal/flip-sync.flip")
        );

        let s3_merge = icloud_sync_now(&store_a, &dir_a, None).unwrap();
        assert_eq!(s3_merge.direction, "merged");
        assert!(
            store_a
                .list_hosts()
                .unwrap()
                .iter()
                .any(|h| h.label == "r2-edge-02")
        );
        s3_srv.abort();

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn legacy_icloud_sync_settings_json_deserializes_with_defaults() {
        let legacy_json = r#"{
            "enabled": true,
            "folderPath": "/tmp/custom-icloud",
            "autoSync": true,
            "includeSecrets": true,
            "includeHistory": false,
            "lastSyncAt": "2026-01-01T00:00:00Z",
            "lastSyncStatus": "pushed",
            "lastBundleSha256": "abc123"
        }"#;
        let parsed: IcloudSyncSettings = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.transport, SyncTransportKind::Folder);
        assert_eq!(parsed.folder_path, "/tmp/custom-icloud");
        assert_eq!(parsed.git.branch, "main");
        assert_eq!(parsed.webdav.auth_mode, "basic");
        assert_eq!(parsed.s3.region, "auto");
        assert!(parsed.s3.force_path_style);
    }

    #[test]
    fn s3_sigv4_host_header_normalizes_case_and_default_ports() {
        assert_eq!(
            s3::normalize_sigv4_host("https", "S3.Example.COM:443"),
            "s3.example.com"
        );
        assert_eq!(
            s3::normalize_sigv4_host("http", "127.0.0.1:80"),
            "127.0.0.1"
        );
        assert_eq!(
            s3::normalize_sigv4_host("http", "127.0.0.1:9000"),
            "127.0.0.1:9000"
        );
        let cfg = crate::store::settings::S3SyncConfig {
            endpoint_url: "https://S3.Example.COM:443".into(),
            region: "us-east-1".into(),
            bucket: "my-bucket".into(),
            object_key: "sub/flip-sync.flip".into(),
            access_key_id: "AKIAEXAMPLE".into(),
            force_path_style: false,
        };
        let tr = s3::S3SyncTransport::new(cfg, Some(Zeroizing::new("secret-key".into()))).unwrap();
        let (_url, host, uri) = tr.build_request_target("sub/flip-sync.flip").unwrap();
        assert_eq!(host, "my-bucket.s3.example.com");
        assert_eq!(uri, "/sub/flip-sync.flip");
    }
}
