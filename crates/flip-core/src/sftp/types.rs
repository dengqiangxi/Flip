#[allow(unused_imports)]
use super::*;

pub(super) const STREAM_CHUNK_BYTES: usize = 256 * 1024;
pub(super) const MAX_RECURSIVE_DEPTH: usize = 64;
pub(super) const METADATA_CONCURRENCY: usize = 8;
pub(super) const BATCH_FILE_CONCURRENCY: usize = 4;
pub(super) const MAX_UPLOAD_PIPELINE_IN_FLIGHT: usize = 16;
pub(super) const MAX_DOWNLOAD_PIPELINE_IN_FLIGHT: usize = 16;
pub(super) const DEFAULT_DOWNLOAD_CHUNK_LEN: u32 = 64 * 1024;
pub(super) const MIN_DOWNLOAD_CHUNK_LEN: u32 = 16 * 1024;
pub const DEFAULT_EDITOR_MAX_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_SAFE_INTEGRITY_BYTES: usize = 4 * 1024 * 1024;
pub(super) const LOCAL_BACKUP_MAX_AGE_SECS: u64 = 14 * 24 * 60 * 60;
pub(super) const LOCAL_BACKUP_MAX_TOTAL_BYTES: u64 = 100 * 1024 * 1024;

/// v0.3 M5: Large-file resumable SFTP transfer constants.
pub const RESUME_MIN_FILE_BYTES: u64 = 1024 * 1024; // 1 MiB
pub const RESUME_MIN_COMMIT_BYTES: u64 = 256 * 1024; // 256 KiB
pub const RESUME_UPLOAD_ACK_FLUSH_BYTES: u64 = 512 * 1024; // 512 KiB ACK barrier for pipelined SFTP writes
pub const RESUME_CHECKPOINT_INTERVAL_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB
pub const RESUME_FINGERPRINT_WINDOW_BYTES: usize = 64 * 1024; // 64 KiB
pub const RESUME_TTL_SECS: u64 = 7 * 24 * 60 * 60; // 7 days

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpSessionInfo {
    pub sftp_id: String,
    pub host_id: Option<String>,
    pub label: String,
    pub cwd: String,
    pub used_independent_fallback: bool,
    pub fallback_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub permissions: u32,
    pub modified_ts: Option<u64>,
    pub link_target: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferStatus {
    Running,
    Completed,
    Skipped,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SftpConflictPolicy {
    #[default]
    Overwrite,
    Skip,
    Rename,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SftpWriteCaller {
    #[default]
    InteractiveGui,
    BatchTransfer,
    McpTool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SftpWriteEnv {
    Dev,
    Staging,
    #[default]
    Unknown,
    Prod,
}

impl SftpWriteEnv {
    pub fn from_db_str(raw: Option<&str>) -> Self {
        match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("dev") => Self::Dev,
            Some("staging") => Self::Staging,
            Some("prod") => Self::Prod,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Staging => "staging",
            Self::Unknown => "unknown",
            Self::Prod => "prod",
        }
    }
}

impl From<HostEnvironment> for SftpWriteEnv {
    fn from(value: HostEnvironment) -> Self {
        match value {
            HostEnvironment::Dev => Self::Dev,
            HostEnvironment::Staging => Self::Staging,
            HostEnvironment::Unknown => Self::Unknown,
            HostEnvironment::Prod => Self::Prod,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpSafeWriteOptions {
    #[serde(default)]
    pub conflict_policy: SftpConflictPolicy,
    /// Only honored for interactive GUI on `Dev`/`Staging`. Strictly forbidden on `Prod`/`Unknown`/MCP/Batch.
    #[serde(default)]
    pub allow_non_atomic_fallback: bool,
    /// Only honored for interactive GUI on non-`Prod`. Strictly forbidden on `Prod`/MCP.
    #[serde(default)]
    pub allow_ownership_change: bool,
    #[serde(default)]
    pub caller: SftpWriteCaller,
    #[serde(default)]
    pub environment_override: Option<SftpWriteEnv>,
    #[serde(default)]
    pub expected_orig_mtime: Option<u64>,
    #[serde(default)]
    pub expected_orig_size: Option<u64>,
    #[serde(default)]
    pub expected_orig_sha256: Option<String>,
    #[serde(default)]
    pub expect_not_exists: bool,
    #[serde(skip)]
    pub local_backup_data_dir: Option<PathBuf>,
    #[serde(default)]
    pub create_remote_backup: bool,
    #[serde(default)]
    pub max_remote_backups: u8,
    /// Editors and MCP resolve symlinks via `canonicalize` to edit real target; uploads reject symlinks.
    #[serde(default)]
    pub follow_symlink_to_real_target: bool,
    /// Post-replace SHA-256 verification (for files <= 4 MiB).
    #[serde(default)]
    pub verify_after_replace: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpSafeWriteOutcome {
    pub resolved_path: String,
    pub bytes_written: u64,
    pub new_mtime: Option<u64>,
    pub new_size: u64,
    pub new_sha256: Option<String>,
    pub remote_backup_path: Option<String>,
    pub local_backup_path: Option<String>,
    pub used_non_atomic_fallback: bool,
}

/// Checkpoint-1 snapshot captured before interactive approval or rollback verification.
/// Carries resolved symlink path, existence bit, bounded original bytes/SHA-256, and attrs.
#[derive(Debug, Clone)]
pub struct RemoteFileSnapshot {
    pub resolved_path: String,
    pub existed: bool,
    pub bytes: Option<Vec<u8>>,
    pub sha256: Option<String>,
    pub mtime: Option<u64>,
    pub size: u64,
    pub permissions: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    HEXLOWER.encode(&h.finalize())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpConflictCheckItem {
    pub source_path: String,
    pub dest_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpConflictEntry {
    pub source_path: String,
    pub dest_path: String,
    pub name: String,
    pub is_dir: bool,
    pub existing_size: u64,
    pub existing_mtime: Option<u64>,
    pub suggested_rename: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SftpBatchOutcome {
    Completed,
    PartialCompleted,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpTransferFailureItem {
    pub path: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpTransferProgress {
    pub transfer_id: String,
    pub sftp_id: String,
    pub direction: TransferDirection,
    pub local_path: String,
    pub remote_path: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub status: TransferStatus,
    pub error: Option<String>,
    #[serde(default)]
    pub resumed_from_bytes: u64,
    #[serde(default)]
    pub resumable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteEditHandle {
    pub edit_id: String,
    pub sftp_id: String,
    pub remote_path: String,
    #[serde(default)]
    pub resolved_path: String,
    pub local_temp_path: String,
    pub original_mtime: Option<u64>,
    pub original_size: u64,
    #[serde(default)]
    pub original_sha256: Option<String>,
    #[serde(default)]
    pub auto_sync: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "outcome",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum SaveRemoteEditResult {
    Saved,
    Conflict {
        remote_mtime: Option<u64>,
        remote_size: u64,
        original_mtime: Option<u64>,
        original_size: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpBatchTransferResult {
    pub outcome: SftpBatchOutcome,
    pub files_transferred: usize,
    pub dirs_created: usize,
    pub total_bytes: u64,
    pub skipped: usize,
    #[serde(default)]
    pub failed_count: usize,
    #[serde(default)]
    pub cancelled: bool,
    #[serde(default)]
    pub failures: Vec<SftpTransferFailureItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteTextFile {
    pub sftp_id: String,
    pub remote_path: String,
    #[serde(default)]
    pub resolved_path: String,
    pub content: String,
    pub original_mtime: Option<u64>,
    pub original_size: u64,
    #[serde(default)]
    pub original_sha256: Option<String>,
    pub permissions: u32,
    pub size_bytes: usize,
    pub lossy_utf8: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "outcome",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum WriteRemoteTextResult {
    Saved {
        new_mtime: Option<u64>,
        new_size: u64,
        #[serde(default)]
        resolved_path: String,
        #[serde(default)]
        new_sha256: Option<String>,
        #[serde(default)]
        backup_path: Option<String>,
    },
    Conflict {
        remote_mtime: Option<u64>,
        remote_size: u64,
        original_mtime: Option<u64>,
        original_size: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpEditSyncEvent {
    pub edit_id: String,
    pub sftp_id: String,
    pub remote_path: String,
    pub status: String, // "synced" | "conflict" | "error"
    pub message: String,
    pub remote_size: Option<u64>,
    pub original_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SftpProbeOutcome {
    Alive,
    Timeout,
    Dead(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpReconnectResult {
    pub sftp_id: String,
    pub host_id: Option<String>,
    pub cwd: String,
    pub previous_cwd: String,
    pub cwd_fallback: bool,
    pub used_independent_fallback: bool,
}

/// Sanitize a remote filename before joining onto a local directory, blocking `..`, `/`, `\`,
/// and NUL traversal attacks (§6.7 / §7.6).
pub fn sanitize_local_filename(name: &str) -> FlipResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(FlipError::InvalidArgument(format!(
            "unsafe filename rejected: {name:?}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Map SFTP error strings / status codes (1–21) to readable structured `FlipError` (§6.7).
pub fn map_sftp_error(op: &str, err: impl std::fmt::Display) -> FlipError {
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    let friendly = if lower.contains("no such file") || lower.contains("code: 2") {
        format!("SFTP {op}: remote file or directory not found ({raw})")
    } else if lower.contains("permission denied") || lower.contains("code: 3") {
        format!("SFTP {op}: permission denied on remote host ({raw})")
    } else if lower.contains("subsystem") || lower.contains("channel_open_failed") {
        format!("SFTP {op}: SFTP subsystem unavailable on remote server ({raw})")
    } else if lower.contains("no space") || lower.contains("code: 15") {
        format!("SFTP {op}: no space left on remote filesystem ({raw})")
    } else if lower.contains("write protect") || lower.contains("code: 12") {
        format!("SFTP {op}: remote filesystem is read-only ({raw})")
    } else {
        format!("SFTP {op} failed: {raw}")
    };
    FlipError::SshProtocol {
        stage: "sftp".into(),
        message: friendly,
    }
}
