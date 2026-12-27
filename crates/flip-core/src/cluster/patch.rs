//! Unified multi-host SFTP configuration patch engine with split `PreparedPatch` &
//! `RollbackRecord` lifecycles, upfront rollback capacity reservation, lightweight
//! `PendingVerifyRecord` for `SFTP_REPLACE_OUTCOME_UNKNOWN`, and `verifyCommand` fail vs timeout
//! separation (v0.4.0 M5 / Rev.2.1).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio::task::{Id as TaskId, JoinSet};

use crate::cluster::exec::{
    DialSshError, dial_non_interactive_ssh_handle, run_pty_marker_command, run_ssh_exec_command,
};
use crate::cluster::{
    ClusterActor, ClusterExecMode, ClusterHostStatus, ClusterOperationKind, ClusterStrategy,
    ClusterTaskAuthorization, ConnectionIdentitySnapshot, FrozenClusterTarget, FrozenTargetSet,
    TargetPolicyDecision, evaluate_target_execution_policy, sha256_hex_str,
    verify_host_connection_identity_unchanged,
};
use crate::error::{FlipError, FlipResult};
use crate::mcp::{TextPatchHunk, apply_text_patches, build_compact_diff_preview};
use crate::session::{SessionInputActor, SessionManager, SessionState};
use crate::sftp::{
    MAX_SAFE_INTEGRITY_BYTES, RemoteFileSnapshot, SftpConflictPolicy, SftpManager,
    SftpSafeWriteOptions, SftpWriteCaller,
};
use crate::ssh::client::{
    make_non_interactive_prompt_requester, make_non_interactive_tofu_prompt_requester,
};
use crate::ssh::types::SshConnectRequest;
use crate::store::entities::{HostEnvironment, HostProtectionMode};
use crate::store::{PersistedClusterRollbackBatch, Store, new_uuid_v7, now_iso_utc};

/// Short TTL for single-use `PreparedPatch` precheck tokens (5 minutes).
pub const PREPARED_PATCH_TTL: Duration = Duration::from_secs(300);
/// Maximum concurrent unconsumed `PreparedPatch` snapshots retained in memory.
pub const MAX_PREPARED_PATCHES: usize = 8;
/// Maximum total buffered bytes (`original_bytes + patched_bytes`) across all unconsumed `PreparedPatch` snapshots.
pub const MAX_PREPARED_TOTAL_BYTES: usize = 192 * 1024 * 1024;
/// Default run-scoped global memory cap for committed `RollbackRecord` bytes (96 MiB = 24 × 4 MiB).
pub const DEFAULT_ROLLBACK_MAX_BYTES: usize = 96 * 1024 * 1024;
/// Default maximum number of retained rollback batches in memory.
pub const DEFAULT_ROLLBACK_MAX_BATCHES: usize = 32;
/// Default retention TTL for in-memory rollback records (8 hours).
pub const DEFAULT_ROLLBACK_TTL: Duration = Duration::from_secs(8 * 60 * 60);
/// Maximum lightweight `PendingVerifyRecord` entries retained in memory.
pub const MAX_PENDING_VERIFY_RECORDS: usize = 128;

fn sha256_hex_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    HEXLOWER.encode(&h.finalize())
}

fn unix_ms_after(d: Duration) -> u64 {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    now_ms.saturating_add(d.as_millis() as u64)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClusterPatchSpec {
    Hunks { hunks: Vec<TextPatchHunk> },
    FullContent { content: String },
}

impl ClusterPatchSpec {
    pub fn fingerprint(&self) -> String {
        let json = serde_json::to_string(self).unwrap_or_default();
        sha256_hex_str(&json)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RollbackCapacityStatus {
    Sufficient {
        #[serde(rename = "requiredBytes")]
        required_bytes: usize,
        #[serde(rename = "availableBytes")]
        available_bytes: usize,
        #[serde(rename = "maxBytes")]
        max_bytes: usize,
    },
    Insufficient {
        #[serde(rename = "requiredBytes")]
        required_bytes: usize,
        #[serde(rename = "availableBytes")]
        available_bytes: usize,
        #[serde(rename = "maxBytes")]
        max_bytes: usize,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedPatchDiffGroup {
    pub group_index: usize,
    pub hosts: Vec<String>,
    pub diff: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedPatchHostPreview {
    pub host_id: String,
    pub host_label: String,
    pub display_name: String,
    pub environment: HostEnvironment,
    pub protection_mode: HostProtectionMode,
    pub resolved_path: String,
    pub original_size_bytes: usize,
    pub patched_size_bytes: usize,
    pub replacements: usize,
    pub original_sha256: String,
    pub patched_sha256: String,
    pub diff: String,
    pub diff_group_index: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedPatchFailedPrecheck {
    pub host_id: String,
    pub host_label: String,
    pub display_name: String,
    pub stage: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedPatchPreview {
    pub patch_id: String,
    pub owner_window: String,
    pub remote_path: String,
    pub strategy: ClusterStrategy,
    pub fail_fast: bool,
    pub backup: bool,
    pub abort_on_precheck_fail: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_command: Option<String>,
    pub rollback_on_verify_fail: bool,
    pub rollback_on_verify_timeout: bool,
    pub expires_at_ms: u64,
    pub target_set_hash: String,
    pub ready_hosts: Vec<PreparedPatchHostPreview>,
    pub failed_precheck_hosts: Vec<PreparedPatchFailedPrecheck>,
    pub diff_groups: Vec<PreparedPatchDiffGroup>,
    pub total_rollback_bytes: usize,
    pub rollback_capacity: RollbackCapacityStatus,
    pub unified_preview_text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterPatchHostStatus {
    Patched,
    RolledBackSingleHost,
    RollbackAbortedConflict,
    RollbackFailed,
    VerifyFailed,
    VerifyOutcomeUnknown,
    ReplaceOutcomeUnknown,
    ConflictModifiedDuringApproval,
    ConflictModifiedBeforeReplace,
    PostVerifyFailed,
    AtomicReplaceUnsupported,
    OwnershipPreserveFailed,
    BlockedByPolicy,
    SkippedByFailFast,
    IntegrityCheckFailed,
    WriteFailed,
    PrecheckFailed,
}

impl ClusterPatchHostStatus {
    pub fn as_legacy_str(self) -> &'static str {
        match self {
            ClusterPatchHostStatus::Patched => "patched",
            ClusterPatchHostStatus::RolledBackSingleHost => "rolled_back_single_host",
            ClusterPatchHostStatus::RollbackAbortedConflict => "rollback_aborted_conflict",
            ClusterPatchHostStatus::RollbackFailed => "rollback_failed",
            ClusterPatchHostStatus::VerifyFailed => "verify_failed",
            ClusterPatchHostStatus::VerifyOutcomeUnknown => "verify_outcome_unknown",
            ClusterPatchHostStatus::ReplaceOutcomeUnknown => "replace_outcome_unknown",
            ClusterPatchHostStatus::ConflictModifiedDuringApproval => {
                "conflict_modified_during_approval"
            }
            ClusterPatchHostStatus::ConflictModifiedBeforeReplace => {
                "conflict_modified_before_replace"
            }
            ClusterPatchHostStatus::PostVerifyFailed => "post_verify_failed",
            ClusterPatchHostStatus::AtomicReplaceUnsupported => "atomic_replace_unsupported",
            ClusterPatchHostStatus::OwnershipPreserveFailed => "ownership_preserve_failed",
            ClusterPatchHostStatus::BlockedByPolicy => "blocked_by_policy",
            ClusterPatchHostStatus::SkippedByFailFast => "aborted_remaining_hosts",
            ClusterPatchHostStatus::IntegrityCheckFailed => "integrity_check_failed",
            ClusterPatchHostStatus::WriteFailed => "write_failed",
            ClusterPatchHostStatus::PrecheckFailed => "precheck_failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterPatchHostOutcome {
    pub host_id: String,
    pub host_label: String,
    pub sftp_id: String,
    pub resolved_path: String,
    pub ok: bool,
    pub status: ClusterPatchHostStatus,
    pub replacements: usize,
    pub bytes_written: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_output: Option<String>,
    pub rolled_back: bool,
    pub rollback_aborted_conflict: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_verify_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterPatchExecutionReport {
    pub task_id: String,
    pub patch_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_id: Option<String>,
    pub owner_window: String,
    pub remote_path: String,
    pub strategy: ClusterStrategy,
    pub rollout_status: String,
    pub backup: bool,
    pub abort_on_precheck_fail: bool,
    pub distinct_diff_groups: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_command: Option<String>,
    pub rollback_on_verify_fail: bool,
    pub rollback_on_verify_timeout: bool,
    pub aborted_by_fail_fast: bool,
    pub rollback_reserved: bool,
    pub total_targets: usize,
    pub precheck_failed: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub skipped: usize,
    pub rolled_back_count: usize,
    pub rollback_aborted_conflict_count: usize,
    pub rollback_failed_count: usize,
    pub unknown_replace_count: usize,
    pub unknown_verify_count: usize,
    pub results: Vec<ClusterPatchHostOutcome>,
    pub skipped_hosts: Vec<ClusterPatchHostOutcome>,
    pub failed_precheck_hosts: Vec<PreparedPatchFailedPrecheck>,
    pub pending_verify_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackHostSummary {
    pub host_id: String,
    pub host_label: String,
    pub environment: HostEnvironment,
    pub resolved_path: String,
    pub original_sha256: String,
    pub written_sha256: String,
    pub original_size_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    #[serde(default)]
    pub has_in_memory_bytes: bool,
    pub rolled_back: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RollbackInitiator {
    HumanGui {
        #[serde(rename = "ownerWindow")]
        owner_window: String,
    },
    Mcp {
        #[serde(rename = "clientId")]
        client_id: String,
        #[serde(rename = "clientName")]
        client_name: String,
    },
}

impl RollbackInitiator {
    fn from_actor(actor: &ClusterActor) -> Self {
        match actor {
            ClusterActor::HumanGui { owner_window } => Self::HumanGui {
                owner_window: owner_window.clone(),
            },
            ClusterActor::McpClient {
                client_id,
                client_name,
            } => Self::Mcp {
                client_id: client_id.clone(),
                client_name: client_name.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackBatchSummary {
    pub rollback_id: String,
    pub task_id: String,
    pub owner_window: String,
    pub initiated_by: RollbackInitiator,
    pub created_at: String,
    pub expires_at_ms: u64,
    pub remote_path: String,
    pub total_bytes: usize,
    pub host_count: usize,
    pub remaining_rollbackable_count: usize,
    #[serde(default)]
    pub has_in_memory_bytes: bool,
    #[serde(default)]
    pub persisted: bool,
    pub hosts: Vec<RollbackHostSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteBackupFileInfo {
    pub host_id: String,
    pub host_label: String,
    pub target_path: String,
    pub backup_path: String,
    pub file_name: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime: Option<u64>,
    pub permissions: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteBackupRestoreRequest {
    pub host_id: String,
    pub target_path: String,
    pub backup_path: String,
    #[serde(default)]
    pub expected_backup_sha256: Option<String>,
    #[serde(default)]
    pub accept_new_host_keys: bool,
    #[serde(default)]
    pub confirmed_protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteBackupRestoreResult {
    pub host_id: String,
    pub host_label: String,
    pub target_path: String,
    pub resolved_path: String,
    pub backup_path: String,
    pub restored_sha256: String,
    pub bytes_written: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_restore_backup_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManualRollbackHostStatus {
    RolledBack,
    AlreadyRolledBack,
    RollbackAbortedConflict,
    BlockedByPolicy,
    RollbackFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualRollbackHostOutcome {
    pub host_id: String,
    pub host_label: String,
    pub resolved_path: String,
    pub ok: bool,
    pub status: ManualRollbackHostStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualRollbackReport {
    pub rollback_id: String,
    pub remote_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiated_by: Option<RollbackInitiator>,
    pub succeeded: usize,
    pub conflicted: usize,
    pub blocked: usize,
    pub failed: usize,
    pub results: Vec<ManualRollbackHostOutcome>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PendingVerifyOutcome {
    VerifiedWritten {
        #[serde(rename = "observedSha256")]
        observed_sha256: String,
        #[serde(rename = "checkedAt")]
        checked_at: String,
    },
    VerifiedUnchanged {
        #[serde(rename = "observedSha256")]
        observed_sha256: String,
        #[serde(rename = "checkedAt")]
        checked_at: String,
    },
    DivergedExternal {
        #[serde(rename = "observedSha256")]
        observed_sha256: String,
        #[serde(rename = "checkedAt")]
        checked_at: String,
    },
    ReadFailed {
        error: String,
        #[serde(rename = "checkedAt")]
        checked_at: String,
    },
}

/// Lightweight verification record created when `SFTP_REPLACE_OUTCOME_UNKNOWN` occurs (Rev.2.1).
/// Stores ONLY metadata and SHA-256 digests (NO raw file bytes).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingVerifyRecord {
    pub verify_id: String,
    pub task_id: String,
    pub owner_window: String,
    pub created_at: String,
    pub host_id: String,
    pub host_label: String,
    pub environment: HostEnvironment,
    pub connection_identity: ConnectionIdentitySnapshot,
    pub resolved_path: String,
    pub original_sha256: String,
    pub written_sha256: String,
    pub error_detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_check: Option<PendingVerifyOutcome>,
}

#[derive(Debug, Clone)]
pub struct PrepareClusterPatchRequest {
    pub owner_window: String,
    pub actor: ClusterActor,
    pub remote_path: String,
    pub patch_spec: ClusterPatchSpec,
    pub strategy: ClusterStrategy,
    pub fail_fast: bool,
    pub backup: bool,
    pub abort_on_precheck_fail: bool,
    pub verify_command: Option<String>,
    pub verify_exec_mode: ClusterExecMode,
    pub verify_timeout_secs: u64,
    pub rollback_on_verify_fail: bool,
    pub rollback_on_verify_timeout: bool,
    /// Optional host_id -> display_name override (e.g. `groupPath/hostLabel`).
    pub display_names: HashMap<String, String>,
    /// Keep freshly created SFTP channels open until execute (used for single-RPC MCP flow;
    /// GUI two-step flow sets `false` so abandoned dialogs never hold open SFTP channels).
    pub keep_new_sftp_open: bool,
    /// GUI-only opt-in Trust-On-First-Use (TOFU) for brand-new unseen host keys (`NotFound` only;
    /// `Changed` and `@revoked` remain strictly denied, and MCP actors NEVER honor this flag).
    pub accept_new_host_keys: bool,
}

#[derive(Debug, Clone)]
pub struct ExecutePreparedPatchRequest {
    pub patch_id: String,
    pub owner_window: String,
    pub actor: ClusterActor,
    /// Optional parameter consistency check (when caller re-passes expected `remote_path` / `strategy`).
    pub expected_remote_path: Option<String>,
    pub expected_target_set_hash: Option<String>,
    pub allow_without_full_rollback: bool,
    pub task_auth: Option<ClusterTaskAuthorization>,
    pub total_deadline: Option<Instant>,
}

#[derive(Clone)]
struct StoredPreparedHost {
    target: FrozenClusterTarget,
    display_name: String,
    sftp_id: Option<String>,
    created_new_sftp: bool,
    snapshot: RemoteFileSnapshot,
    original_bytes: Vec<u8>,
    patched_bytes: Vec<u8>,
    original_sha256: String,
    patched_sha256: String,
    replacements: usize,
    diff: String,
    diff_group_index: usize,
}

struct StoredPreparedPatch {
    patch_id: String,
    owner_window: String,
    actor: ClusterActor,
    expires_at: Instant,
    frozen_set: Arc<FrozenTargetSet>,
    remote_path: String,
    strategy: ClusterStrategy,
    fail_fast: bool,
    backup: bool,
    abort_on_precheck_fail: bool,
    verify_command: Option<String>,
    verify_exec_mode: ClusterExecMode,
    verify_timeout_secs: u64,
    rollback_on_verify_fail: bool,
    rollback_on_verify_timeout: bool,
    accept_new_host_keys: bool,
    distinct_diff_groups: usize,
    ready_hosts: Vec<StoredPreparedHost>,
    failed_precheck_hosts: Vec<PreparedPatchFailedPrecheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedRollbackHostMeta {
    host_id: String,
    host_label: String,
    environment: HostEnvironment,
    connection_identity: ConnectionIdentitySnapshot,
    resolved_path: String,
    original_sha256: String,
    written_sha256: String,
    written_size: u64,
    written_mtime: Option<u64>,
    original_size_bytes: usize,
    backup_path: Option<String>,
    rolled_back: bool,
    rolled_back_at: Option<String>,
}

struct RollbackHostEntry {
    host_id: String,
    host_label: String,
    environment: HostEnvironment,
    connection_identity: ConnectionIdentitySnapshot,
    resolved_path: String,
    original_sha256: String,
    written_sha256: String,
    written_size: u64,
    written_mtime: Option<u64>,
    original_size_bytes: usize,
    backup_path: Option<String>,
    original_bytes: Vec<u8>,
    has_in_memory_bytes: bool,
    rolled_back: bool,
    rolled_back_at: Option<String>,
}

impl RollbackHostEntry {
    fn to_persisted_meta(&self) -> PersistedRollbackHostMeta {
        PersistedRollbackHostMeta {
            host_id: self.host_id.clone(),
            host_label: self.host_label.clone(),
            environment: self.environment,
            connection_identity: self.connection_identity.clone(),
            resolved_path: self.resolved_path.clone(),
            original_sha256: self.original_sha256.clone(),
            written_sha256: self.written_sha256.clone(),
            written_size: self.written_size,
            written_mtime: self.written_mtime,
            original_size_bytes: self.original_size_bytes,
            backup_path: self.backup_path.clone(),
            rolled_back: self.rolled_back,
            rolled_back_at: self.rolled_back_at.clone(),
        }
    }

    fn from_persisted_meta(meta: PersistedRollbackHostMeta) -> Self {
        Self {
            host_id: meta.host_id,
            host_label: meta.host_label,
            environment: meta.environment,
            connection_identity: meta.connection_identity,
            resolved_path: meta.resolved_path,
            original_sha256: meta.original_sha256,
            written_sha256: meta.written_sha256,
            written_size: meta.written_size,
            written_mtime: meta.written_mtime,
            original_size_bytes: meta.original_size_bytes,
            backup_path: meta.backup_path,
            original_bytes: Vec::new(),
            has_in_memory_bytes: false,
            rolled_back: meta.rolled_back,
            rolled_back_at: meta.rolled_back_at,
        }
    }

    fn is_rollbackable(&self) -> bool {
        !self.rolled_back && (self.has_in_memory_bytes || self.backup_path.is_some())
    }
}

struct RollbackBatchRecord {
    rollback_id: String,
    task_id: String,
    owner_window: String,
    initiated_by: RollbackInitiator,
    created_at_iso: String,
    expires_at: Instant,
    expires_at_ms: u64,
    remote_path: String,
    total_bytes: usize,
    in_memory_bytes: usize,
    persisted: bool,
    hosts: Vec<RollbackHostEntry>,
}

impl RollbackBatchRecord {
    fn to_summary(&self) -> RollbackBatchSummary {
        let hosts: Vec<RollbackHostSummary> = self
            .hosts
            .iter()
            .map(|h| RollbackHostSummary {
                host_id: h.host_id.clone(),
                host_label: h.host_label.clone(),
                environment: h.environment,
                resolved_path: h.resolved_path.clone(),
                original_sha256: h.original_sha256.clone(),
                written_sha256: h.written_sha256.clone(),
                original_size_bytes: h.original_size_bytes,
                backup_path: h.backup_path.clone(),
                has_in_memory_bytes: h.has_in_memory_bytes,
                rolled_back: h.rolled_back,
                rolled_back_at: h.rolled_back_at.clone(),
            })
            .collect();
        let remaining = self.hosts.iter().filter(|h| h.is_rollbackable()).count();
        let has_in_memory_bytes = self.hosts.iter().any(|h| h.has_in_memory_bytes);
        RollbackBatchSummary {
            rollback_id: self.rollback_id.clone(),
            task_id: self.task_id.clone(),
            owner_window: self.owner_window.clone(),
            initiated_by: self.initiated_by.clone(),
            created_at: self.created_at_iso.clone(),
            expires_at_ms: self.expires_at_ms,
            remote_path: self.remote_path.clone(),
            total_bytes: self.total_bytes,
            host_count: hosts.len(),
            remaining_rollbackable_count: remaining,
            has_in_memory_bytes,
            persisted: self.persisted,
            hosts,
        }
    }

    fn serialize_hosts_json(&self) -> String {
        let metas: Vec<PersistedRollbackHostMeta> = self
            .hosts
            .iter()
            .map(RollbackHostEntry::to_persisted_meta)
            .collect();
        serde_json::to_string(&metas).unwrap_or_else(|_| "[]".into())
    }

    fn to_persisted_row(&self) -> PersistedClusterRollbackBatch {
        PersistedClusterRollbackBatch {
            rollback_id: self.rollback_id.clone(),
            task_id: self.task_id.clone(),
            owner_window: self.owner_window.clone(),
            initiated_by_json: serde_json::to_string(&self.initiated_by)
                .unwrap_or_else(|_| "{}".into()),
            created_at: self.created_at_iso.clone(),
            expires_at_ms: self.expires_at_ms,
            remote_path: self.remote_path.clone(),
            total_bytes: self.total_bytes,
            hosts_json: self.serialize_hosts_json(),
        }
    }
}

struct RollbackStoreInner {
    batches: VecDeque<RollbackBatchRecord>,
    used_bytes: usize,
    reserved_bytes: usize,
}

pub struct ClusterPatchManager {
    prepared_ttl: Duration,
    rollback_max_bytes: usize,
    rollback_max_batches: usize,
    rollback_ttl: Duration,
    store: Mutex<Option<Arc<Store>>>,
    prepared: Mutex<HashMap<String, StoredPreparedPatch>>,
    rollbacks: Arc<Mutex<RollbackStoreInner>>,
    pending_verifies: Mutex<VecDeque<PendingVerifyRecord>>,
}

impl Default for ClusterPatchManager {
    fn default() -> Self {
        Self::new(
            PREPARED_PATCH_TTL,
            DEFAULT_ROLLBACK_MAX_BYTES,
            DEFAULT_ROLLBACK_MAX_BATCHES,
            DEFAULT_ROLLBACK_TTL,
        )
    }
}

struct CapacityReservationGuard {
    rollbacks: Arc<Mutex<RollbackStoreInner>>,
    bytes: usize,
}

impl CapacityReservationGuard {
    fn consume(mut self) -> usize {
        let b = self.bytes;
        self.bytes = 0;
        b
    }
}

impl Drop for CapacityReservationGuard {
    fn drop(&mut self) {
        if self.bytes > 0 {
            let mut inner = self.rollbacks.lock().unwrap();
            inner.reserved_bytes = inner.reserved_bytes.saturating_sub(self.bytes);
            self.bytes = 0;
        }
    }
}

impl ClusterPatchManager {
    pub fn new(
        prepared_ttl: Duration,
        rollback_max_bytes: usize,
        rollback_max_batches: usize,
        rollback_ttl: Duration,
    ) -> Self {
        Self {
            prepared_ttl,
            rollback_max_bytes: rollback_max_bytes.max(1024),
            rollback_max_batches: rollback_max_batches.max(1),
            rollback_ttl,
            store: Mutex::new(None),
            prepared: Mutex::new(HashMap::new()),
            rollbacks: Arc::new(Mutex::new(RollbackStoreInner {
                batches: VecDeque::new(),
                used_bytes: 0,
                reserved_bytes: 0,
            })),
            pending_verifies: Mutex::new(VecDeque::new()),
        }
    }

    /// Attach SQLite store and hydrate persisted metadata-only rollback index entries
    /// (recoverable after restart via their remote `.flip-bak.*` files).
    pub fn attach_store(&self, store: Arc<Store>) {
        *self.store.lock().unwrap() = Some(Arc::clone(&store));
        let Ok(rows) = store.list_cluster_rollback_batches(128) else {
            return;
        };
        let mut inner = self.rollbacks.lock().unwrap();
        let existing_ids: HashSet<String> = inner
            .batches
            .iter()
            .map(|b| b.rollback_id.clone())
            .collect();
        for row in rows {
            if existing_ids.contains(&row.rollback_id) {
                continue;
            }
            let Ok(initiated_by) =
                serde_json::from_str::<RollbackInitiator>(&row.initiated_by_json)
            else {
                continue;
            };
            let Ok(metas) = serde_json::from_str::<Vec<PersistedRollbackHostMeta>>(&row.hosts_json)
            else {
                continue;
            };
            let hosts: Vec<RollbackHostEntry> = metas
                .into_iter()
                .map(RollbackHostEntry::from_persisted_meta)
                .collect();
            if hosts.is_empty() {
                continue;
            }
            inner.batches.push_back(RollbackBatchRecord {
                rollback_id: row.rollback_id,
                task_id: row.task_id,
                owner_window: row.owner_window,
                initiated_by,
                created_at_iso: row.created_at,
                // Hydrated batches keep 0 bytes in RAM and remain available for remote `.flip-bak.*` recovery.
                expires_at: Instant::now() + self.rollback_ttl,
                expires_at_ms: row.expires_at_ms,
                remote_path: row.remote_path,
                total_bytes: row.total_bytes,
                in_memory_bytes: 0,
                persisted: true,
                hosts,
            });
        }
    }

    fn purge_expired_prepared(&self, sftp: Option<&SftpManager>) {
        let now = Instant::now();
        let expired: Vec<StoredPreparedPatch> = {
            let mut map = self.prepared.lock().unwrap();
            let expired_ids: Vec<String> = map
                .iter()
                .filter(|(_, p)| now >= p.expires_at)
                .map(|(k, _)| k.clone())
                .collect();
            expired_ids
                .into_iter()
                .filter_map(|id| map.remove(&id))
                .collect()
        };
        if let Some(sftp_mgr) = sftp {
            for patch in expired {
                for h in patch.ready_hosts {
                    if h.created_new_sftp
                        && let Some(sid) = h.sftp_id
                    {
                        let _ = sftp_mgr.close_sftp_session(&sid);
                    }
                }
            }
        }
    }

    fn purge_expired_rollbacks(inner: &mut RollbackStoreInner) {
        let now = Instant::now();
        let mut kept = VecDeque::with_capacity(inner.batches.len());
        while let Some(mut batch) = inner.batches.pop_front() {
            if now >= batch.expires_at {
                // Always reclaim in-memory file bytes on TTL expiry.
                if batch.in_memory_bytes > 0 {
                    inner.used_bytes = inner.used_bytes.saturating_sub(batch.in_memory_bytes);
                    batch.in_memory_bytes = 0;
                    for h in &mut batch.hosts {
                        h.original_bytes.clear();
                        h.original_bytes.shrink_to_fit();
                        h.has_in_memory_bytes = false;
                    }
                }
                // Persisted batches with remote `.flip-bak.*` backups remain indexed at 0 file RAM.
                if batch.persisted && batch.hosts.iter().any(|h| h.backup_path.is_some()) {
                    kept.push_back(batch);
                }
            } else {
                kept.push_back(batch);
            }
        }
        inner.batches = kept;
    }

    pub fn check_rollback_capacity(&self, required_bytes: usize) -> RollbackCapacityStatus {
        let mut inner = self.rollbacks.lock().unwrap();
        Self::purge_expired_rollbacks(&mut inner);
        // Available includes currently free bytes PLUS evictable committed bytes (never evicting active reservations).
        let available_after_evict = self.rollback_max_bytes.saturating_sub(inner.reserved_bytes);
        if required_bytes <= available_after_evict {
            RollbackCapacityStatus::Sufficient {
                required_bytes,
                available_bytes: available_after_evict,
                max_bytes: self.rollback_max_bytes,
            }
        } else {
            RollbackCapacityStatus::Insufficient {
                required_bytes,
                available_bytes: available_after_evict,
                max_bytes: self.rollback_max_bytes,
                message: format!(
                    "Batch original bytes ({required_bytes} B) exceed available rollback store capacity ({available_after_evict} B / max {} B).",
                    self.rollback_max_bytes
                ),
            }
        }
    }

    fn try_reserve_rollback_capacity(
        &self,
        required_bytes: usize,
    ) -> FlipResult<CapacityReservationGuard> {
        let mut inner = self.rollbacks.lock().unwrap();
        Self::purge_expired_rollbacks(&mut inner);
        if required_bytes > self.rollback_max_bytes.saturating_sub(inner.reserved_bytes) {
            return Err(FlipError::PolicyDenied {
                code: "ROLLBACK_CAPACITY_EXCEEDED".into(),
                stage: "patch_rollback_reserve".into(),
                message: format!(
                    "Cannot reserve {required_bytes} B in rollback store (max {} B, currently reserved {} B). Reduce batch size or explicitly acknowledge partial/no rollback.",
                    self.rollback_max_bytes, inner.reserved_bytes
                ),
            });
        }
        while inner
            .used_bytes
            .saturating_add(inner.reserved_bytes)
            .saturating_add(required_bytes)
            > self.rollback_max_bytes
            || inner
                .batches
                .iter()
                .filter(|b| b.in_memory_bytes > 0)
                .count()
                >= self.rollback_max_batches
        {
            if let Some(pos) = inner.batches.iter().position(|b| b.in_memory_bytes > 0) {
                let reclaimed = inner.batches[pos].in_memory_bytes;
                inner.used_bytes = inner.used_bytes.saturating_sub(reclaimed);
                let drop_batch = {
                    let batch = &mut inner.batches[pos];
                    batch.in_memory_bytes = 0;
                    for h in &mut batch.hosts {
                        h.original_bytes.clear();
                        h.original_bytes.shrink_to_fit();
                        h.has_in_memory_bytes = false;
                    }
                    !batch.persisted || !batch.hosts.iter().any(|h| h.backup_path.is_some())
                };
                if drop_batch {
                    inner.batches.remove(pos);
                }
            } else {
                break;
            }
        }
        inner.reserved_bytes = inner.reserved_bytes.saturating_add(required_bytes);
        Ok(CapacityReservationGuard {
            rollbacks: Arc::clone(&self.rollbacks),
            bytes: required_bytes,
        })
    }

    fn commit_rollback_batch(
        &self,
        reservation: Option<CapacityReservationGuard>,
        task_id: String,
        owner_window: String,
        initiated_by: RollbackInitiator,
        remote_path: String,
        entries: Vec<RollbackHostEntry>,
    ) -> Option<String> {
        let reserved_bytes = reservation
            .map(CapacityReservationGuard::consume)
            .unwrap_or(0);
        if entries.is_empty() {
            if reserved_bytes > 0 {
                let mut inner = self.rollbacks.lock().unwrap();
                inner.reserved_bytes = inner.reserved_bytes.saturating_sub(reserved_bytes);
            }
            return None;
        }
        let actual_bytes: usize = entries.iter().map(|e| e.original_bytes.len()).sum();
        let store_opt = self.store.lock().unwrap().clone();
        let rollback_id = {
            let mut inner = self.rollbacks.lock().unwrap();
            inner.reserved_bytes = inner.reserved_bytes.saturating_sub(reserved_bytes);
            Self::purge_expired_rollbacks(&mut inner);
            let can_keep_in_memory =
                actual_bytes <= self.rollback_max_bytes.saturating_sub(inner.reserved_bytes);
            if !can_keep_in_memory && store_opt.is_none() {
                return None;
            }
            let mut final_entries = entries;
            let in_memory_bytes = if can_keep_in_memory {
                while inner
                    .used_bytes
                    .saturating_add(inner.reserved_bytes)
                    .saturating_add(actual_bytes)
                    > self.rollback_max_bytes
                    || inner
                        .batches
                        .iter()
                        .filter(|b| b.in_memory_bytes > 0)
                        .count()
                        >= self.rollback_max_batches
                {
                    if let Some(pos) = inner.batches.iter().position(|b| b.in_memory_bytes > 0) {
                        let reclaimed = inner.batches[pos].in_memory_bytes;
                        inner.used_bytes = inner.used_bytes.saturating_sub(reclaimed);
                        let drop_old = {
                            let old = &mut inner.batches[pos];
                            old.in_memory_bytes = 0;
                            for h in &mut old.hosts {
                                h.original_bytes.clear();
                                h.original_bytes.shrink_to_fit();
                                h.has_in_memory_bytes = false;
                            }
                            !old.persisted || !old.hosts.iter().any(|h| h.backup_path.is_some())
                        };
                        if drop_old {
                            inner.batches.remove(pos);
                        }
                    } else {
                        break;
                    }
                }
                actual_bytes
            } else {
                // Exceeds RAM rollback budget, but persisted index still records metadata + `.flip-bak.*` pointers.
                for h in &mut final_entries {
                    h.original_bytes.clear();
                    h.original_bytes.shrink_to_fit();
                    h.has_in_memory_bytes = false;
                }
                0
            };
            let rollback_id = new_uuid_v7();
            let mut rec = RollbackBatchRecord {
                rollback_id: rollback_id.clone(),
                task_id,
                owner_window,
                initiated_by,
                created_at_iso: now_iso_utc(),
                expires_at: Instant::now() + self.rollback_ttl,
                expires_at_ms: unix_ms_after(self.rollback_ttl),
                remote_path,
                total_bytes: actual_bytes,
                in_memory_bytes,
                persisted: false,
                hosts: final_entries,
            };
            if let Some(st) = store_opt {
                match st.upsert_cluster_rollback_batch(&rec.to_persisted_row()) {
                    Ok(()) => rec.persisted = true,
                    Err(err) => tracing::warn!("Rollback metadata is memory-only: {err}"),
                }
            }
            inner.used_bytes = inner.used_bytes.saturating_add(in_memory_bytes);
            inner.batches.push_back(rec);
            rollback_id
        };
        Some(rollback_id)
    }

    /// Retry only local metadata. Never re-apply the remote patch or rollback.
    pub fn persist_rollback_index(&self, owner: &str, rollback_id: &str) -> FlipResult<()> {
        let store = self
            .store
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| FlipError::Storage("No rollback store".into()))?;
        let mut inner = self.rollbacks.lock().unwrap();
        Self::purge_expired_rollbacks(&mut inner);
        let batch = inner
            .batches
            .iter_mut()
            .find(|b| b.owner_window == owner && b.rollback_id == rollback_id)
            .ok_or_else(|| FlipError::NotFound("Rollback record not found".into()))?;
        let result = store.upsert_cluster_rollback_batch(&batch.to_persisted_row());
        batch.persisted = result.is_ok();
        result
    }

    fn push_pending_verify(&self, rec: PendingVerifyRecord) -> String {
        let id = rec.verify_id.clone();
        let mut q = self.pending_verifies.lock().unwrap();
        while q.len() >= MAX_PENDING_VERIFY_RECORDS {
            q.pop_front();
        }
        q.push_back(rec);
        id
    }

    pub fn list_rollbacks_for_window(&self, owner_window: &str) -> Vec<RollbackBatchSummary> {
        let mut inner = self.rollbacks.lock().unwrap();
        Self::purge_expired_rollbacks(&mut inner);
        inner
            .batches
            .iter()
            .rev()
            .filter(|b| b.owner_window == owner_window)
            .map(RollbackBatchRecord::to_summary)
            .collect()
    }

    pub fn get_rollback_remote_path(
        &self,
        owner_window: &str,
        rollback_id: &str,
    ) -> Option<String> {
        let mut inner = self.rollbacks.lock().unwrap();
        Self::purge_expired_rollbacks(&mut inner);
        inner
            .batches
            .iter()
            .find(|b| b.rollback_id == rollback_id && b.owner_window == owner_window)
            .map(|b| b.remote_path.clone())
    }

    pub fn list_pending_verifies_for_window(&self, owner_window: &str) -> Vec<PendingVerifyRecord> {
        let q = self.pending_verifies.lock().unwrap();
        q.iter()
            .rev()
            .filter(|r| r.owner_window == owner_window)
            .cloned()
            .collect()
    }

    /// GUI-only listing of active run-scoped MCP rollback batches (strictly `initiated_by == Mcp`,
    /// never exposes another GUI window's rollbacks; v0.5.0 P1-6).
    pub fn list_mcp_rollbacks(&self) -> Vec<RollbackBatchSummary> {
        let mut inner = self.rollbacks.lock().unwrap();
        Self::purge_expired_rollbacks(&mut inner);
        inner
            .batches
            .iter()
            .rev()
            .filter(|b| matches!(b.initiated_by, RollbackInitiator::Mcp { .. }))
            .map(RollbackBatchRecord::to_summary)
            .collect()
    }

    pub fn get_mcp_rollback_summary(&self, rollback_id: &str) -> Option<RollbackBatchSummary> {
        let mut inner = self.rollbacks.lock().unwrap();
        Self::purge_expired_rollbacks(&mut inner);
        inner
            .batches
            .iter()
            .find(|b| {
                b.rollback_id == rollback_id
                    && matches!(b.initiated_by, RollbackInitiator::Mcp { .. })
            })
            .map(RollbackBatchRecord::to_summary)
    }

    /// GUI-only listing of active `PendingVerifyRecord` entries created by MCP patch executions.
    pub fn list_mcp_pending_verifies(&self) -> Vec<PendingVerifyRecord> {
        let q = self.pending_verifies.lock().unwrap();
        q.iter()
            .rev()
            .filter(|r| r.owner_window.starts_with("mcp:"))
            .cloned()
            .collect()
    }

    pub fn discard_prepared_patch(
        &self,
        owner_window: &str,
        patch_id: &str,
        sftp: &SftpManager,
    ) -> bool {
        let removed = {
            let mut map = self.prepared.lock().unwrap();
            if map
                .get(patch_id)
                .is_some_and(|p| p.owner_window == owner_window)
            {
                map.remove(patch_id)
            } else {
                None
            }
        };
        if let Some(patch) = removed {
            for h in patch.ready_hosts {
                if h.created_new_sftp
                    && let Some(sid) = h.sftp_id
                {
                    let _ = sftp.close_sftp_session(&sid);
                }
            }
            true
        } else {
            false
        }
    }

    /// Stage 1: Concurrently inspect target files across `frozen_set`, validate patch hunks/content,
    /// build unified multi-variant Diff preview, compute rollback capacity disclosure, and store a
    /// short-TTL single-use `PreparedPatch`.
    pub async fn prepare_cluster_patch(
        &self,
        store: Arc<Store>,
        sessions: Arc<SessionManager>,
        sftp: Arc<SftpManager>,
        frozen_set: Arc<FrozenTargetSet>,
        req: PrepareClusterPatchRequest,
    ) -> FlipResult<PreparedPatchPreview> {
        self.purge_expired_prepared(Some(&sftp));

        let remote_path = req.remote_path.trim().to_string();
        if remote_path.is_empty() {
            return Err(FlipError::InvalidArgument(
                "remotePath cannot be empty".into(),
            ));
        }
        if frozen_set.targets.is_empty() {
            return Err(FlipError::InvalidArgument(
                "no target hosts provided for cluster patch".into(),
            ));
        }
        if let ClusterPatchSpec::Hunks { ref hunks } = req.patch_spec
            && hunks.is_empty()
        {
            return Err(FlipError::InvalidArgument("edits cannot be empty".into()));
        }

        let allow_tofu =
            req.accept_new_host_keys && matches!(req.actor, ClusterActor::HumanGui { .. });

        let mut join_set = JoinSet::new();
        let mut spawned_targets: HashMap<TaskId, FrozenClusterTarget> =
            HashMap::with_capacity(frozen_set.targets.len());

        for target in &frozen_set.targets {
            let store_c = Arc::clone(&store);
            let sessions_c = Arc::clone(&sessions);
            let sftp_c = Arc::clone(&sftp);
            let target_c = target.clone();
            let remote_path_c = remote_path.clone();
            let spec_c = req.patch_spec.clone();
            let keep_open = req.keep_new_sftp_open;
            let disp = req
                .display_names
                .get(target.host_id.as_deref().unwrap_or(""))
                .cloned()
                .unwrap_or_else(|| target.host_label.clone());

            let abort_h = join_set.spawn(async move {
                let res = precheck_single_host(
                    store_c,
                    sessions_c,
                    sftp_c,
                    target_c.clone(),
                    disp.clone(),
                    &remote_path_c,
                    &spec_c,
                    keep_open,
                    allow_tofu,
                )
                .await;
                (target_c, disp, res)
            });
            spawned_targets.insert(abort_h.id(), target.clone());
        }

        let mut rows: Vec<(
            usize,
            FrozenClusterTarget,
            String,
            Result<StoredPreparedHost, String>,
        )> = Vec::with_capacity(frozen_set.targets.len());
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((t, disp, res)) => rows.push((t.index, t, disp, res)),
                Err(join_err) => {
                    if let Some(t) = spawned_targets.remove(&join_err.id()) {
                        let disp = req
                            .display_names
                            .get(t.host_id.as_deref().unwrap_or(""))
                            .cloned()
                            .unwrap_or_else(|| t.host_label.clone());
                        rows.push((
                            t.index,
                            t,
                            disp,
                            Err(format!("precheck task terminated abnormally: {join_err}")),
                        ));
                    }
                }
            }
        }
        rows.sort_by_key(|(idx, _, _, _)| *idx);

        let mut ready_hosts: Vec<StoredPreparedHost> = Vec::new();
        let mut failed_precheck_hosts: Vec<PreparedPatchFailedPrecheck> = Vec::new();
        for (_, t, disp, res) in rows {
            match res {
                Ok(prep) => ready_hosts.push(prep),
                Err(err) => failed_precheck_hosts.push(PreparedPatchFailedPrecheck {
                    host_id: t.host_id.unwrap_or_default(),
                    host_label: t.host_label,
                    display_name: disp,
                    stage: "precheck".into(),
                    error: err,
                }),
            }
        }

        if ready_hosts.is_empty()
            || (req.abort_on_precheck_fail && !failed_precheck_hosts.is_empty())
        {
            for h in &ready_hosts {
                if h.created_new_sftp
                    && let Some(ref sid) = h.sftp_id
                {
                    let _ = sftp.close_sftp_session(sid);
                }
            }
            let code = if ready_hosts.is_empty() {
                "PATCH_FAILED"
            } else {
                "PRECHECK_FAILED"
            };
            return Err(FlipError::PolicyDenied {
                code: code.into(),
                stage: "precheck".into(),
                message: format!(
                    "cluster patch aborted at pre-check for '{remote_path}' ({} failed, {} ready; set abortOnPrecheckFail=false to continue on subset): {}",
                    failed_precheck_hosts.len(),
                    ready_hosts.len(),
                    serde_json::to_string(&failed_precheck_hosts).unwrap_or_default()
                ),
            });
        }

        // Group ALL distinct diffs across hosts so zero variant is hidden in confirmation UI
        let mut diff_groups: Vec<PreparedPatchDiffGroup> = Vec::new();
        for host in &mut ready_hosts {
            if let Some(pos) = diff_groups.iter().position(|g| g.diff == host.diff) {
                diff_groups[pos].hosts.push(host.display_name.clone());
                host.diff_group_index = pos;
            } else {
                let pos = diff_groups.len();
                diff_groups.push(PreparedPatchDiffGroup {
                    group_index: pos,
                    hosts: vec![host.display_name.clone()],
                    diff: host.diff.clone(),
                });
                host.diff_group_index = pos;
            }
        }

        let total_rollback_bytes: usize = ready_hosts.iter().map(|h| h.original_bytes.len()).sum();
        let rollback_capacity = self.check_rollback_capacity(total_rollback_bytes);

        let unified_preview_text = build_unified_patch_preview_text(
            &remote_path,
            req.strategy,
            req.fail_fast,
            req.backup,
            req.verify_command.as_deref(),
            req.rollback_on_verify_fail,
            req.rollback_on_verify_timeout,
            &ready_hosts,
            &failed_precheck_hosts,
            &diff_groups,
        );

        let patch_id = new_uuid_v7();
        let expires_at = Instant::now() + self.prepared_ttl;
        let expires_at_ms = unix_ms_after(self.prepared_ttl);

        let ready_previews: Vec<PreparedPatchHostPreview> = ready_hosts
            .iter()
            .map(|h| PreparedPatchHostPreview {
                host_id: h.target.host_id.clone().unwrap_or_default(),
                host_label: h.target.host_label.clone(),
                display_name: h.display_name.clone(),
                environment: h.target.environment,
                protection_mode: h.target.protection_mode,
                resolved_path: h.snapshot.resolved_path.clone(),
                original_size_bytes: h.original_bytes.len(),
                patched_size_bytes: h.patched_bytes.len(),
                replacements: h.replacements,
                original_sha256: h.original_sha256.clone(),
                patched_sha256: h.patched_sha256.clone(),
                diff: h.diff.clone(),
                diff_group_index: h.diff_group_index,
            })
            .collect();

        let stored = StoredPreparedPatch {
            patch_id: patch_id.clone(),
            owner_window: req.owner_window.clone(),
            actor: req.actor,
            expires_at,
            frozen_set: Arc::clone(&frozen_set),
            remote_path: remote_path.clone(),
            strategy: req.strategy,
            fail_fast: req.fail_fast,
            backup: req.backup,
            abort_on_precheck_fail: req.abort_on_precheck_fail,
            verify_command: req.verify_command.clone(),
            verify_exec_mode: req.verify_exec_mode,
            verify_timeout_secs: req.verify_timeout_secs,
            rollback_on_verify_fail: req.rollback_on_verify_fail,
            rollback_on_verify_timeout: req.rollback_on_verify_timeout,
            accept_new_host_keys: allow_tofu,
            distinct_diff_groups: diff_groups.len(),
            ready_hosts,
            failed_precheck_hosts: failed_precheck_hosts.clone(),
        };

        let new_prepared_bytes: usize = stored
            .ready_hosts
            .iter()
            .map(|h| h.original_bytes.len().saturating_add(h.patched_bytes.len()))
            .sum();
        let evicted_patches: Vec<StoredPreparedPatch> = {
            let mut map = self.prepared.lock().unwrap();
            let mut evicted = Vec::new();
            let total_bytes_of = |m: &HashMap<String, StoredPreparedPatch>| -> usize {
                m.values()
                    .flat_map(|p| p.ready_hosts.iter())
                    .map(|h| h.original_bytes.len().saturating_add(h.patched_bytes.len()))
                    .sum()
            };
            while map.len() >= MAX_PREPARED_PATCHES
                || (!map.is_empty()
                    && total_bytes_of(&map).saturating_add(new_prepared_bytes)
                        > MAX_PREPARED_TOTAL_BYTES)
            {
                let Some(oldest_id) = map
                    .iter()
                    .min_by_key(|(_, p)| p.expires_at)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                if let Some(old) = map.remove(&oldest_id) {
                    evicted.push(old);
                }
            }
            map.insert(patch_id.clone(), stored);
            evicted
        };
        for ev in evicted_patches {
            for h in ev.ready_hosts {
                if h.created_new_sftp
                    && let Some(sid) = h.sftp_id
                {
                    let _ = sftp.close_sftp_session(&sid);
                }
            }
        }

        Ok(PreparedPatchPreview {
            patch_id,
            owner_window: req.owner_window,
            remote_path,
            strategy: req.strategy,
            fail_fast: req.fail_fast,
            backup: req.backup,
            abort_on_precheck_fail: req.abort_on_precheck_fail,
            verify_command: req.verify_command,
            rollback_on_verify_fail: req.rollback_on_verify_fail,
            rollback_on_verify_timeout: req.rollback_on_verify_timeout,
            expires_at_ms,
            target_set_hash: frozen_set.target_set_hash.clone(),
            ready_hosts: ready_previews,
            failed_precheck_hosts,
            diff_groups,
            total_rollback_bytes,
            rollback_capacity,
            unified_preview_text,
        })
    }

    /// Stage 2: Consume a single-use `PreparedPatch` atomically, reserve full rollback capacity
    /// BEFORE writing to any host, execute atomic replacements according to strategy, record
    /// independent `RollbackRecord` for committed hosts and lightweight `PendingVerifyRecord` for
    /// any `SFTP_REPLACE_OUTCOME_UNKNOWN`.
    pub async fn execute_prepared_patch(
        &self,
        store: Arc<Store>,
        sessions: Arc<SessionManager>,
        sftp: Arc<SftpManager>,
        write_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
        req: ExecutePreparedPatchRequest,
    ) -> FlipResult<ClusterPatchExecutionReport> {
        self.purge_expired_prepared(Some(&sftp));

        // Peek & validate caller/window/expiry/parameters BEFORE consuming, then remove atomically!
        let stored = {
            let mut map = self.prepared.lock().unwrap();
            let Some(existing) = map.get(&req.patch_id) else {
                return Err(FlipError::PolicyDenied {
                    code: "PREPARED_PATCH_EXPIRED_OR_CONSUMED".into(),
                    stage: "patch_execute".into(),
                    message: format!(
                        "Prepared patch '{}' does not exist, has expired, or was already consumed.",
                        req.patch_id
                    ),
                });
            };
            if Instant::now() >= existing.expires_at {
                let expired = map.remove(&req.patch_id);
                drop(map);
                if let Some(p) = expired {
                    for h in p.ready_hosts {
                        if h.created_new_sftp
                            && let Some(sid) = h.sftp_id
                        {
                            let _ = sftp.close_sftp_session(&sid);
                        }
                    }
                }
                return Err(FlipError::PolicyDenied {
                    code: "PREPARED_PATCH_EXPIRED_OR_CONSUMED".into(),
                    stage: "patch_execute".into(),
                    message: format!("Prepared patch '{}' has expired.", req.patch_id),
                });
            }
            if existing.owner_window != req.owner_window || existing.actor != req.actor {
                return Err(FlipError::PolicyDenied {
                    code: "PREPARED_PATCH_MISMATCH".into(),
                    stage: "patch_execute".into(),
                    message:
                        "Prepared patch caller or owner window does not match original precheck."
                            .into(),
                });
            }
            if let Some(ref exp_path) = req.expected_remote_path
                && exp_path.trim() != existing.remote_path
            {
                return Err(FlipError::PolicyDenied {
                    code: "PREPARED_PATCH_MISMATCH".into(),
                    stage: "patch_execute".into(),
                    message: "Requested remotePath does not match prepared patch.".into(),
                });
            }
            if let Some(ref exp_hash) = req.expected_target_set_hash
                && exp_hash != &existing.frozen_set.target_set_hash
            {
                return Err(FlipError::PolicyDenied {
                    code: "PREPARED_PATCH_MISMATCH".into(),
                    stage: "patch_execute".into(),
                    message: "Target set hash does not match prepared patch.".into(),
                });
            }
            map.remove(&req.patch_id).unwrap()
        };

        // Reserve full rollback capacity BEFORE writing to ANY remote host (Rev.2.1 P1-4)!
        let total_rollback_bytes: usize = stored
            .ready_hosts
            .iter()
            .map(|h| h.original_bytes.len())
            .sum();
        let reservation = match self.try_reserve_rollback_capacity(total_rollback_bytes) {
            Ok(guard) => Some(guard),
            Err(e) => {
                if req.allow_without_full_rollback {
                    None
                } else {
                    for h in &stored.ready_hosts {
                        if h.created_new_sftp
                            && let Some(ref sid) = h.sftp_id
                        {
                            let _ = sftp.close_sftp_session(sid);
                        }
                    }
                    return Err(e);
                }
            }
        };
        let rollback_reserved = reservation.is_some();

        let task_id = new_uuid_v7();
        let max_backups = store
            .get_settings()
            .map(|s| s.sftp.max_remote_backups_per_file)
            .unwrap_or(5)
            .max(1);
        let write_caller = match req.actor {
            ClusterActor::McpClient { .. } => SftpWriteCaller::McpTool,
            ClusterActor::HumanGui { .. } => SftpWriteCaller::InteractiveGui,
        };
        let cmd_hash = sha256_hex_str(&stored.remote_path);

        let mut results: Vec<ClusterPatchHostOutcome> = Vec::new();
        let mut skipped_hosts: Vec<ClusterPatchHostOutcome> = Vec::new();
        let mut rollback_entries: Vec<RollbackHostEntry> = Vec::new();
        let mut pending_verify_ids: Vec<String> = Vec::new();
        let mut aborted_by_fail_fast = false;

        let handle_single = |host: StoredPreparedHost| {
            let store_c = Arc::clone(&store);
            let sessions_c = Arc::clone(&sessions);
            let sftp_c = Arc::clone(&sftp);
            let locks_c = Arc::clone(&write_locks);
            let frozen_c = Arc::clone(&stored.frozen_set);
            let actor_c = req.actor.clone();
            let auth_c = req.task_auth.clone();
            let cmd_hash_c = cmd_hash.clone();
            let remote_path_c = stored.remote_path.clone();
            let verify_cmd_c = stored.verify_command.clone();
            let verify_exec_mode = stored.verify_exec_mode;
            let verify_timeout_secs = stored.verify_timeout_secs;
            let do_backup = stored.backup;
            let rb_on_fail = stored.rollback_on_verify_fail;
            let rb_on_timeout = stored.rollback_on_verify_timeout;
            let allow_tofu =
                stored.accept_new_host_keys && matches!(req.actor, ClusterActor::HumanGui { .. });
            let owner_window_c = stored.owner_window.clone();
            let task_id_c = task_id.clone();
            let total_deadline = req.total_deadline;
            async move {
                apply_and_verify_prepared_host(
                    store_c,
                    sessions_c,
                    sftp_c,
                    locks_c,
                    frozen_c,
                    host,
                    &actor_c,
                    auth_c.as_ref(),
                    &cmd_hash_c,
                    write_caller,
                    &remote_path_c,
                    do_backup,
                    max_backups,
                    verify_cmd_c,
                    verify_exec_mode,
                    verify_timeout_secs,
                    rb_on_fail,
                    rb_on_timeout,
                    allow_tofu,
                    &owner_window_c,
                    &task_id_c,
                    total_deadline,
                )
                .await
            }
        };

        let make_join_err_result = |prep: StoredPreparedHost,
                                    join_err: tokio::task::JoinError|
         -> SingleHostApplyResult {
            let host_id = prep.target.host_id.clone().unwrap_or_default();
            let host_label = prep.target.host_label.clone();
            let target_path = if prep.snapshot.resolved_path.is_empty() {
                stored.remote_path.clone()
            } else {
                prep.snapshot.resolved_path.clone()
            };
            if prep.created_new_sftp
                && let Some(ref sid) = prep.sftp_id
            {
                let _ = sftp.close_sftp_session(sid);
            }
            let err_text = format!(
                "[SFTP_REPLACE_OUTCOME_UNKNOWN] patch worker terminated abnormally (remote file state unknown; verify before retry): {join_err}"
            );
            SingleHostApplyResult {
                outcome: ClusterPatchHostOutcome {
                    host_id: host_id.clone(),
                    host_label: host_label.clone(),
                    sftp_id: prep.sftp_id.unwrap_or_default(),
                    resolved_path: target_path.clone(),
                    ok: false,
                    status: ClusterPatchHostStatus::ReplaceOutcomeUnknown,
                    replacements: prep.replacements,
                    bytes_written: 0,
                    new_sha256: None,
                    backup_path: None,
                    verify_exit_code: None,
                    verify_output: None,
                    rolled_back: false,
                    rollback_aborted_conflict: false,
                    pending_verify_id: None,
                    error: Some(err_text.clone()),
                },
                rollback_entry: None,
                pending_verify: Some(PendingVerifyRecord {
                    verify_id: new_uuid_v7(),
                    task_id: task_id.clone(),
                    owner_window: stored.owner_window.clone(),
                    created_at: now_iso_utc(),
                    host_id,
                    host_label,
                    environment: prep.target.environment,
                    connection_identity: prep.target.connection_identity,
                    resolved_path: target_path,
                    original_sha256: prep.original_sha256,
                    written_sha256: prep.patched_sha256,
                    error_detail: err_text,
                    last_check: None,
                }),
            }
        };

        let mut absorb = |res: SingleHostApplyResult| {
            let mut outcome = res.outcome;
            if let Some(rb) = res.rollback_entry {
                rollback_entries.push(rb);
            }
            if let Some(pv) = res.pending_verify {
                let vid = self.push_pending_verify(pv);
                outcome.pending_verify_id = Some(vid.clone());
                pending_verify_ids.push(vid);
            }
            let ok = outcome.ok;
            results.push(outcome);
            ok
        };

        let total_ready = stored.ready_hosts.len();
        let mut iter_hosts = stored.ready_hosts.into_iter();
        match stored.strategy {
            ClusterStrategy::Serial => {
                let mut remaining: Vec<StoredPreparedHost> = iter_hosts.collect();
                let mut idx = 0;
                while idx < remaining.len() {
                    if req.total_deadline.is_some_and(|dl| Instant::now() >= dl) {
                        aborted_by_fail_fast = true;
                        for rem in remaining.drain(idx..) {
                            if rem.created_new_sftp
                                && let Some(ref sid) = rem.sftp_id
                            {
                                let _ = sftp.close_sftp_session(sid);
                            }
                            skipped_hosts.push(make_skipped_patch_outcome(
                                &rem,
                                "overall cluster patch time budget exceeded before starting host"
                                    .into(),
                            ));
                        }
                        break;
                    }
                    let h = remaining[idx].clone();
                    let label = h.target.host_label.clone();
                    let ok = absorb(handle_single(h).await);
                    idx += 1;
                    if !ok && stored.fail_fast && idx < remaining.len() {
                        aborted_by_fail_fast = true;
                        for rem in remaining.drain(idx..) {
                            if rem.created_new_sftp
                                && let Some(ref sid) = rem.sftp_id
                            {
                                let _ = sftp.close_sftp_session(sid);
                            }
                            skipped_hosts.push(make_skipped_patch_outcome(
                                &rem,
                                format!("aborted by failFast after failure on '{label}'"),
                            ));
                        }
                        break;
                    }
                }
            }
            ClusterStrategy::Canary => {
                if let Some(first) = iter_hosts.next() {
                    if req.total_deadline.is_some_and(|dl| Instant::now() >= dl) {
                        aborted_by_fail_fast = true;
                        for rem in std::iter::once(first).chain(iter_hosts) {
                            if rem.created_new_sftp
                                && let Some(ref sid) = rem.sftp_id
                            {
                                let _ = sftp.close_sftp_session(sid);
                            }
                            skipped_hosts.push(make_skipped_patch_outcome(
                                &rem,
                                "overall cluster patch time budget exceeded before starting canary host"
                                    .into(),
                            ));
                        }
                    } else {
                        let first_label = first.target.host_label.clone();
                        let canary_ok = absorb(handle_single(first).await);
                        let rest: Vec<StoredPreparedHost> = iter_hosts.collect();
                        if !canary_ok && stored.fail_fast && !rest.is_empty() {
                            aborted_by_fail_fast = true;
                            for rem in rest {
                                if rem.created_new_sftp
                                    && let Some(ref sid) = rem.sftp_id
                                {
                                    let _ = sftp.close_sftp_session(sid);
                                }
                                skipped_hosts.push(make_skipped_patch_outcome(
                                    &rem,
                                    format!("aborted after canary host '{first_label}' failed"),
                                ));
                            }
                        } else if !rest.is_empty()
                            && req.total_deadline.is_some_and(|dl| Instant::now() >= dl)
                        {
                            aborted_by_fail_fast = true;
                            for rem in rest {
                                if rem.created_new_sftp
                                    && let Some(ref sid) = rem.sftp_id
                                {
                                    let _ = sftp.close_sftp_session(sid);
                                }
                                skipped_hosts.push(make_skipped_patch_outcome(
                                    &rem,
                                    "overall cluster patch time budget exceeded after canary host"
                                        .into(),
                                ));
                            }
                        } else if !rest.is_empty() {
                            let mut join_set = JoinSet::new();
                            let mut spawned_meta: HashMap<TaskId, (usize, StoredPreparedHost)> =
                                HashMap::with_capacity(rest.len());
                            for (idx, h) in rest.into_iter().enumerate() {
                                let meta_h = h.clone();
                                let fut = handle_single(h);
                                let abort_h = join_set.spawn(async move { (idx, fut.await) });
                                spawned_meta.insert(abort_h.id(), (idx, meta_h));
                            }
                            let mut collected = Vec::new();
                            while let Some(joined) = join_set.join_next().await {
                                match joined {
                                    Ok(pair) => collected.push(pair),
                                    Err(join_err) => {
                                        if let Some((idx, meta_h)) =
                                            spawned_meta.remove(&join_err.id())
                                        {
                                            collected.push((
                                                idx,
                                                make_join_err_result(meta_h, join_err),
                                            ));
                                        }
                                    }
                                }
                            }
                            collected.sort_by_key(|(idx, _)| *idx);
                            for (_, r) in collected {
                                absorb(r);
                            }
                        }
                    }
                }
            }
            ClusterStrategy::Parallel => {
                if req.total_deadline.is_some_and(|dl| Instant::now() >= dl) {
                    aborted_by_fail_fast = true;
                    for rem in iter_hosts {
                        if rem.created_new_sftp
                            && let Some(ref sid) = rem.sftp_id
                        {
                            let _ = sftp.close_sftp_session(sid);
                        }
                        skipped_hosts.push(make_skipped_patch_outcome(
                            &rem,
                            "overall cluster patch time budget exceeded before starting parallel patch"
                                .into(),
                        ));
                    }
                } else {
                    let mut join_set = JoinSet::new();
                    let mut spawned_meta: HashMap<TaskId, (usize, StoredPreparedHost)> =
                        HashMap::new();
                    for (idx, h) in iter_hosts.enumerate() {
                        let meta_h = h.clone();
                        let fut = handle_single(h);
                        let abort_h = join_set.spawn(async move { (idx, fut.await) });
                        spawned_meta.insert(abort_h.id(), (idx, meta_h));
                    }
                    let mut collected = Vec::new();
                    while let Some(joined) = join_set.join_next().await {
                        match joined {
                            Ok(pair) => collected.push(pair),
                            Err(join_err) => {
                                if let Some((idx, meta_h)) = spawned_meta.remove(&join_err.id()) {
                                    collected.push((idx, make_join_err_result(meta_h, join_err)));
                                }
                            }
                        }
                    }
                    collected.sort_by_key(|(idx, _)| *idx);
                    for (_, r) in collected {
                        absorb(r);
                    }
                }
            }
        }

        // Commit independent run-scoped RollbackRecord for all hosts that were successfully written
        // (and not already auto-rolled back)
        let rollback_id = self.commit_rollback_batch(
            reservation,
            task_id.clone(),
            stored.owner_window.clone(),
            RollbackInitiator::from_actor(&stored.actor),
            stored.remote_path.clone(),
            rollback_entries,
        );

        let succeeded = results.iter().filter(|r| r.ok).count();
        let failed = results.iter().filter(|r| !r.ok).count();
        let rolled_back_count = results.iter().filter(|r| r.rolled_back).count();
        let rollback_aborted_conflict_count = results
            .iter()
            .filter(|r| {
                r.rollback_aborted_conflict
                    || r.status == ClusterPatchHostStatus::RollbackAbortedConflict
            })
            .count();
        let rollback_failed_count = results
            .iter()
            .filter(|r| r.status == ClusterPatchHostStatus::RollbackFailed)
            .count();
        let unknown_replace_count = results
            .iter()
            .filter(|r| r.status == ClusterPatchHostStatus::ReplaceOutcomeUnknown)
            .count();
        let unknown_verify_count = results
            .iter()
            .filter(|r| r.status == ClusterPatchHostStatus::VerifyOutcomeUnknown)
            .count();

        let rollout_status =
            if failed == 0 && skipped_hosts.is_empty() && stored.failed_precheck_hosts.is_empty() {
                "completed"
            } else if rollback_aborted_conflict_count > 0 {
                "rollback_aborted_conflict"
            } else if rollback_failed_count > 0 {
                "rollback_failed"
            } else if unknown_replace_count > 0 {
                "replace_outcome_unknown"
            } else if unknown_verify_count > 0 {
                "verify_outcome_unknown"
            } else if aborted_by_fail_fast && !skipped_hosts.is_empty() {
                "aborted_remaining_hosts"
            } else if succeeded > 0 {
                "partial_success"
            } else if rolled_back_count > 0
                && rolled_back_count == failed
                && stored.failed_precheck_hosts.is_empty()
            {
                "rolled_back_single_host"
            } else {
                "failed"
            }
            .to_string();

        Ok(ClusterPatchExecutionReport {
            task_id,
            patch_id: stored.patch_id,
            rollback_id,
            owner_window: stored.owner_window,
            remote_path: stored.remote_path,
            strategy: stored.strategy,
            rollout_status,
            backup: stored.backup,
            abort_on_precheck_fail: stored.abort_on_precheck_fail,
            distinct_diff_groups: stored.distinct_diff_groups,
            verify_command: stored.verify_command,
            rollback_on_verify_fail: stored.rollback_on_verify_fail,
            rollback_on_verify_timeout: stored.rollback_on_verify_timeout,
            aborted_by_fail_fast,
            rollback_reserved,
            total_targets: total_ready + stored.failed_precheck_hosts.len(),
            precheck_failed: stored.failed_precheck_hosts.len(),
            succeeded,
            failed,
            skipped: skipped_hosts.len(),
            rolled_back_count,
            rollback_aborted_conflict_count,
            rollback_failed_count,
            unknown_replace_count,
            unknown_verify_count,
            results,
            skipped_hosts,
            failed_precheck_hosts: stored.failed_precheck_hosts,
            pending_verify_ids,
        })
    }

    /// Manual one-click rollback using an independent run-scoped `RollbackRecord`.
    /// Strictly isolated to `owner_window`. Re-verifies caller permissions, connection identity
    /// snapshot, and remote SHA-256 == writtenSha256 (`ROLLBACK_ABORTED_CONFLICT` on any external edit).
    #[allow(clippy::too_many_arguments)]
    pub async fn rollback_patch_batch(
        &self,
        store: Arc<Store>,
        sessions: Arc<SessionManager>,
        sftp: Arc<SftpManager>,
        rollback_id: &str,
        owner_window: &str,
        actor: &ClusterActor,
        host_filter: Option<&HashSet<String>>,
        task_auth: Option<&ClusterTaskAuthorization>,
    ) -> FlipResult<ManualRollbackReport> {
        self.execute_rollback_batch_internal(
            store,
            sessions,
            sftp,
            rollback_id,
            owner_window,
            false,
            actor,
            host_filter,
            task_auth,
            false,
        )
        .await
    }

    /// Explicit Human GUI Takeover Rollback for a run-scoped MCP patch batch (v0.5.0 P1-6).
    ///
    /// Security invariants:
    /// - Caller MUST be `ClusterActor::HumanGui` (MCP clients are strictly denied `MCP_TAKEOVER_FORBIDDEN`).
    /// - Target batch MUST have `initiated_by == RollbackInitiator::Mcp { .. }` (GUI window A can
    ///   NEVER use takeover to touch GUI window B's private rollback records).
    /// - Preserves original `initiated_by` attribution on the returned report.
    /// - Re-runs frozen connection identity check, live protection mode & GUI task authorization,
    ///   and remote SHA-256 third-party edit conflict detection (`ROLLBACK_ABORTED_CONFLICT`).
    #[allow(clippy::too_many_arguments)]
    pub async fn takeover_mcp_rollback(
        &self,
        store: Arc<Store>,
        sessions: Arc<SessionManager>,
        sftp: Arc<SftpManager>,
        rollback_id: &str,
        actor: &ClusterActor,
        host_filter: Option<&HashSet<String>>,
        task_auth: Option<&ClusterTaskAuthorization>,
        accept_new_host_keys: bool,
    ) -> FlipResult<ManualRollbackReport> {
        if !matches!(actor, ClusterActor::HumanGui { .. }) {
            return Err(FlipError::PolicyDenied {
                code: "MCP_TAKEOVER_FORBIDDEN".into(),
                stage: "takeover_mcp_rollback".into(),
                message: "Only HumanGui may execute takeover rollback for MCP patch batches".into(),
            });
        }
        let mcp_owner_window = {
            let mut inner = self.rollbacks.lock().unwrap();
            Self::purge_expired_rollbacks(&mut inner);
            inner
                .batches
                .iter()
                .find(|b| {
                    b.rollback_id == rollback_id
                        && matches!(b.initiated_by, RollbackInitiator::Mcp { .. })
                })
                .map(|b| b.owner_window.clone())
                .ok_or_else(|| {
                    FlipError::NotFound(format!(
                        "MCP rollback record '{rollback_id}' not found or expired"
                    ))
                })?
        };
        self.execute_rollback_batch_internal(
            store,
            sessions,
            sftp,
            rollback_id,
            &mcp_owner_window,
            true,
            actor,
            host_filter,
            task_auth,
            accept_new_host_keys,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_rollback_batch_internal(
        &self,
        store: Arc<Store>,
        sessions: Arc<SessionManager>,
        sftp: Arc<SftpManager>,
        rollback_id: &str,
        batch_owner_window: &str,
        require_mcp_origin: bool,
        actor: &ClusterActor,
        host_filter: Option<&HashSet<String>>,
        task_auth: Option<&ClusterTaskAuthorization>,
        accept_new_host_keys: bool,
    ) -> FlipResult<ManualRollbackReport> {
        // Snapshot the rollback targets cleanly without holding lock across awaits
        let (remote_path, initiated_by, items): (
            String,
            RollbackInitiator,
            Vec<(
                usize,
                String,
                String,
                HostEnvironment,
                ConnectionIdentitySnapshot,
                String,
                String,
                String,
                u64,
                Option<u64>,
                Option<String>,
                Vec<u8>,
                bool,
                bool,
            )>,
        ) = {
            let mut inner = self.rollbacks.lock().unwrap();
            Self::purge_expired_rollbacks(&mut inner);
            let Some(batch) = inner.batches.iter().find(|b| {
                b.rollback_id == rollback_id
                    && b.owner_window == batch_owner_window
                    && (!require_mcp_origin
                        || matches!(b.initiated_by, RollbackInitiator::Mcp { .. }))
            }) else {
                return Err(FlipError::NotFound(format!(
                    "rollback record '{rollback_id}' not found or expired for window '{batch_owner_window}'"
                )));
            };
            let list = batch
                .hosts
                .iter()
                .enumerate()
                .filter(|(_, h)| host_filter.is_none_or(|f| f.contains(&h.host_id)))
                .map(|(i, h)| {
                    (
                        i,
                        h.host_id.clone(),
                        h.host_label.clone(),
                        h.environment,
                        h.connection_identity.clone(),
                        h.resolved_path.clone(),
                        h.original_sha256.clone(),
                        h.written_sha256.clone(),
                        h.written_size,
                        h.written_mtime,
                        h.backup_path.clone(),
                        h.original_bytes.clone(),
                        h.has_in_memory_bytes,
                        h.rolled_back,
                    )
                })
                .collect();
            (batch.remote_path.clone(), batch.initiated_by.clone(), list)
        };

        let write_caller = match actor {
            ClusterActor::McpClient { .. } => SftpWriteCaller::McpTool,
            ClusterActor::HumanGui { .. } => SftpWriteCaller::InteractiveGui,
        };
        let cmd_hash = sha256_hex_str(&format!("rollback:{rollback_id}:{remote_path}"));

        let mut results = Vec::with_capacity(items.len());
        let mut rolled_back_indices = Vec::new();

        for (
            idx,
            host_id,
            host_label,
            env,
            conn_snap,
            resolved_path,
            original_sha256,
            written_sha256,
            written_size,
            written_mtime,
            backup_path,
            original_bytes,
            has_in_memory_bytes,
            already_rolled_back,
        ) in items
        {
            if already_rolled_back {
                results.push(ManualRollbackHostOutcome {
                    host_id,
                    host_label,
                    resolved_path,
                    ok: true,
                    status: ManualRollbackHostStatus::AlreadyRolledBack,
                    backup_path,
                    error: None,
                });
                continue;
            }

            // 1. Re-check frozen connection identity BEFORE dialing/rolling back!
            if let Err(drift) = verify_host_connection_identity_unchanged(&store, &conn_snap) {
                results.push(ManualRollbackHostOutcome {
                    host_id,
                    host_label,
                    resolved_path,
                    ok: false,
                    status: ManualRollbackHostStatus::BlockedByPolicy,
                    backup_path,
                    error: Some(format!("[CONNECTION_IDENTITY_DRIFT] {drift}")),
                });
                continue;
            }

            // 2. Re-check live protection mode & scoped authorization
            let live_prot = store
                .resolve_host_governance(&host_id)
                .map(|g| g.protection_mode)
                .unwrap_or(HostProtectionMode::Guarded);
            let dummy_target = FrozenClusterTarget {
                index: 0,
                target_key: format!("host:{host_id}"),
                host_id: Some(host_id.clone()),
                session_id: None,
                host_label: host_label.clone(),
                environment: env,
                protection_mode: live_prot,
                private_mode: false,
                is_local_session: false,
                connection_identity: conn_snap.clone(),
            };
            let dummy_set = FrozenTargetSet {
                target_set_hash: rollback_id.to_string(),
                targets: vec![dummy_target.clone()],
                private_task: false,
            };
            if let TargetPolicyDecision::Deny { code, reason } = evaluate_target_execution_policy(
                &store,
                &sessions,
                &dummy_set,
                &dummy_target,
                ClusterOperationKind::ManualRollback,
                actor,
                ClusterExecMode::ExecOnly,
                task_auth,
                &cmd_hash,
            ) {
                results.push(ManualRollbackHostOutcome {
                    host_id,
                    host_label,
                    resolved_path,
                    ok: false,
                    status: ManualRollbackHostStatus::BlockedByPolicy,
                    backup_path,
                    error: Some(format!("[{code}] {reason}")),
                });
                continue;
            }

            // 3. Open or reuse non-private SFTP channel (TOFU opt-in honored only for HumanGui)
            let allow_tofu = accept_new_host_keys && matches!(actor, ClusterActor::HumanGui { .. });
            let (sftp_id, created_new) = match open_or_reuse_non_private_host_sftp_with_tofu(
                Arc::clone(&store),
                Arc::clone(&sessions),
                Arc::clone(&sftp),
                &host_id,
                allow_tofu,
            )
            .await
            {
                Ok(pair) => pair,
                Err(e) => {
                    results.push(ManualRollbackHostOutcome {
                        host_id,
                        host_label,
                        resolved_path,
                        ok: false,
                        status: ManualRollbackHostStatus::RollbackFailed,
                        backup_path,
                        error: Some(format!("SFTP open failed for rollback: {e}")),
                    });
                    continue;
                }
            };

            // 3b. Resolve bytes to restore: in-memory snapshot if available, else verified remote `.flip-bak.*` file!
            let restore_bytes = if has_in_memory_bytes {
                original_bytes
            } else {
                let Some(bak) = backup_path.clone() else {
                    if created_new {
                        let _ = sftp.close_sftp_session(&sftp_id);
                    }
                    results.push(ManualRollbackHostOutcome {
                        host_id,
                        host_label,
                        resolved_path,
                        ok: false,
                        status: ManualRollbackHostStatus::RollbackFailed,
                        backup_path,
                        error: Some(
                            "In-memory rollback snapshot expired/restarted and no remote .flip-bak.* backup was recorded".into(),
                        ),
                    });
                    continue;
                };
                match sftp
                    .read_remote_bytes_bounded(&sftp_id, &bak, MAX_SAFE_INTEGRITY_BYTES)
                    .await
                {
                    Ok((bytes, truncated)) => {
                        if truncated {
                            if created_new {
                                let _ = sftp.close_sftp_session(&sftp_id);
                            }
                            results.push(ManualRollbackHostOutcome {
                                host_id,
                                host_label,
                                resolved_path,
                                ok: false,
                                status: ManualRollbackHostStatus::RollbackFailed,
                                backup_path,
                                error: Some(format!(
                                    "[BACKUP_TOO_LARGE] Remote backup '{bak}' exceeds {MAX_SAFE_INTEGRITY_BYTES} B safety cap"
                                )),
                            });
                            continue;
                        }
                        let observed_sha = sha256_hex_bytes(&bytes);
                        if observed_sha != original_sha256 {
                            if created_new {
                                let _ = sftp.close_sftp_session(&sftp_id);
                            }
                            results.push(ManualRollbackHostOutcome {
                                host_id,
                                host_label,
                                resolved_path,
                                ok: false,
                                status: ManualRollbackHostStatus::RollbackAbortedConflict,
                                backup_path,
                                error: Some(format!(
                                    "[BACKUP_INTEGRITY_MISMATCH] Remote backup '{bak}' SHA-256 ({observed_sha}) does not match expected original SHA-256 ({original_sha256})"
                                )),
                            });
                            continue;
                        }
                        bytes
                    }
                    Err(e) => {
                        if created_new {
                            let _ = sftp.close_sftp_session(&sftp_id);
                        }
                        results.push(ManualRollbackHostOutcome {
                            host_id,
                            host_label,
                            resolved_path,
                            ok: false,
                            status: ManualRollbackHostStatus::RollbackFailed,
                            backup_path,
                            error: Some(format!("Failed to read remote backup '{bak}': {e}")),
                        });
                        continue;
                    }
                }
            };

            // 4. Verify remote file STILL matches our `written_sha256` (NEVER overwrite third-party edits!)
            let expected_snap = RemoteFileSnapshot {
                resolved_path: resolved_path.clone(),
                existed: true,
                bytes: None,
                sha256: Some(written_sha256.clone()),
                mtime: written_mtime,
                size: written_size,
                permissions: None,
                uid: None,
                gid: None,
            };
            let check_res = sftp
                .verify_remote_snapshot_unchanged(
                    &sftp_id,
                    &expected_snap,
                    "ROLLBACK_ABORTED_CONFLICT",
                    MAX_SAFE_INTEGRITY_BYTES,
                )
                .await;

            let outcome = match check_res {
                Err(e) => {
                    let p = e.to_payload();
                    if p.code == "ROLLBACK_ABORTED_CONFLICT" {
                        ManualRollbackHostOutcome {
                            host_id,
                            host_label,
                            resolved_path,
                            ok: false,
                            status: ManualRollbackHostStatus::RollbackAbortedConflict,
                            backup_path: backup_path.clone(),
                            error: Some(format!(
                                "[ROLLBACK_ABORTED_CONFLICT] Remote file was modified externally since patch; refusing to overwrite (backup: {}): {}",
                                backup_path.as_deref().unwrap_or("none"),
                                p.detail
                            )),
                        }
                    } else {
                        ManualRollbackHostOutcome {
                            host_id,
                            host_label,
                            resolved_path,
                            ok: false,
                            status: ManualRollbackHostStatus::RollbackFailed,
                            backup_path,
                            error: Some(format!("[{}] {}", p.code, p.detail)),
                        }
                    }
                }
                Ok(()) => {
                    let rb_opts = SftpSafeWriteOptions {
                        conflict_policy: SftpConflictPolicy::Overwrite,
                        allow_non_atomic_fallback: false,
                        allow_ownership_change: false,
                        caller: write_caller,
                        environment_override: None,
                        expected_orig_mtime: None,
                        expected_orig_size: Some(written_size),
                        expected_orig_sha256: Some(written_sha256.clone()),
                        expect_not_exists: false,
                        local_backup_data_dir: None,
                        create_remote_backup: false,
                        max_remote_backups: 5,
                        follow_symlink_to_real_target: true,
                        verify_after_replace: true,
                    };
                    let gui_rb_authorized = matches!(
                        actor,
                        ClusterActor::HumanGui { owner_window: w }
                            if task_auth.is_some_and(|a| a.is_valid_for(
                                w,
                                rollback_id,
                                &cmd_hash,
                                ClusterExecMode::ExecOnly,
                                &host_id,
                            ))
                    );
                    match sftp
                        .safe_write_remote_bytes_for_cluster_task(
                            &sftp_id,
                            &resolved_path,
                            &restore_bytes,
                            rb_opts,
                            gui_rb_authorized,
                        )
                        .await
                    {
                        Ok(_) => {
                            rolled_back_indices.push(idx);
                            ManualRollbackHostOutcome {
                                host_id,
                                host_label,
                                resolved_path,
                                ok: true,
                                status: ManualRollbackHostStatus::RolledBack,
                                backup_path,
                                error: None,
                            }
                        }
                        Err(e) => {
                            let p = e.to_payload();
                            let st = if p.code == "CONFLICT_MODIFIED_BEFORE_REPLACE" {
                                ManualRollbackHostStatus::RollbackAbortedConflict
                            } else {
                                ManualRollbackHostStatus::RollbackFailed
                            };
                            ManualRollbackHostOutcome {
                                host_id,
                                host_label,
                                resolved_path,
                                ok: false,
                                status: st,
                                backup_path,
                                error: Some(format!("[{}] {}", p.code, p.detail)),
                            }
                        }
                    }
                }
            };

            if created_new {
                let _ = sftp.close_sftp_session(&sftp_id);
            }
            results.push(outcome);
        }

        // Update rolled_back flags on committed batch and persist updated metadata to SQLite
        if !rolled_back_indices.is_empty() {
            let now_iso = now_iso_utc();
            {
                let mut inner = self.rollbacks.lock().unwrap();
                if let Some(batch) = inner
                    .batches
                    .iter_mut()
                    .find(|b| b.rollback_id == rollback_id && b.owner_window == batch_owner_window)
                {
                    for idx in rolled_back_indices {
                        if let Some(h) = batch.hosts.get_mut(idx) {
                            h.rolled_back = true;
                            h.rolled_back_at = Some(now_iso.clone());
                        }
                    }
                    batch.persisted = false;
                }
            }
            if let Err(err) = self.persist_rollback_index(batch_owner_window, rollback_id) {
                tracing::warn!("Rollback state could not be saved: {err}");
            }
        }

        let succeeded = results
            .iter()
            .filter(|r| {
                matches!(
                    r.status,
                    ManualRollbackHostStatus::RolledBack
                        | ManualRollbackHostStatus::AlreadyRolledBack
                )
            })
            .count();
        let conflicted = results
            .iter()
            .filter(|r| r.status == ManualRollbackHostStatus::RollbackAbortedConflict)
            .count();
        let blocked = results
            .iter()
            .filter(|r| r.status == ManualRollbackHostStatus::BlockedByPolicy)
            .count();
        let failed = results
            .iter()
            .filter(|r| r.status == ManualRollbackHostStatus::RollbackFailed)
            .count();

        Ok(ManualRollbackReport {
            rollback_id: rollback_id.to_string(),
            remote_path,
            initiated_by: Some(initiated_by),
            succeeded,
            conflicted,
            blocked,
            failed,
            results,
        })
    }

    /// Discover hidden `.flip-bak.<basename>.*` backup files alongside `remote_path` on a saved host.
    pub async fn list_remote_backups_for_host(
        &self,
        store: Arc<Store>,
        sessions: Arc<SessionManager>,
        sftp: Arc<SftpManager>,
        host_id: &str,
        remote_path: &str,
        accept_new_host_keys: bool,
    ) -> FlipResult<Vec<RemoteBackupFileInfo>> {
        let target = remote_path.trim();
        let (parent_dir, base_name) = split_remote_parent_and_basename(target)?;
        let prefix = format!(".flip-bak.{base_name}.");
        let host = store.get_host(host_id)?;

        let (sftp_id, created_new) = open_or_reuse_non_private_host_sftp_with_tofu(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            host_id,
            accept_new_host_keys,
        )
        .await
        .map_err(|e| FlipError::SshProtocol {
            stage: "sftp".into(),
            message: e,
        })?;

        let list_res = sftp.list_remote_dir(&sftp_id, &parent_dir).await;
        if created_new {
            let _ = sftp.close_sftp_session(&sftp_id);
        }
        let (_resolved_dir, entries) = list_res?;

        let mut backups: Vec<RemoteBackupFileInfo> = entries
            .into_iter()
            .filter(|e| !e.is_dir && !e.is_symlink && e.name.starts_with(&prefix))
            .map(|e| RemoteBackupFileInfo {
                host_id: host.id.clone(),
                host_label: host.label.clone(),
                target_path: target.to_string(),
                backup_path: e.path,
                file_name: e.name,
                size_bytes: e.size,
                mtime: e.modified_ts,
                permissions: e.permissions,
            })
            .collect();
        backups.sort_by(|a, b| {
            b.mtime
                .unwrap_or(0)
                .cmp(&a.mtime.unwrap_or(0))
                .then_with(|| b.file_name.cmp(&a.file_name))
        });
        Ok(backups)
    }

    /// Atomically restore `req.target_path` from a verified hidden `.flip-bak.<basename>.*` file
    /// on the same remote host, enforcing protection modes and creating a pre-restore backup first.
    pub async fn restore_remote_backup_for_host(
        &self,
        store: Arc<Store>,
        sessions: Arc<SessionManager>,
        sftp: Arc<SftpManager>,
        req: RemoteBackupRestoreRequest,
    ) -> FlipResult<RemoteBackupRestoreResult> {
        let target = req.target_path.trim();
        let backup = req.backup_path.trim();
        validate_remote_backup_matches_target(target, backup)?;

        let host = store.get_host(&req.host_id)?;
        let gov = store.resolve_host_governance(&req.host_id)?;
        if gov.protection_mode == HostProtectionMode::StrictReadonly {
            return Err(FlipError::PolicyDenied {
                code: "HOST_STRICT_READONLY".into(),
                stage: "backup_restore".into(),
                message: format!(
                    "Host '{}' is in strict_readonly mode and cannot restore remote backups",
                    host.label
                ),
            });
        }
        let needs_confirm = gov.protection_mode == HostProtectionMode::Guarded
            || gov.environment == HostEnvironment::Prod;
        if needs_confirm && !req.confirmed_protected {
            return Err(FlipError::PolicyDenied {
                code: "PROTECTED_CONFIRMATION_REQUIRED".into(),
                stage: "backup_restore".into(),
                message: format!(
                    "Explicit confirmation required to restore backup on protected/PROD host '{}'",
                    host.label
                ),
            });
        }

        let (sftp_id, created_new) = open_or_reuse_non_private_host_sftp_with_tofu(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            &req.host_id,
            req.accept_new_host_keys,
        )
        .await
        .map_err(|e| FlipError::SshProtocol {
            stage: "sftp".into(),
            message: e,
        })?;

        let read_res = sftp
            .read_remote_bytes_bounded(&sftp_id, backup, MAX_SAFE_INTEGRITY_BYTES)
            .await;
        let (bytes, truncated) = match read_res {
            Ok(v) => v,
            Err(e) => {
                if created_new {
                    let _ = sftp.close_sftp_session(&sftp_id);
                }
                return Err(e);
            }
        };
        if truncated {
            if created_new {
                let _ = sftp.close_sftp_session(&sftp_id);
            }
            return Err(FlipError::InvalidArgument(format!(
                "Remote backup '{backup}' exceeds {MAX_SAFE_INTEGRITY_BYTES} B safety limit"
            )));
        }

        let observed_sha = sha256_hex_bytes(&bytes);
        if let Some(ref expected) = req.expected_backup_sha256 {
            let exp = expected.trim().to_ascii_lowercase();
            if !exp.is_empty() && exp != observed_sha {
                if created_new {
                    let _ = sftp.close_sftp_session(&sftp_id);
                }
                return Err(FlipError::PolicyDenied {
                    code: "BACKUP_INTEGRITY_MISMATCH".into(),
                    stage: "backup_restore".into(),
                    message: format!(
                        "Remote backup SHA-256 ({observed_sha}) does not match expected ({exp})"
                    ),
                });
            }
        }

        let write_opts = SftpSafeWriteOptions {
            conflict_policy: SftpConflictPolicy::Overwrite,
            allow_non_atomic_fallback: false,
            allow_ownership_change: false,
            caller: SftpWriteCaller::InteractiveGui,
            environment_override: Some(gov.environment.into()),
            expected_orig_mtime: None,
            expected_orig_size: None,
            expected_orig_sha256: None,
            expect_not_exists: false,
            local_backup_data_dir: None,
            create_remote_backup: true,
            max_remote_backups: 5,
            follow_symlink_to_real_target: true,
            verify_after_replace: true,
        };
        let write_res = sftp
            .safe_write_remote_bytes_for_cluster_task(
                &sftp_id,
                target,
                &bytes,
                write_opts,
                req.confirmed_protected,
            )
            .await;
        if created_new {
            let _ = sftp.close_sftp_session(&sftp_id);
        }
        let outcome = write_res?;
        Ok(RemoteBackupRestoreResult {
            host_id: host.id,
            host_label: host.label,
            target_path: target.to_string(),
            resolved_path: outcome.resolved_path,
            backup_path: backup.to_string(),
            restored_sha256: observed_sha,
            bytes_written: outcome.new_size,
            pre_restore_backup_path: outcome.remote_backup_path,
        })
    }

    /// Human GUI takeover verification for an MCP-originated `PendingVerifyRecord`.
    pub async fn takeover_verify_mcp_unknown_patch(
        &self,
        store: Arc<Store>,
        sessions: Arc<SessionManager>,
        sftp: Arc<SftpManager>,
        verify_id: &str,
        actor: &ClusterActor,
    ) -> FlipResult<PendingVerifyRecord> {
        if !matches!(actor, ClusterActor::HumanGui { .. }) {
            return Err(FlipError::PolicyDenied {
                code: "MCP_TAKEOVER_FORBIDDEN".into(),
                stage: "takeover_verify_mcp_unknown_patch".into(),
                message: "Only HumanGui may verify MCP pending-verify records".into(),
            });
        }
        let mcp_owner = {
            let q = self.pending_verifies.lock().unwrap();
            q.iter()
                .find(|r| r.verify_id == verify_id && r.owner_window.starts_with("mcp:"))
                .map(|r| r.owner_window.clone())
                .ok_or_else(|| {
                    FlipError::NotFound(format!(
                        "MCP pending verify record '{verify_id}' not found"
                    ))
                })?
        };
        self.verify_unknown_patch_target(store, sessions, sftp, verify_id, &mcp_owner)
            .await
    }

    /// Re-verify a `PendingVerifyRecord` created by `SFTP_REPLACE_OUTCOME_UNKNOWN` against live
    /// remote SHA-256 (`originalSha256` vs `writtenSha256` vs third-party divergence).
    pub async fn verify_unknown_patch_target(
        &self,
        store: Arc<Store>,
        sessions: Arc<SessionManager>,
        sftp: Arc<SftpManager>,
        verify_id: &str,
        owner_window: &str,
    ) -> FlipResult<PendingVerifyRecord> {
        let rec = {
            let q = self.pending_verifies.lock().unwrap();
            q.iter()
                .find(|r| r.verify_id == verify_id && r.owner_window == owner_window)
                .cloned()
                .ok_or_else(|| {
                    FlipError::NotFound(format!(
                        "pending verify record '{verify_id}' not found for window '{owner_window}'"
                    ))
                })?
        };

        // Re-check connection identity snapshot before probing
        if let Err(drift) =
            verify_host_connection_identity_unchanged(&store, &rec.connection_identity)
        {
            return Err(FlipError::PolicyDenied {
                code: "CONNECTION_IDENTITY_DRIFT".into(),
                stage: "verify_unknown".into(),
                message: drift,
            });
        }

        let checked_at = now_iso_utc();
        let outcome = match open_or_reuse_non_private_host_sftp(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            &rec.host_id,
        )
        .await
        {
            Ok((sftp_id, created_new)) => {
                let res = sftp
                    .inspect_remote_target_for_safe_write(
                        &sftp_id,
                        &rec.resolved_path,
                        MAX_SAFE_INTEGRITY_BYTES,
                    )
                    .await;
                if created_new {
                    let _ = sftp.close_sftp_session(&sftp_id);
                }
                match res {
                    Ok(snap) => match snap.sha256 {
                        Some(obs) if obs == rec.written_sha256 => {
                            PendingVerifyOutcome::VerifiedWritten {
                                observed_sha256: obs,
                                checked_at,
                            }
                        }
                        Some(obs) if obs == rec.original_sha256 => {
                            PendingVerifyOutcome::VerifiedUnchanged {
                                observed_sha256: obs,
                                checked_at,
                            }
                        }
                        Some(obs) => PendingVerifyOutcome::DivergedExternal {
                            observed_sha256: obs,
                            checked_at,
                        },
                        None => PendingVerifyOutcome::ReadFailed {
                            error: "remote file does not exist or digest unavailable".into(),
                            checked_at,
                        },
                    },
                    Err(e) => PendingVerifyOutcome::ReadFailed {
                        error: e.to_string(),
                        checked_at,
                    },
                }
            }
            Err(e) => PendingVerifyOutcome::ReadFailed {
                error: format!("SFTP open failed: {e}"),
                checked_at,
            },
        };

        let mut q = self.pending_verifies.lock().unwrap();
        if let Some(entry) = q
            .iter_mut()
            .find(|r| r.verify_id == verify_id && r.owner_window == owner_window)
        {
            entry.last_check = Some(outcome.clone());
            return Ok(entry.clone());
        }
        let mut updated = rec;
        updated.last_check = Some(outcome);
        Ok(updated)
    }
}

/// Open or reuse a NON-PRIVATE SFTP session for `host_id` (never reuses private-mode SFTP or SSH handles!).
pub async fn open_or_reuse_non_private_host_sftp(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    sftp: Arc<SftpManager>,
    host_id: &str,
) -> Result<(String, bool), String> {
    open_or_reuse_non_private_host_sftp_with_tofu(store, sessions, sftp, host_id, false).await
}

async fn open_or_reuse_non_private_host_sftp_with_tofu(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    sftp: Arc<SftpManager>,
    host_id: &str,
    accept_new_host_keys: bool,
) -> Result<(String, bool), String> {
    if let Some(existing_id) = sftp.find_non_private_sftp_session_for_host(host_id) {
        return Ok((existing_id, false));
    }
    let reuse_handle = sessions
        .get_non_private_ssh_handle_for_host(host_id)
        .map(|(_, _, h)| h);
    let prompt_req = if accept_new_host_keys {
        make_non_interactive_tofu_prompt_requester()
    } else {
        make_non_interactive_prompt_requester()
    };
    let req = SshConnectRequest {
        host_id: Some(host_id.to_string()),
        ..Default::default()
    };
    sftp.open_sftp_session(store, req, reuse_handle, prompt_req)
        .await
        .map(|info| (info.sftp_id, true))
        .map_err(|e| e.to_string())
}

#[allow(clippy::too_many_arguments)]
async fn precheck_single_host(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    sftp: Arc<SftpManager>,
    target: FrozenClusterTarget,
    display_name: String,
    remote_path: &str,
    spec: &ClusterPatchSpec,
    keep_open: bool,
    accept_new_host_keys: bool,
) -> Result<StoredPreparedHost, String> {
    let Some(ref host_id) = target.host_id else {
        return Err("target lacks host_id".into());
    };
    let (sftp_id, created_new) = open_or_reuse_non_private_host_sftp_with_tofu(
        store,
        sessions,
        Arc::clone(&sftp),
        host_id,
        accept_new_host_keys,
    )
    .await
    .map_err(|e| format!("SFTP open failed: {e}"))?;

    let inner: Result<StoredPreparedHost, String> = async {
        let snap = sftp
            .inspect_remote_target_for_safe_write(&sftp_id, remote_path, MAX_SAFE_INTEGRITY_BYTES)
            .await
            .map_err(|e| {
                let p = e.to_payload();
                format!("[{}] {}", p.code, p.detail)
            })?;
        let Some(old_bytes) = snap.bytes.clone() else {
            return Err(format!("remote file does not exist: {remote_path}"));
        };
        let old_str = String::from_utf8(old_bytes.clone())
            .map_err(|_| "remote file is not valid UTF-8 text".to_string())?;
        let (patched_str, replacements) = match spec {
            ClusterPatchSpec::Hunks { hunks } => apply_text_patches(&old_str, hunks)?,
            ClusterPatchSpec::FullContent { content } => (content.clone(), 1),
        };
        if patched_str.len() > MAX_SAFE_INTEGRITY_BYTES {
            return Err(format!(
                "[FILE_TOO_LARGE_FOR_SAFE_OVERWRITE] Patched content ({} bytes) exceeds safe integrity check limit ({MAX_SAFE_INTEGRITY_BYTES} bytes)",
                patched_str.len()
            ));
        }
        let diff = build_compact_diff_preview(&old_str, &patched_str, 45);
        let original_sha256 = snap
            .sha256
            .clone()
            .unwrap_or_else(|| sha256_hex_bytes(&old_bytes));
        let patched_bytes = patched_str.into_bytes();
        let patched_sha256 = sha256_hex_bytes(&patched_bytes);
        Ok(StoredPreparedHost {
            target,
            display_name,
            sftp_id: if created_new && !keep_open {
                None
            } else {
                Some(sftp_id.clone())
            },
            created_new_sftp: created_new && keep_open,
            snapshot: snap,
            original_bytes: old_bytes,
            patched_bytes,
            original_sha256,
            patched_sha256,
            replacements,
            diff,
            diff_group_index: 0,
        })
    }
    .await;

    if (inner.is_err() || !keep_open) && created_new {
        let _ = sftp.close_sftp_session(&sftp_id);
    }
    inner
}

#[allow(clippy::too_many_arguments)]
fn build_unified_patch_preview_text(
    remote_path: &str,
    strategy: ClusterStrategy,
    fail_fast: bool,
    do_backup: bool,
    verify_cmd: Option<&str>,
    rollback_on_verify_fail: bool,
    rollback_on_verify_timeout: bool,
    ready: &[StoredPreparedHost],
    failed_precheck: &[PreparedPatchFailedPrecheck],
    diff_groups: &[PreparedPatchDiffGroup],
) -> String {
    let strategy_str = match strategy {
        ClusterStrategy::Parallel => "parallel",
        ClusterStrategy::Canary => "canary",
        ClusterStrategy::Serial => "serial",
    };
    let host_lines: Vec<String> = ready
        .iter()
        .map(|p| {
            format!(
                "  - {}: {} B -> {} B ({} replacement(s))",
                p.display_name,
                p.original_bytes.len(),
                p.patched_bytes.len(),
                p.replacements
            )
        })
        .collect();
    let mut preview = format!(
        "File: {remote_path} ({} host(s), strategy={strategy_str}{})\nBackup: {}\n",
        ready.len(),
        if fail_fast { ", failFast" } else { "" },
        if do_backup {
            "enabled (hidden .flip-bak.*)"
        } else {
            "disabled"
        }
    );
    if let Some(vc) = verify_cmd {
        preview.push_str(&format!(
            "Verify: {vc} (rollbackOnFail={rollback_on_verify_fail}, rollbackOnTimeout={rollback_on_verify_timeout})\n"
        ));
    }
    preview.push_str(&format!("Targets:\n{}\n", host_lines.join("\n")));
    if !failed_precheck.is_empty() {
        preview.push_str(&format!(
            "Pre-check skipped ({} host(s) could not be read or matched; abortOnPrecheckFail=false)\n",
            failed_precheck.len()
        ));
    }
    if diff_groups.len() == 1 {
        preview.push_str(&format!(
            "\n(identical diff across all {} host(s))\n{}",
            ready.len(),
            diff_groups[0].diff
        ));
    } else {
        preview.push_str(&format!(
            "\n({} distinct diff group(s) across {} host(s) — all shown below)\n",
            diff_groups.len(),
            ready.len()
        ));
        for (g_idx, grp) in diff_groups.iter().enumerate() {
            preview.push_str(&format!(
                "\n=== Diff Group {}/{} ({} host(s): {}) ===\n{}\n",
                g_idx + 1,
                diff_groups.len(),
                grp.hosts.len(),
                grp.hosts.join(", "),
                grp.diff
            ));
        }
    }
    preview
}

fn make_skipped_patch_outcome(
    prep: &StoredPreparedHost,
    reason: String,
) -> ClusterPatchHostOutcome {
    ClusterPatchHostOutcome {
        host_id: prep.target.host_id.clone().unwrap_or_default(),
        host_label: prep.target.host_label.clone(),
        sftp_id: prep.sftp_id.clone().unwrap_or_default(),
        resolved_path: prep.snapshot.resolved_path.clone(),
        ok: false,
        status: ClusterPatchHostStatus::SkippedByFailFast,
        replacements: prep.replacements,
        bytes_written: 0,
        new_sha256: None,
        backup_path: None,
        verify_exit_code: None,
        verify_output: None,
        rolled_back: false,
        rollback_aborted_conflict: false,
        pending_verify_id: None,
        error: Some(reason),
    }
}

struct SingleHostApplyResult {
    outcome: ClusterPatchHostOutcome,
    rollback_entry: Option<RollbackHostEntry>,
    pending_verify: Option<PendingVerifyRecord>,
}

#[allow(clippy::too_many_arguments)]
async fn apply_and_verify_prepared_host(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    sftp: Arc<SftpManager>,
    write_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    frozen_set: Arc<FrozenTargetSet>,
    prep: StoredPreparedHost,
    actor: &ClusterActor,
    task_auth: Option<&ClusterTaskAuthorization>,
    cmd_hash: &str,
    write_caller: SftpWriteCaller,
    remote_path: &str,
    do_backup: bool,
    max_remote_backups: u8,
    verify_cmd: Option<String>,
    verify_exec_mode: ClusterExecMode,
    verify_timeout_secs: u64,
    rollback_on_verify_fail: bool,
    rollback_on_verify_timeout: bool,
    accept_new_host_keys: bool,
    owner_window: &str,
    task_id: &str,
    total_deadline: Option<Instant>,
) -> SingleHostApplyResult {
    let host_id = prep.target.host_id.clone().unwrap_or_default();
    let host_label = prep.target.host_label.clone();
    let target_path = if prep.snapshot.resolved_path.is_empty() {
        remote_path.to_string()
    } else {
        prep.snapshot.resolved_path.clone()
    };

    let close_if_new = |sid_opt: &Option<String>, created_new: bool| {
        if created_new && let Some(sid) = sid_opt {
            let _ = sftp.close_sftp_session(sid);
        }
    };

    // 1. Per-host pre-write re-check: frozen connection identity + live protection policy!
    //    For MCP clients, SFTP protection mode is already governed at MCP policy layer (and
    //    `sftp_write_file` / `broadcast_sftp_patch` checks PROD approval); we STILL strictly enforce
    //    connection identity drift for ALL actors, and enforce host protection + scoped task_auth
    //    for GUI actors (and MCP if target host protection tightened to StrictReadonly/Guarded).
    if let Err(drift) =
        verify_host_connection_identity_unchanged(&store, &prep.target.connection_identity)
    {
        close_if_new(&prep.sftp_id, prep.created_new_sftp);
        return SingleHostApplyResult {
            outcome: ClusterPatchHostOutcome {
                host_id,
                host_label,
                sftp_id: prep.sftp_id.unwrap_or_default(),
                resolved_path: target_path,
                ok: false,
                status: ClusterPatchHostStatus::BlockedByPolicy,
                replacements: prep.replacements,
                bytes_written: 0,
                new_sha256: None,
                backup_path: None,
                verify_exit_code: None,
                verify_output: None,
                rolled_back: false,
                rollback_aborted_conflict: false,
                pending_verify_id: None,
                error: Some(format!("[CONNECTION_IDENTITY_DRIFT] {drift}")),
            },
            rollback_entry: None,
            pending_verify: None,
        };
    }

    if let TargetPolicyDecision::Deny { code, reason } = evaluate_target_execution_policy(
        &store,
        &sessions,
        &frozen_set,
        &prep.target,
        ClusterOperationKind::SftpPatch,
        actor,
        ClusterExecMode::ExecOnly,
        task_auth,
        cmd_hash,
    ) {
        close_if_new(&prep.sftp_id, prep.created_new_sftp);
        return SingleHostApplyResult {
            outcome: ClusterPatchHostOutcome {
                host_id,
                host_label,
                sftp_id: prep.sftp_id.unwrap_or_default(),
                resolved_path: target_path,
                ok: false,
                status: ClusterPatchHostStatus::BlockedByPolicy,
                replacements: prep.replacements,
                bytes_written: 0,
                new_sha256: None,
                backup_path: None,
                verify_exit_code: None,
                verify_output: None,
                rolled_back: false,
                rollback_aborted_conflict: false,
                pending_verify_id: None,
                error: Some(format!("[{code}] {reason}")),
            },
            rollback_entry: None,
            pending_verify: None,
        };
    }

    // 2. Obtain SFTP channel (reuse prepared channel or open non-private channel)
    let (sftp_id, should_close_sftp) = if let Some(existing_sid) = prep.sftp_id.clone() {
        (existing_sid, prep.created_new_sftp)
    } else {
        match open_or_reuse_non_private_host_sftp_with_tofu(
            Arc::clone(&store),
            Arc::clone(&sessions),
            Arc::clone(&sftp),
            &host_id,
            accept_new_host_keys,
        )
        .await
        {
            Ok((sid, created)) => (sid, created),
            Err(e) => {
                return SingleHostApplyResult {
                    outcome: ClusterPatchHostOutcome {
                        host_id,
                        host_label,
                        sftp_id: String::new(),
                        resolved_path: target_path,
                        ok: false,
                        status: ClusterPatchHostStatus::WriteFailed,
                        replacements: prep.replacements,
                        bytes_written: 0,
                        new_sha256: None,
                        backup_path: None,
                        verify_exit_code: None,
                        verify_output: None,
                        rolled_back: false,
                        rollback_aborted_conflict: false,
                        pending_verify_id: None,
                        error: Some(format!("SFTP open failed: {e}")),
                    },
                    rollback_entry: None,
                    pending_verify: None,
                };
            }
        }
    };

    // 3. Checkpoint 2: Verify remote file did not change while approval/preview was pending
    if let Err(e) = sftp
        .verify_remote_snapshot_unchanged(
            &sftp_id,
            &prep.snapshot,
            "CONFLICT_MODIFIED_DURING_APPROVAL",
            MAX_SAFE_INTEGRITY_BYTES,
        )
        .await
    {
        if should_close_sftp {
            let _ = sftp.close_sftp_session(&sftp_id);
        }
        let payload = e.to_payload();
        let status = if payload.code == "CONFLICT_MODIFIED_DURING_APPROVAL" {
            ClusterPatchHostStatus::ConflictModifiedDuringApproval
        } else {
            ClusterPatchHostStatus::IntegrityCheckFailed
        };
        return SingleHostApplyResult {
            outcome: ClusterPatchHostOutcome {
                host_id,
                host_label,
                sftp_id,
                resolved_path: target_path,
                ok: false,
                status,
                replacements: prep.replacements,
                bytes_written: 0,
                new_sha256: None,
                backup_path: None,
                verify_exit_code: None,
                verify_output: None,
                rolled_back: false,
                rollback_aborted_conflict: false,
                pending_verify_id: None,
                error: Some(format!("[{}] {}", payload.code, payload.detail)),
            },
            rollback_entry: None,
            pending_verify: None,
        };
    }

    // 4. Atomic replacement (0600+EXCLUDE temp, hidden rotated backup, pre-replace check,
    //    posix_rename, post-replace SHA-256 verification, zero non-atomic fallback)
    let write_opts = SftpSafeWriteOptions {
        conflict_policy: SftpConflictPolicy::Overwrite,
        allow_non_atomic_fallback: false,
        allow_ownership_change: false,
        caller: write_caller,
        environment_override: None,
        expected_orig_mtime: prep.snapshot.mtime,
        expected_orig_size: Some(prep.snapshot.size),
        expected_orig_sha256: prep.snapshot.sha256.clone(),
        expect_not_exists: !prep.snapshot.existed,
        local_backup_data_dir: None,
        create_remote_backup: do_backup,
        max_remote_backups: max_remote_backups.max(1),
        follow_symlink_to_real_target: true,
        verify_after_replace: true,
    };

    let gui_task_authorized = matches!(
        actor,
        ClusterActor::HumanGui { owner_window: w }
            if task_auth.is_some_and(|a| a.is_valid_for(
                w,
                &frozen_set.target_set_hash,
                cmd_hash,
                ClusterExecMode::ExecOnly,
                &host_id,
            ))
    );
    let write_outcome = match sftp
        .safe_write_remote_bytes_for_cluster_task(
            &sftp_id,
            &target_path,
            &prep.patched_bytes,
            write_opts,
            gui_task_authorized,
        )
        .await
    {
        Ok(out) => out,
        Err(e) => {
            if should_close_sftp {
                let _ = sftp.close_sftp_session(&sftp_id);
            }
            let payload = e.to_payload();
            let status = match payload.code.as_str() {
                "CONFLICT_MODIFIED_BEFORE_REPLACE" => {
                    ClusterPatchHostStatus::ConflictModifiedBeforeReplace
                }
                "SFTP_REPLACE_OUTCOME_UNKNOWN" => ClusterPatchHostStatus::ReplaceOutcomeUnknown,
                "SFTP_POST_WRITE_VERIFY_FAILED" => ClusterPatchHostStatus::PostVerifyFailed,
                "SFTP_ATOMIC_REPLACE_UNSUPPORTED" | "SFTP_NON_ATOMIC_FORBIDDEN" => {
                    ClusterPatchHostStatus::AtomicReplaceUnsupported
                }
                "SFTP_OWNERSHIP_PRESERVE_FAILED" => ClusterPatchHostStatus::OwnershipPreserveFailed,
                _ => ClusterPatchHostStatus::WriteFailed,
            };
            let err_text = format!("[{}] {}", payload.code, payload.detail);

            // Hard invariant (Rev.2.1): On `SFTP_REPLACE_OUTCOME_UNKNOWN`, NEVER retry, NEVER
            // auto-rollback, NEVER push into RollbackRecord — create lightweight PendingVerifyRecord!
            let pending_verify = if status == ClusterPatchHostStatus::ReplaceOutcomeUnknown {
                Some(PendingVerifyRecord {
                    verify_id: new_uuid_v7(),
                    task_id: task_id.to_string(),
                    owner_window: owner_window.to_string(),
                    created_at: now_iso_utc(),
                    host_id: host_id.clone(),
                    host_label: host_label.clone(),
                    environment: prep.target.environment,
                    connection_identity: prep.target.connection_identity.clone(),
                    resolved_path: target_path.clone(),
                    original_sha256: prep.original_sha256.clone(),
                    written_sha256: prep.patched_sha256.clone(),
                    error_detail: err_text.clone(),
                    last_check: None,
                })
            } else {
                None
            };

            return SingleHostApplyResult {
                outcome: ClusterPatchHostOutcome {
                    host_id,
                    host_label,
                    sftp_id,
                    resolved_path: target_path,
                    ok: false,
                    status,
                    replacements: prep.replacements,
                    bytes_written: 0,
                    new_sha256: None,
                    backup_path: None,
                    verify_exit_code: None,
                    verify_output: None,
                    rolled_back: false,
                    rollback_aborted_conflict: false,
                    pending_verify_id: None,
                    error: Some(err_text),
                },
                rollback_entry: None,
                pending_verify,
            };
        }
    };

    let resolved_after = write_outcome.resolved_path.clone();
    let bytes_written = write_outcome.bytes_written;
    let saved_backup_path = write_outcome.remote_backup_path.clone();
    let written_sha256 = write_outcome
        .new_sha256
        .clone()
        .unwrap_or_else(|| prep.patched_sha256.clone());

    // 5. Optional `verifyCommand` execution (strictly separating explicit non-zero exit vs timeout/unknown!)
    enum VerifyOutcome {
        Passed,
        ExplicitFail { error: String },
        TimedOutOrUnknown { error: String },
    }

    let mut verify_exit_code: Option<i32> = None;
    let mut verify_output: Option<String> = None;
    let verify_result = if let Some(vcmd) = verify_cmd {
        let base_verify_timeout = Duration::from_secs(verify_timeout_secs.clamp(2, 300));
        let eff_verify_timeout = if let Some(dl) = total_deadline {
            let now = Instant::now();
            if now >= dl {
                None
            } else {
                Some(base_verify_timeout.min(dl.saturating_duration_since(now)))
            }
        } else {
            Some(base_verify_timeout)
        };
        if let Some(v_timeout) = eff_verify_timeout {
            let vres = run_patch_verify_command(
                Arc::clone(&store),
                Arc::clone(&sessions),
                Arc::clone(&write_locks),
                &host_id,
                actor,
                &vcmd,
                verify_exec_mode,
                v_timeout,
                accept_new_host_keys,
            )
            .await;
            verify_exit_code = vres.exit_code;
            verify_output = Some(if vres.stderr.trim().is_empty() {
                vres.stdout.clone()
            } else if vres.stdout.trim().is_empty() {
                vres.stderr.clone()
            } else {
                format!("{}\n{}", vres.stdout.trim_end(), vres.stderr.trim())
            });
            match vres.status {
                ClusterHostStatus::Succeeded => VerifyOutcome::Passed,
                ClusterHostStatus::Failed => VerifyOutcome::ExplicitFail {
                    error: vres.error.unwrap_or_else(|| {
                        format!("verifyCommand exited with code {:?}", vres.exit_code)
                    }),
                },
                ClusterHostStatus::TimedOut
                | ClusterHostStatus::OutcomeUnknown
                | ClusterHostStatus::CompletedMissingExit
                | ClusterHostStatus::CancelledOutcomeUnknown => VerifyOutcome::TimedOutOrUnknown {
                    error: vres
                        .error
                        .unwrap_or_else(|| "verifyCommand timed out or outcome unknown".into()),
                },
                other => VerifyOutcome::TimedOutOrUnknown {
                    error: vres.error.unwrap_or_else(|| {
                        format!("verifyCommand did not complete cleanly ({other:?})")
                    }),
                },
            }
        } else {
            VerifyOutcome::TimedOutOrUnknown {
                error: "overall cluster patch time budget exceeded before running verifyCommand"
                    .into(),
            }
        }
    } else {
        VerifyOutcome::Passed
    };

    let (should_auto_rollback, base_status, mut final_error) = match verify_result {
        VerifyOutcome::Passed => (false, ClusterPatchHostStatus::Patched, None),
        VerifyOutcome::ExplicitFail { error } => (
            rollback_on_verify_fail,
            ClusterPatchHostStatus::VerifyFailed,
            Some(error),
        ),
        VerifyOutcome::TimedOutOrUnknown { error } => (
            rollback_on_verify_timeout,
            ClusterPatchHostStatus::VerifyOutcomeUnknown,
            Some(error),
        ),
    };

    let mut rolled_back = false;
    let mut rollback_aborted_conflict = false;
    let mut final_status = base_status;

    if should_auto_rollback {
        let expected_written_snap = RemoteFileSnapshot {
            resolved_path: resolved_after.clone(),
            existed: true,
            bytes: None,
            sha256: Some(written_sha256.clone()),
            mtime: write_outcome.new_mtime,
            size: write_outcome.new_size,
            permissions: None,
            uid: None,
            gid: None,
        };
        match sftp
            .verify_remote_snapshot_unchanged(
                &sftp_id,
                &expected_written_snap,
                "ROLLBACK_ABORTED_CONFLICT",
                MAX_SAFE_INTEGRITY_BYTES,
            )
            .await
        {
            Err(e) => {
                let p = e.to_payload();
                if p.code == "ROLLBACK_ABORTED_CONFLICT" {
                    rollback_aborted_conflict = true;
                    final_status = ClusterPatchHostStatus::RollbackAbortedConflict;
                    final_error = Some(format!(
                        "{}; rollback aborted because remote file was modified externally after patch (backup preserved): {}",
                        final_error.unwrap_or_default(),
                        p.detail
                    ));
                } else {
                    final_status = ClusterPatchHostStatus::RollbackFailed;
                    final_error = Some(format!(
                        "{}; pre-rollback check failed: [{}] {}",
                        final_error.unwrap_or_default(),
                        p.code,
                        p.detail
                    ));
                }
            }
            Ok(()) => {
                let rb_opts = SftpSafeWriteOptions {
                    conflict_policy: SftpConflictPolicy::Overwrite,
                    allow_non_atomic_fallback: false,
                    allow_ownership_change: false,
                    caller: write_caller,
                    environment_override: None,
                    expected_orig_mtime: None,
                    expected_orig_size: Some(write_outcome.new_size),
                    expected_orig_sha256: Some(written_sha256.clone()),
                    expect_not_exists: false,
                    local_backup_data_dir: None,
                    create_remote_backup: false,
                    max_remote_backups: max_remote_backups.max(1),
                    follow_symlink_to_real_target: true,
                    verify_after_replace: true,
                };
                match sftp
                    .safe_write_remote_bytes_for_cluster_task(
                        &sftp_id,
                        &resolved_after,
                        &prep.original_bytes,
                        rb_opts,
                        gui_task_authorized,
                    )
                    .await
                {
                    Ok(_) => {
                        rolled_back = true;
                        final_status = ClusterPatchHostStatus::RolledBackSingleHost;
                    }
                    Err(e) => {
                        let p = e.to_payload();
                        if p.code == "CONFLICT_MODIFIED_BEFORE_REPLACE" {
                            rollback_aborted_conflict = true;
                            final_status = ClusterPatchHostStatus::RollbackAbortedConflict;
                            final_error = Some(format!(
                                "{}; rollback aborted because remote file changed before rollback replace (backup preserved): {}",
                                final_error.unwrap_or_default(),
                                p.detail
                            ));
                        } else {
                            final_status = ClusterPatchHostStatus::RollbackFailed;
                            final_error = Some(format!(
                                "{}; atomic rollback failed: [{}] {}",
                                final_error.unwrap_or_default(),
                                p.code,
                                p.detail
                            ));
                        }
                    }
                }
            }
        }
    }

    if should_close_sftp {
        let _ = sftp.close_sftp_session(&sftp_id);
    }

    // Only keep a RollbackHostEntry when our new content actually remains on the remote host
    // (i.e., NOT already rolled back and NOT externally conflicted).
    let rollback_entry = if !rolled_back && !rollback_aborted_conflict {
        Some(RollbackHostEntry {
            host_id: host_id.clone(),
            host_label: host_label.clone(),
            environment: prep.target.environment,
            connection_identity: prep.target.connection_identity,
            resolved_path: resolved_after.clone(),
            original_sha256: prep.original_sha256,
            written_sha256: written_sha256.clone(),
            written_size: write_outcome.new_size,
            written_mtime: write_outcome.new_mtime,
            original_size_bytes: prep.original_bytes.len(),
            backup_path: saved_backup_path.clone(),
            original_bytes: prep.original_bytes,
            has_in_memory_bytes: true,
            rolled_back: false,
            rolled_back_at: None,
        })
    } else {
        None
    };

    SingleHostApplyResult {
        outcome: ClusterPatchHostOutcome {
            host_id,
            host_label,
            sftp_id,
            resolved_path: resolved_after,
            ok: final_status == ClusterPatchHostStatus::Patched,
            status: final_status,
            replacements: prep.replacements,
            bytes_written,
            new_sha256: Some(written_sha256),
            backup_path: saved_backup_path,
            verify_exit_code,
            verify_output,
            rolled_back,
            rollback_aborted_conflict,
            pending_verify_id: None,
            error: final_error,
        },
        rollback_entry,
        pending_verify: None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_patch_verify_command(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    write_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    host_id: &str,
    actor: &ClusterActor,
    vcmd: &str,
    mode: ClusterExecMode,
    timeout: Duration,
    accept_new_host_keys: bool,
) -> crate::cluster::exec::SingleExecOutput {
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let submitted = AtomicBool::new(false);
    let input_actor = match actor {
        ClusterActor::HumanGui { .. } => SessionInputActor::AutomatedGui,
        ClusterActor::McpClient { .. } => SessionInputActor::McpClient,
    };

    // Interactive PTY path (preserves legacy MCP broadcast_sftp_patch verifyCommand compatibility)
    if mode == ClusterExecMode::InteractivePty {
        let existing_sid = sessions
            .list_sessions()
            .into_iter()
            .find(|s| {
                s.host_id.as_deref() == Some(host_id)
                    && matches!(s.state, SessionState::Running)
                    && !s.private_mode
            })
            .map(|s| s.session_id);

        if let Some(sid) = existing_sid {
            let lock = {
                let mut map = write_locks.lock().unwrap();
                Arc::clone(
                    map.entry(sid.clone())
                        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
                )
            };
            return run_pty_marker_command(
                sessions,
                lock,
                &sid,
                vcmd,
                input_actor,
                timeout,
                16 * 1024,
                true,
                cancel_rx,
                &submitted,
            )
            .await;
        }
    }

    // Preferred Exec path: reuse existing non-private SSH handle or open temporary non-interactive handle
    let verify_deadline = Instant::now() + timeout;
    let mut temp_handle = None;
    let ssh_handle = if let Some((_, _, h)) = sessions.get_non_private_ssh_handle_for_host(host_id)
    {
        h
    } else {
        match dial_non_interactive_ssh_handle(
            Arc::clone(&store),
            host_id,
            "cluster-verify",
            verify_deadline,
            cancel_rx.clone(),
            accept_new_host_keys && matches!(actor, ClusterActor::HumanGui { .. }),
        )
        .await
        {
            Ok(auth) => {
                let h = Arc::new(auth.handle);
                temp_handle = Some((Arc::clone(&h), auth.chain_guard));
                h
            }
            Err(err) => {
                let (status, msg) = match err {
                    DialSshError::TimedOut(m) => (
                        ClusterHostStatus::TimedOut,
                        format!("timed out connecting for verifyCommand: {m}"),
                    ),
                    DialSshError::NeedsManualAuth(m) => (
                        ClusterHostStatus::NeedsManualAuth,
                        format!("manual auth required for verifyCommand: {m}"),
                    ),
                    DialSshError::Cancelled => (
                        ClusterHostStatus::CancelledBeforeStart,
                        "verifyCommand dial cancelled".into(),
                    ),
                    DialSshError::Failed(m) => (
                        ClusterHostStatus::ConnectFailed,
                        format!("failed to connect for verifyCommand: {m}"),
                    ),
                };
                return crate::cluster::exec::SingleExecOutput {
                    status,
                    channel_used: crate::cluster::ClusterChannelUsed::None,
                    exit_code: None,
                    exit_signal: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    truncated: false,
                    raw_compare_hash: String::new(),
                    duration_ms: 0,
                    error: Some(msg),
                };
            }
        }
    };

    let remaining_timeout = verify_deadline.saturating_duration_since(Instant::now());
    if remaining_timeout.is_zero() {
        if let Some((temp_h, guard)) = temp_handle {
            let _ = tokio::time::timeout(
                Duration::from_millis(300),
                temp_h.disconnect(russh::Disconnect::ByApplication, "verify timeout", "en"),
            )
            .await;
            drop(guard);
        }
        return crate::cluster::exec::SingleExecOutput {
            status: ClusterHostStatus::TimedOut,
            channel_used: crate::cluster::ClusterChannelUsed::None,
            exit_code: None,
            exit_signal: None,
            stdout: String::new(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            truncated: false,
            raw_compare_hash: String::new(),
            duration_ms: 0,
            error: Some("verifyCommand timeout exhausted during SSH connect".into()),
        };
    }

    let out = run_ssh_exec_command(
        &ssh_handle,
        vcmd,
        remaining_timeout,
        16 * 1024,
        true,
        cancel_rx,
        &submitted,
    )
    .await;

    if let Some((temp_h, guard)) = temp_handle {
        let _ = tokio::time::timeout(
            Duration::from_millis(300),
            temp_h.disconnect(russh::Disconnect::ByApplication, "verify done", "en"),
        )
        .await;
        drop(guard);
    }

    out
}

fn split_remote_parent_and_basename(path: &str) -> FlipResult<(String, String)> {
    let trimmed = path.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') || trimmed.contains('\0') {
        return Err(FlipError::InvalidArgument(
            "remote path must be a non-empty absolute path".into(),
        ));
    }
    if trimmed.split('/').any(|seg| seg == "..") {
        return Err(FlipError::InvalidArgument(
            "remote path must not contain '..' segments".into(),
        ));
    }
    let clean = trimmed.trim_end_matches('/');
    if clean.is_empty() {
        return Err(FlipError::InvalidArgument(
            "remote path cannot be root '/'".into(),
        ));
    }
    let (parent, base) = match clean.rsplit_once('/') {
        Some(("", name)) => ("/".to_string(), name.to_string()),
        Some((p, name)) => (p.to_string(), name.to_string()),
        None => ("/".to_string(), clean.to_string()),
    };
    if base.is_empty() || base == "." || base == ".." {
        return Err(FlipError::InvalidArgument(
            "remote path basename is invalid".into(),
        ));
    }
    Ok((parent, base))
}

/// Validates that `backup_path` is a genuine hidden `.flip-bak.<basename>.*` sibling of `target_path`.
pub fn validate_remote_backup_matches_target(
    target_path: &str,
    backup_path: &str,
) -> FlipResult<()> {
    let (t_parent, t_base) = split_remote_parent_and_basename(target_path)?;
    let (b_parent, b_base) = split_remote_parent_and_basename(backup_path)?;
    if t_parent != b_parent {
        return Err(FlipError::InvalidArgument(
            "backup file must reside in the same directory as target file".into(),
        ));
    }
    let expected_prefix = format!(".flip-bak.{t_base}.");
    if !b_base.starts_with(&expected_prefix) || b_base.len() <= expected_prefix.len() {
        return Err(FlipError::InvalidArgument(format!(
            "backup filename '{b_base}' does not match expected '{expected_prefix}*'"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;

    #[test]
    fn remote_backup_path_validator_enforces_same_dir_and_prefix() {
        validate_remote_backup_matches_target(
            "/etc/nginx/nginx.conf",
            "/etc/nginx/.flip-bak.nginx.conf.1735100000.abcd1234",
        )
        .unwrap();

        assert!(
            validate_remote_backup_matches_target(
                "/etc/nginx/nginx.conf",
                "/tmp/.flip-bak.nginx.conf.1735100000.abcd1234",
            )
            .is_err()
        );
        assert!(
            validate_remote_backup_matches_target(
                "/etc/nginx/nginx.conf",
                "/etc/nginx/.flip-bak.other.conf.1735100000.abcd1234",
            )
            .is_err()
        );
        assert!(
            validate_remote_backup_matches_target(
                "/etc/nginx/nginx.conf",
                "/etc/nginx/../.flip-bak.nginx.conf.1735100000.abcd1234",
            )
            .is_err()
        );
    }

    #[test]
    fn persisted_rollback_index_survives_restart_with_zero_raw_bytes_in_sqlite() {
        let dir = std::env::temp_dir().join(format!("flip-rb-persist-{}", new_uuid_v7()));
        let paths = FlipPaths::from_data_dir(dir.clone());
        let kc: Arc<dyn crate::keychain::KeychainBackend> = Arc::new(InMemoryKeychain::default());
        let store = Arc::new(Store::open(&paths, Arc::clone(&kc)).unwrap());

        let secret_sentinel = b"UNIQUE_ORIGINAL_CONFIG_PAYLOAD_NEVER_IN_SQLITE_9999";
        let mgr1 = ClusterPatchManager::default();
        mgr1.attach_store(Arc::clone(&store));

        let entry = || RollbackHostEntry {
            host_id: "host-1".into(),
            host_label: "web-01".into(),
            environment: HostEnvironment::Prod,
            connection_identity: ConnectionIdentitySnapshot {
                host_id: Some("host-1".into()),
                address: Some("10.0.0.1".into()),
                port: Some(22),
                username: Some("ops".into()),
                identity_id: None,
                ssh_key_id: None,
                host_key_alias: None,
                strict_host_key_checking: true,
                host_chain_id: None,
                chain_hops: vec![],
                proxy_type: None,
                proxy_host: None,
                proxy_port: None,
                proxy_username: None,
                proxy_command: None,
                session_id: None,
                ssh_generation: None,
                identity_hash: "hash-1".into(),
            },
            resolved_path: "/etc/nginx/nginx.conf".into(),
            original_sha256: sha256_hex_bytes(secret_sentinel),
            written_sha256: sha256_hex_bytes(b"new-content"),
            written_size: 11,
            written_mtime: Some(1700000000),
            original_size_bytes: secret_sentinel.len(),
            backup_path: Some("/etc/nginx/.flip-bak.nginx.conf.1700000001.deadbeef".into()),
            original_bytes: secret_sentinel.to_vec(),
            has_in_memory_bytes: true,
            rolled_back: false,
            rolled_back_at: None,
        };

        let rb_id = mgr1
            .commit_rollback_batch(
                None,
                "task-1".into(),
                "main".into(),
                RollbackInitiator::HumanGui {
                    owner_window: "main".into(),
                },
                "/etc/nginx/nginx.conf".into(),
                vec![entry()],
            )
            .expect("rollback id");

        let live = mgr1.list_rollbacks_for_window("main");
        assert_eq!(live.len(), 1);
        assert!(live[0].has_in_memory_bytes);
        assert!(live[0].persisted);

        // Verify zero raw file bytes leaked into SQLite
        let db_bytes = std::fs::read(&paths.db_path).unwrap();
        assert!(
            !db_bytes
                .windows(secret_sentinel.len())
                .any(|w| w == secret_sentinel)
        );

        // Simulate app restart with a brand new ClusterPatchManager hydrated from the same Store
        let mgr2 = ClusterPatchManager::default();
        mgr2.attach_store(Arc::clone(&store));
        let hydrated = mgr2.list_rollbacks_for_window("main");
        assert_eq!(hydrated.len(), 1);
        assert_eq!(hydrated[0].rollback_id, rb_id);
        assert!(!hydrated[0].has_in_memory_bytes);
        assert!(hydrated[0].persisted);
        assert_eq!(hydrated[0].remaining_rollbackable_count, 1);
        assert_eq!(
            hydrated[0].hosts[0].backup_path.as_deref(),
            Some("/etc/nginx/.flip-bak.nginx.conf.1700000001.deadbeef")
        );

        store
            .conn_lock()
            .execute_batch("PRAGMA query_only=ON")
            .unwrap();
        let volatile_id = mgr1
            .commit_rollback_batch(
                None,
                "task-2".into(),
                "main".into(),
                RollbackInitiator::HumanGui {
                    owner_window: "main".into(),
                },
                "/etc/nginx/nginx.conf".into(),
                vec![entry()],
            )
            .expect("rollback id");

        let volatile = mgr1
            .list_rollbacks_for_window("main")
            .into_iter()
            .find(|row| row.rollback_id == volatile_id)
            .unwrap();
        assert!(volatile.has_in_memory_bytes);
        assert!(
            !volatile.persisted,
            "failed SQLite insert must not advertise restart recovery"
        );
        store
            .conn_lock()
            .execute_batch("PRAGMA query_only=OFF")
            .unwrap();
        assert!(mgr1.persist_rollback_index("other", &volatile_id).is_err());
        mgr1.persist_rollback_index("main", &volatile_id).unwrap();
        let restarted = ClusterPatchManager::default();
        restarted.attach_store(store);
        assert_eq!(restarted.list_rollbacks_for_window("main").len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
