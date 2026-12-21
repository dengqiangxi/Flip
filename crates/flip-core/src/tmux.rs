//! Remote `tmux` session discovery, identity verification, and lifecycle management (v0.6.0 Rev.2).
//!
//! Core security & reliability invariants:
//! - Discovery and control operations run exclusively over independent SSH `exec` channels
//!   (`cluster::exec::run_ssh_exec_command`), NEVER injecting commands into an interactive PTY.
//! - Input validation enforces BOTH shell safety (POSIX single-quote escaping) AND `tmux`-layer
//!   syntax safety (disallowing `.` in created/renamed session names so `tmux` does not silently
//!   rewrite them to `_`, disallowing `#` in `-c` / `-n` to block `format_expand_time` `#(...)`
//!   command execution, restricting `binary_path` to host-configured `tmux` paths only, and never
//!   accepting arbitrary initial shell commands on `create_tmux_session`).
//! - Target identity combines Flip's `ConnectionIdentitySnapshot` hash with `tmux` server/session
//!   identity (`socket_name`, `server_pid`, `server_start_time`, `$session_id`, `session_created`)
//!   so reconnects and kills never hit a recreated same-name session or restarted server's `$0`.
//! - `StrictReadonly` hosts allow ONLY the fixed built-in read-only discovery probe (D1=B); all
//!   attach/create/rename/detach/kill operations are strictly denied in Rust.
//! - Ambiguous exec outcomes (`TimedOut`, `CompletedMissingExit`, `CancelledOutcomeUnknown`,
//!   `OutcomeUnknown`) map explicitly to `TmuxOpStatus::OutcomeUnknown` with zero auto-retry.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use russh::client;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::cluster::exec::{DialSshError, dial_non_interactive_ssh_handle, run_ssh_exec_command};
use crate::cluster::{ClusterHostStatus, ConnectionIdentitySnapshot};
use crate::error::{FlipError, FlipResult};
use crate::redact::redact_text;
use crate::session::{SessionKind, SessionManager, SessionState};
use crate::ssh::client::{FlipSshHandler, JumpChainGuard};
use crate::store::entities::{HostProtectionMode, TmuxHostConfig};
use crate::store::{Store, now_iso_utc};

/// Maximum stdout/stderr capture per discovery snapshot (256 KiB).
/// When truncated, the inventory is marked `incomplete = true` and destructive ops are blocked.
pub const MAX_TMUX_DISCOVER_BYTES: usize = 256 * 1024;
/// Maximum stdout/stderr capture per control command (32 KiB).
pub const MAX_TMUX_CONTROL_BYTES: usize = 32 * 1024;
/// Default discovery timeout.
pub const DEFAULT_TMUX_DISCOVER_TIMEOUT: Duration = Duration::from_secs(8);
/// Default control command timeout.
pub const DEFAULT_TMUX_CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
/// Default fast identity probe timeout (pre-reconnect / post-exit liveness).
pub const DEFAULT_TMUX_IDENTITY_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

const NOT_FOUND_MARKER: &str = "__FLIP_TMUX_NOT_FOUND__";
const SECTION_VERSION: &str = "__FLIP_TMUX_VERSION__";
const SECTION_SESSIONS: &str = "__FLIP_TMUX_SESSIONS__";
const SECTION_WINDOWS: &str = "__FLIP_TMUX_WINDOWS__";
const SECTION_PANES: &str = "__FLIP_TMUX_PANES__";
const SECTION_CLIENTS: &str = "__FLIP_TMUX_CLIENTS__";
const SECTION_ERR: &str = "__FLIP_TMUX_ERR__";
/// Printable ASCII field delimiter guaranteed never to be sanitized to `_` by `tmux` under
/// non-interactive OpenSSH `LC_ALL=C` / `POSIX` locales (whereas `0x1F` and `\t` are sanitized).
/// Contains `:` which tmux forbids in session names, and zero awk/regex/shell metacharacters.
const FIELD_SEP: &str = "::FLIP_SEP::";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TmuxIdentityStrength {
    /// Has `server_pid` + `server_start_time` + `session_id` + `session_created` (`tmux >= 2.1`).
    Strong,
    /// Legacy `tmux` (`< 2.1`) missing `#{pid}` / `#{start_time}`; unattended auto-reconnect disabled.
    WeakLegacyTmux,
}

/// Immutable target identity binding a Flip tab or destructive op to one exact remote `tmux` session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxSessionIdentity {
    pub connection_identity_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_pid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_start_time: Option<i64>,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_created: Option<i64>,
    pub session_name: String,
    pub identity_strength: TmuxIdentityStrength,
}

impl TmuxSessionIdentity {
    pub fn matches_live(&self, live: &TmuxSessionIdentity) -> bool {
        if self.connection_identity_hash != live.connection_identity_hash {
            return false;
        }
        if self.socket_name != live.socket_name {
            return false;
        }
        if self.session_id != live.session_id {
            return false;
        }
        match (self.session_created, live.session_created) {
            (Some(a), Some(b)) if a == b => {}
            _ => return false,
        }
        if self.identity_strength == TmuxIdentityStrength::Strong {
            match (
                self.server_pid,
                live.server_pid,
                self.server_start_time,
                live.server_start_time,
            ) {
                (Some(p1), Some(p2), Some(t1), Some(t2)) if p1 == p2 && t1 == t2 => true,
                _ => false,
            }
        } else {
            // Weak legacy tmux identity cannot prove server continuity across disconnects.
            false
        }
    }

    /// Live verification for explicit human-initiated actions (manual initial attach from drawer
    /// or live mutation on legacy `tmux < 2.1`): requires `matches_live` when Strong, or exact
    /// connection hash + socket + `$id` + `session_created` + `session_name` when WeakLegacyTmux.
    /// NEVER used for unattended auto-reconnect or workspace restore (v0.6.0 CR P1-05).
    pub fn matches_live_manual(&self, live: &TmuxSessionIdentity) -> bool {
        if self.identity_strength == TmuxIdentityStrength::Strong {
            self.matches_live(live)
        } else {
            self.connection_identity_hash == live.connection_identity_hash
                && self.socket_name == live.socket_name
                && self.session_id == live.session_id
                && self.session_created == live.session_created
                && self.session_name == live.session_name
        }
    }
}

/// Distinguishes explicit human selection from unattended recovery/workspace restore so legacy
/// tmux (< 2.1) can be manually attached while auto-recovery strictly requires frozen Strong identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TmuxAttachIntent {
    /// Human picked a session explicitly in the tmux drawer or triggered host auto-attach.
    #[default]
    ManualInitial,
    /// Restoring a persisted workspace tab or manually clicking reconnect on an existing tab.
    WorkspaceRestore,
    /// Unattended automatic reconnect (network drop retry or sleep/wake recovery).
    AutoReconnect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TmuxPostExitState {
    #[default]
    Active,
    /// Verified via pre-disconnect identity probe on the same SSH handle: session is still alive.
    DetachedAlive,
    /// Verified via pre-disconnect probe: session no longer exists (or exited / `destroy-unattached`).
    SessionEnded,
    /// Could not verify remote status (probe timed out, server dropped transport, or weak legacy tmux).
    Unknown,
}

/// Request payload carried on `SshConnectRequest.tmux_attach` when opening/reconnecting a tmux tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxAttachConfig {
    pub session_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Optional target window ID (`@N`). Ignored when `read_only = true` to avoid mutating shared active window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    /// Read-only observer attach (`tmux attach-session -r [-E]`). Independent of `HostProtectionMode`,
    /// Flip Rust also blocks all terminal input on this session. Never permitted on `StrictReadonly` hosts (D1=B).
    #[serde(default)]
    pub read_only: bool,
    /// When `true` (explicit host `AttachOrCreate` on non-protected hosts), uses `new-session -A`
    /// on initial connect only; reconnects still verify frozen identity and never silently recreate.
    #[serde(default)]
    pub create_if_missing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_identity: Option<TmuxSessionIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmux_version: Option<(u32, u32)>,
    #[serde(default)]
    pub intent: TmuxAttachIntent,
}

/// Runtime metadata exposed on `SessionInfo` / `SessionEvent` for a `tmux`-attached Flip tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxSessionBinding {
    pub session_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_name: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<TmuxSessionIdentity>,
    #[serde(default)]
    pub post_exit_state: TmuxPostExitState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_exit_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmux_version: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxCapabilities {
    pub supports_start_dir: bool,
    pub supports_strong_identity: bool,
    pub supports_attach_no_env: bool,
    pub supports_exact_name_prefix: bool,
    pub supports_passthrough: bool,
}

impl TmuxCapabilities {
    pub fn from_version(version: Option<(u32, u32)>) -> Self {
        let Some((maj, min)) = version else {
            return Self {
                supports_start_dir: false,
                supports_strong_identity: false,
                supports_attach_no_env: false,
                supports_exact_name_prefix: false,
                supports_passthrough: false,
            };
        };
        let ge = |tmaj: u32, tmin: u32| (maj, min) >= (tmaj, tmin);
        Self {
            supports_start_dir: ge(1, 9),
            supports_strong_identity: ge(2, 1),
            supports_attach_no_env: ge(2, 1),
            supports_exact_name_prefix: ge(2, 1),
            supports_passthrough: ge(3, 3),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TmuxTransportSource {
    ReusedSession,
    OnDemandSsh,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxPaneInfo {
    pub id: String,
    pub index: u32,
    pub active: bool,
    pub current_command: String,
    pub current_path: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub width: u32,
    pub height: u32,
    pub dead: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxWindowInfo {
    pub id: String,
    pub index: u32,
    pub name: String,
    pub active: bool,
    pub panes_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<String>,
    pub panes: Vec<TmuxPaneInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxClientInfo {
    pub tty: String,
    pub session_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub width: u32,
    pub height: u32,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_epoch_secs: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxSessionInfo {
    pub id: String,
    pub name: String,
    pub windows_count: u32,
    pub attached_clients: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_epoch_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_epoch_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    pub identity: TmuxSessionIdentity,
    pub windows: Vec<TmuxWindowInfo>,
    pub clients: Vec<TmuxClientInfo>,
    pub flip_attached_session_ids: Vec<String>,
}

/// Best-effort single-exec snapshot of a remote host's `tmux` server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxHostInventory {
    pub host_id: String,
    pub host_label: String,
    pub environment: String,
    pub protection_mode: HostProtectionMode,
    pub installed: bool,
    pub server_running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_raw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_major_minor: Option<(u32, u32)>,
    pub capabilities: TmuxCapabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_pid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_start_time: Option<i64>,
    pub connection_identity_hash: String,
    pub sessions: Vec<TmuxSessionInfo>,
    pub total_clients: usize,
    pub truncated: bool,
    /// True when output hit the 256 KiB cap or snapshot parsing detected truncated sections.
    /// Destructive operations MUST NOT execute based on an incomplete snapshot.
    pub incomplete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub collected_at: String,
    pub transport_source: TmuxTransportSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TmuxOpStatus {
    Succeeded,
    Failed,
    OutcomeUnknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxOpResult {
    pub status: TmuxOpStatus,
    pub outcome_unknown: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_identity: Option<TmuxSessionIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxDiscoverRequest {
    pub host_id: String,
    /// Optional explicit Flip session ID (e.g. when opening the drawer inside a private tab).
    #[serde(default)]
    pub source_session_id: Option<String>,
    #[serde(default)]
    pub socket_name: Option<String>,
    #[serde(default)]
    pub on_demand_connect: bool,
    #[serde(default)]
    pub accept_new_host_keys: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxCreateSessionRequest {
    pub host_id: String,
    #[serde(default)]
    pub source_session_id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub window_name: Option<String>,
    #[serde(default)]
    pub start_dir: Option<String>,
    #[serde(default)]
    pub socket_name: Option<String>,
    #[serde(default)]
    pub on_demand_connect: bool,
    #[serde(default)]
    pub accept_new_host_keys: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxRenameSessionRequest {
    pub host_id: String,
    #[serde(default)]
    pub source_session_id: Option<String>,
    pub expected_identity: TmuxSessionIdentity,
    pub new_name: String,
    #[serde(default)]
    pub on_demand_connect: bool,
    #[serde(default)]
    pub accept_new_host_keys: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxCreateWindowRequest {
    pub host_id: String,
    #[serde(default)]
    pub source_session_id: Option<String>,
    pub expected_identity: TmuxSessionIdentity,
    #[serde(default)]
    pub window_name: Option<String>,
    #[serde(default)]
    pub start_dir: Option<String>,
    #[serde(default)]
    pub on_demand_connect: bool,
    #[serde(default)]
    pub accept_new_host_keys: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxDetachClientRequest {
    pub host_id: String,
    #[serde(default)]
    pub source_session_id: Option<String>,
    pub client_tty: String,
    #[serde(default)]
    pub socket_name: Option<String>,
    /// When `true`, `socket_name` (including `None` for the default socket) is frozen from the
    /// loaded inventory and MUST NOT silently re-inherit a changed host/group socket (CR P1-02).
    #[serde(default)]
    pub socket_frozen: bool,
    #[serde(default)]
    pub expected_connection_identity_hash: Option<String>,
    #[serde(default)]
    pub on_demand_connect: bool,
    #[serde(default)]
    pub accept_new_host_keys: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxKillSessionRequest {
    pub host_id: String,
    #[serde(default)]
    pub source_session_id: Option<String>,
    pub expected_identity: TmuxSessionIdentity,
    /// Must match live `session_name` unless renamed (verified alongside immutable `$id` + server identity).
    pub confirm_session_name: String,
    #[serde(default)]
    pub on_demand_connect: bool,
    #[serde(default)]
    pub accept_new_host_keys: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TmuxIdentityProbeResult {
    Found {
        identity: TmuxSessionIdentity,
        attached_clients: u32,
        version: Option<(u32, u32)>,
        version_raw: Option<String>,
    },
    NotFound,
    NotInstalled,
    Unknown(String),
}

// =========================================================================
// Strict Shell + tmux-layer Input Validators (P1-4)
// =========================================================================

pub fn shell_escape_single_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Strict new/renamed tmux session name validator: `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`.
/// Explicitly forbids `.` (tmux rewrites `.` to `_`), `:`, `#`, `$`, `@`, `%`, whitespace,
/// control characters, and leading `-`.
pub fn validate_tmux_session_name(raw: &str) -> FlipResult<String> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(FlipError::InvalidArgument(
            "tmux session name must be 1..=64 ASCII characters".into(),
        ));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(FlipError::InvalidArgument(
            "tmux session name must start with an ASCII letter or digit".into(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(FlipError::InvalidArgument(
            "tmux session name may only contain ASCII letters, digits, '_' and '-' ('.', ':', '#' are disallowed)".into(),
        ));
    }
    Ok(name.to_string())
}

/// Validates an existing session name referenced for attach when no `$id` is present.
/// Rejects control chars, NUL, `#` (format expansion), `:`, and leading `-`.
pub fn validate_tmux_existing_session_name(raw: &str) -> FlipResult<String> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(FlipError::InvalidArgument(
            "tmux session name must be 1..=64 bytes".into(),
        ));
    }
    if name.starts_with('-') {
        return Err(FlipError::InvalidArgument(
            "tmux session name must not start with '-'".into(),
        ));
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '#' | ':' | '\0'))
    {
        return Err(FlipError::InvalidArgument(
            "tmux session name contains disallowed control, ':' or '#' characters".into(),
        ));
    }
    Ok(name.to_string())
}

/// Validates a tmux window name (`-n`). Rejects `#`, `$`, backticks, and control chars to block
/// `tmux` format expansion (`#{...}` / `#(...)`).
pub fn validate_tmux_window_name(raw: &str) -> FlipResult<String> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(FlipError::InvalidArgument(
            "tmux window name must be 1..=64 bytes".into(),
        ));
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '#' | '$' | '`' | '\0'))
    {
        return Err(FlipError::InvalidArgument(
            "tmux window name must not contain control characters, '#', '$' or '`'".into(),
        ));
    }
    Ok(name.to_string())
}

/// Validates a starting directory passed to `tmux -c`.
/// Rejects control chars, CR/LF, NUL, AND `#` (blocks `format_expand_time` `#(...)` execution!).
pub fn validate_tmux_start_dir(raw: &str) -> FlipResult<String> {
    let dir = raw.trim();
    if dir.is_empty() || dir.len() > 512 {
        return Err(FlipError::InvalidArgument(
            "tmux starting directory must be 1..=512 bytes".into(),
        ));
    }
    if dir.chars().any(|c| c.is_control() || c == '#' || c == '\0') {
        return Err(FlipError::InvalidArgument(
            "tmux starting directory must not contain control characters or '#'".into(),
        ));
    }
    Ok(dir.to_string())
}

/// Validates a `-L <socket_name>` identifier. Disallows `/`, `..`, leading `-`, and shell chars.
pub fn validate_tmux_socket_name(raw: &str) -> FlipResult<String> {
    let sock = raw.trim();
    if sock.is_empty() || sock.len() > 64 {
        return Err(FlipError::InvalidArgument(
            "tmux socket name must be 1..=64 characters".into(),
        ));
    }
    if sock.starts_with('-') || sock.contains("..") {
        return Err(FlipError::InvalidArgument(
            "tmux socket name must not start with '-' or contain '..'".into(),
        ));
    }
    if !sock
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(FlipError::InvalidArgument(
            "tmux socket name may only contain ASCII letters, digits, '.', '_' and '-'".into(),
        ));
    }
    Ok(sock.to_string())
}

/// Validates host-configured `ssh_config.tmux.binary_path`.
/// Only allows literal `"tmux"` or an absolute path whose basename is strictly `"tmux"` with no `..`.
pub fn validate_tmux_binary_path(raw: &str) -> FlipResult<String> {
    let path = raw.trim();
    if path == "tmux" {
        return Ok("tmux".into());
    }
    if path.is_empty() || path.len() > 256 || !path.starts_with('/') {
        return Err(FlipError::InvalidArgument(
            "tmux binary path must be 'tmux' or an absolute path ending in '/tmux'".into(),
        ));
    }
    if !path.ends_with("/tmux") {
        return Err(FlipError::InvalidArgument(
            "tmux binary path basename must be 'tmux'".into(),
        ));
    }
    if path.split('/').any(|seg| seg == "..") {
        return Err(FlipError::InvalidArgument(
            "tmux binary path must not contain '..' segments".into(),
        ));
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
    {
        return Err(FlipError::InvalidArgument(
            "tmux binary path contains disallowed characters".into(),
        ));
    }
    Ok(path.to_string())
}

pub fn validate_tmux_session_id(raw: &str) -> FlipResult<String> {
    let id = raw.trim();
    let Some(digits) = id.strip_prefix('$') else {
        return Err(FlipError::InvalidArgument(
            "tmux session ID must have format '$<digits>'".into(),
        ));
    };
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FlipError::InvalidArgument(
            "tmux session ID must have format '$<digits>'".into(),
        ));
    }
    Ok(id.to_string())
}

pub fn validate_tmux_window_id(raw: &str) -> FlipResult<String> {
    let id = raw.trim();
    let Some(digits) = id.strip_prefix('@') else {
        return Err(FlipError::InvalidArgument(
            "tmux window ID must have format '@<digits>'".into(),
        ));
    };
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FlipError::InvalidArgument(
            "tmux window ID must have format '@<digits>'".into(),
        ));
    }
    Ok(id.to_string())
}

pub fn validate_tmux_client_tty(raw: &str) -> FlipResult<String> {
    let tty = raw.trim();
    if !tty.starts_with("/dev/") || tty.len() > 128 || tty.contains("..") {
        return Err(FlipError::InvalidArgument(
            "tmux client TTY must be a valid '/dev/...' device path".into(),
        ));
    }
    if !tty
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return Err(FlipError::InvalidArgument(
            "tmux client TTY contains disallowed characters".into(),
        ));
    }
    Ok(tty.to_string())
}

pub fn validate_tmux_host_config(cfg: &TmuxHostConfig) -> FlipResult<()> {
    if let Some(ref bin) = cfg.binary_path {
        let trimmed = bin.trim();
        if !trimmed.is_empty() {
            validate_tmux_binary_path(trimmed)?;
        }
    }
    if let Some(ref sock) = cfg.socket_name {
        let trimmed = sock.trim();
        if !trimmed.is_empty() {
            validate_tmux_socket_name(trimmed)?;
        }
    }
    if let Some(ref name) = cfg.default_session_name {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            validate_tmux_session_name(trimmed)?;
        }
    }
    Ok(())
}

// =========================================================================
// Version & Snapshot Parsing
// =========================================================================

/// Parse `tmux -V` output (e.g. `"tmux 3.4"`, `"tmux 3.5a"`, `"tmux 1.8"`, `"tmux next-3.5"`).
pub fn parse_tmux_version(raw: &str) -> Option<(u32, u32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    for token in trimmed.split_whitespace() {
        let candidate = token.strip_prefix("next-").unwrap_or(token);
        let mut parts = candidate.split('.');
        let maj_str = parts.next()?;
        let Some(min_raw) = parts.next() else {
            continue;
        };
        if !maj_str.chars().all(|c| c.is_ascii_digit()) || maj_str.is_empty() {
            continue;
        }
        let min_digits: String = min_raw.chars().take_while(|c| c.is_ascii_digit()).collect();
        if min_digits.is_empty() {
            continue;
        }
        if let (Ok(maj), Ok(min)) = (maj_str.parse::<u32>(), min_digits.parse::<u32>()) {
            return Some((maj, min));
        }
    }
    None
}

fn build_tmux_preamble(
    binary_path: Option<&str>,
    socket_name: Option<&str>,
) -> FlipResult<(String, String)> {
    let bin_resolve = if let Some(raw) = binary_path.map(str::trim).filter(|s| !s.is_empty()) {
        let valid = validate_tmux_binary_path(raw)?;
        if valid == "tmux" {
            r#"TMUX_BIN=$(command -v tmux 2>/dev/null || true)"#.to_string()
        } else {
            let esc = shell_escape_single_quoted(&valid);
            format!("if [ -x {esc} ]; then TMUX_BIN={esc}; else TMUX_BIN=''; fi")
        }
    } else {
        r#"TMUX_BIN=$(command -v tmux 2>/dev/null || true)"#.to_string()
    };

    let sock_flag = if let Some(raw) = socket_name.map(str::trim).filter(|s| !s.is_empty()) {
        let valid = validate_tmux_socket_name(raw)?;
        format!(" -L {}", shell_escape_single_quoted(&valid))
    } else {
        String::new()
    };

    let preamble = format!(
        r#"PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:/snap/bin:$PATH"; {bin_resolve}; if [ -z "$TMUX_BIN" ]; then printf '{NOT_FOUND_MARKER}\n'; exit 127; fi"#
    );
    Ok((preamble, sock_flag))
}

/// Build the single-exec best-effort discovery script using printable ASCII sentinel `::FLIP_SEP::`
/// (immune to `tmux` control-character sanitization under non-interactive OpenSSH `LC_ALL=C`).
pub fn build_discover_script(
    binary_path: Option<&str>,
    socket_name: Option<&str>,
) -> FlipResult<String> {
    let (preamble, sock) = build_tmux_preamble(binary_path, socket_name)?;
    Ok(format!(
        r##"{preamble}; SEP='{FIELD_SEP}'; printf '{SECTION_VERSION}\n'; "$TMUX_BIN" -V 2>&1 || true; printf '{SECTION_SESSIONS}\n'; SERR=$("$TMUX_BIN"{sock} list-sessions -F "#{{pid}}${{SEP}}#{{start_time}}${{SEP}}#{{session_id}}${{SEP}}#{{session_name}}${{SEP}}#{{session_windows}}${{SEP}}#{{session_attached}}${{SEP}}#{{session_created}}${{SEP}}#{{session_activity}}${{SEP}}#{{session_group}}" 2>&1); SRC=$?; if [ "$SRC" -ne 0 ]; then printf '{SECTION_ERR}\n%s\n' "$SERR"; exit 0; fi; printf '%s\n' "$SERR"; printf '{SECTION_WINDOWS}\n'; "$TMUX_BIN"{sock} list-windows -a -F "#{{session_id}}${{SEP}}#{{window_id}}${{SEP}}#{{window_index}}${{SEP}}#{{window_name}}${{SEP}}#{{window_active}}${{SEP}}#{{window_panes}}${{SEP}}#{{window_layout}}" 2>/dev/null || true; printf '{SECTION_PANES}\n'; "$TMUX_BIN"{sock} list-panes -a -F "#{{session_id}}${{SEP}}#{{window_id}}${{SEP}}#{{pane_id}}${{SEP}}#{{pane_index}}${{SEP}}#{{pane_active}}${{SEP}}#{{pane_current_command}}${{SEP}}#{{pane_current_path}}${{SEP}}#{{pane_title}}${{SEP}}#{{pane_pid}}${{SEP}}#{{pane_width}}${{SEP}}#{{pane_height}}${{SEP}}#{{pane_dead}}" 2>/dev/null || true; printf '{SECTION_CLIENTS}\n'; "$TMUX_BIN"{sock} list-clients -F "#{{client_tty}}${{SEP}}#{{session_name}}${{SEP}}#{{session_id}}${{SEP}}#{{client_width}}${{SEP}}#{{client_height}}${{SEP}}#{{client_readonly}}${{SEP}}#{{client_activity}}" 2>/dev/null || true"##
    ))
}

/// Build a lightweight read-only identity probe script for one target `$session_id`.
pub fn build_identity_probe_script(
    binary_path: Option<&str>,
    socket_name: Option<&str>,
    session_id: &str,
) -> FlipResult<String> {
    let valid_sid = validate_tmux_session_id(session_id)?;
    let (preamble, sock) = build_tmux_preamble(binary_path, socket_name)?;
    let sid_esc = shell_escape_single_quoted(&valid_sid);
    Ok(format!(
        r##"{preamble}; SEP='{FIELD_SEP}'; printf '{SECTION_VERSION}\n'; "$TMUX_BIN" -V 2>&1 || true; printf '{SECTION_SESSIONS}\n'; "$TMUX_BIN"{sock} list-sessions -F "#{{pid}}${{SEP}}#{{start_time}}${{SEP}}#{{session_id}}${{SEP}}#{{session_created}}${{SEP}}#{{session_name}}${{SEP}}#{{session_attached}}" 2>/dev/null | awk -F "$SEP" -v target={sid_esc} '$3 == target {{ print; exit 0 }}'"##
    ))
}

/// Build a fast name-based lookup probe (used when initial attach starts from a session name).
pub fn build_name_probe_script(
    binary_path: Option<&str>,
    socket_name: Option<&str>,
    session_name: &str,
) -> FlipResult<String> {
    let valid_name = validate_tmux_existing_session_name(session_name)?;
    let (preamble, sock) = build_tmux_preamble(binary_path, socket_name)?;
    let name_esc = shell_escape_single_quoted(&valid_name);
    Ok(format!(
        r##"{preamble}; SEP='{FIELD_SEP}'; printf '{SECTION_VERSION}\n'; "$TMUX_BIN" -V 2>&1 || true; printf '{SECTION_SESSIONS}\n'; "$TMUX_BIN"{sock} list-sessions -F "#{{pid}}${{SEP}}#{{start_time}}${{SEP}}#{{session_id}}${{SEP}}#{{session_created}}${{SEP}}#{{session_name}}${{SEP}}#{{session_attached}}" 2>/dev/null | awk -F "$SEP" -v target={name_esc} '$5 == target {{ print; exit 0 }}'"##
    ))
}

/// Build the POSIX `exec tmux attach-session ...` command for `request_pty + channel.exec`.
pub fn build_attach_exec_command(cfg: &TmuxAttachConfig) -> FlipResult<String> {
    let (preamble, sock) = build_tmux_preamble(
        cfg.binary_path.as_deref(),
        cfg.socket_name.as_deref(),
    )?;
    let caps = TmuxCapabilities::from_version(cfg.tmux_version);

    let target_arg = if let Some(ref sid) = cfg.session_id {
        validate_tmux_session_id(sid)?
    } else {
        let name = if cfg.create_if_missing {
            validate_tmux_session_name(&cfg.session_name)?
        } else {
            validate_tmux_existing_session_name(&cfg.session_name)?
        };
        if !cfg.create_if_missing && caps.supports_exact_name_prefix {
            format!("={name}")
        } else {
            name
        }
    };
    let target_esc = shell_escape_single_quoted(&target_arg);

    if cfg.create_if_missing && !cfg.read_only && cfg.session_id.is_none() {
        // Explicit initial AttachOrCreate on non-protected host only (`new-session -A -s`).
        return Ok(format!(
            r#"{preamble}; exec "$TMUX_BIN"{sock} new-session -A -s {target_esc}"#
        ));
    }

    let mut flags = String::new();
    if cfg.read_only {
        flags.push_str(" -r");
        if caps.supports_attach_no_env {
            flags.push_str(" -E");
        }
    }

    // Never chain `select-window` in read-only mode (would mutate shared active window for other clients).
    let win_suffix = if !cfg.read_only
        && let Some(ref wid) = cfg.window_id
    {
        let valid_wid = validate_tmux_window_id(wid)?;
        format!(
            " \\; select-window -t {}",
            shell_escape_single_quoted(&valid_wid)
        )
    } else {
        String::new()
    };

    Ok(format!(
        r#"{preamble}; exec "$TMUX_BIN"{sock} attach-session{flags} -t {target_esc}{win_suffix}"#
    ))
}

pub fn build_create_session_command(
    binary_path: Option<&str>,
    socket_name: Option<&str>,
    name: &str,
    window_name: Option<&str>,
    start_dir: Option<&str>,
    version: Option<(u32, u32)>,
) -> FlipResult<String> {
    let valid_name = validate_tmux_session_name(name)?;
    let caps = TmuxCapabilities::from_version(version);
    if start_dir.is_some_and(|d| !d.trim().is_empty())
        && version.is_some()
        && !caps.supports_start_dir
    {
        return Err(FlipError::PolicyDenied {
            code: "TMUX_FEATURE_UNSUPPORTED_VERSION".into(),
            stage: "tmux".into(),
            message: "Remote tmux < 1.9 does not support starting directory (-c) on new-session."
                .into(),
        });
    }

    let (preamble, sock) = build_tmux_preamble(binary_path, socket_name)?;
    let mut args = format!(
        " new-session -d -P -F \"#{{pid}}${{SEP}}#{{start_time}}${{SEP}}#{{session_id}}${{SEP}}#{{session_created}}${{SEP}}#{{session_name}}\" -s {}",
        shell_escape_single_quoted(&valid_name)
    );
    if let Some(wn) = window_name.map(str::trim).filter(|s| !s.is_empty()) {
        let valid_wn = validate_tmux_window_name(wn)?;
        args.push_str(" -n ");
        args.push_str(&shell_escape_single_quoted(&valid_wn));
    }
    if let Some(dir) = start_dir.map(str::trim).filter(|s| !s.is_empty()) {
        let valid_dir = validate_tmux_start_dir(dir)?;
        args.push_str(" -c ");
        args.push_str(&shell_escape_single_quoted(&valid_dir));
    }
    Ok(format!(
        r#"{preamble}; SEP='{FIELD_SEP}'; "$TMUX_BIN"{sock}{args}"#
    ))
}

pub fn build_rename_session_command(
    binary_path: Option<&str>,
    socket_name: Option<&str>,
    session_id: &str,
    new_name: &str,
) -> FlipResult<String> {
    let valid_sid = validate_tmux_session_id(session_id)?;
    let valid_name = validate_tmux_session_name(new_name)?;
    let (preamble, sock) = build_tmux_preamble(binary_path, socket_name)?;
    Ok(format!(
        r#"{preamble}; "$TMUX_BIN"{sock} rename-session -t {} {}"#,
        shell_escape_single_quoted(&valid_sid),
        shell_escape_single_quoted(&valid_name)
    ))
}

pub fn build_create_window_command(
    binary_path: Option<&str>,
    socket_name: Option<&str>,
    session_id: &str,
    window_name: Option<&str>,
    start_dir: Option<&str>,
    version: Option<(u32, u32)>,
) -> FlipResult<String> {
    let valid_sid = validate_tmux_session_id(session_id)?;
    let caps = TmuxCapabilities::from_version(version);
    if start_dir.is_some_and(|d| !d.trim().is_empty())
        && version.is_some()
        && !caps.supports_start_dir
    {
        return Err(FlipError::PolicyDenied {
            code: "TMUX_FEATURE_UNSUPPORTED_VERSION".into(),
            stage: "tmux".into(),
            message: "Remote tmux < 1.9 does not support starting directory (-c) on new-window."
                .into(),
        });
    }
    let (preamble, sock) = build_tmux_preamble(binary_path, socket_name)?;
    let mut args = format!(" new-window -d -t {}", shell_escape_single_quoted(&valid_sid));
    if let Some(wn) = window_name.map(str::trim).filter(|s| !s.is_empty()) {
        let valid_wn = validate_tmux_window_name(wn)?;
        args.push_str(" -n ");
        args.push_str(&shell_escape_single_quoted(&valid_wn));
    }
    if let Some(dir) = start_dir.map(str::trim).filter(|s| !s.is_empty()) {
        let valid_dir = validate_tmux_start_dir(dir)?;
        args.push_str(" -c ");
        args.push_str(&shell_escape_single_quoted(&valid_dir));
    }
    Ok(format!(r#"{preamble}; "$TMUX_BIN"{sock}{args}"#))
}

pub fn build_detach_client_command(
    binary_path: Option<&str>,
    socket_name: Option<&str>,
    client_tty: &str,
) -> FlipResult<String> {
    let valid_tty = validate_tmux_client_tty(client_tty)?;
    let (preamble, sock) = build_tmux_preamble(binary_path, socket_name)?;
    Ok(format!(
        r#"{preamble}; "$TMUX_BIN"{sock} detach-client -t {}"#,
        shell_escape_single_quoted(&valid_tty)
    ))
}

pub fn build_kill_session_command(
    binary_path: Option<&str>,
    socket_name: Option<&str>,
    session_id: &str,
) -> FlipResult<String> {
    let valid_sid = validate_tmux_session_id(session_id)?;
    let (preamble, sock) = build_tmux_preamble(binary_path, socket_name)?;
    Ok(format!(
        r#"{preamble}; "$TMUX_BIN"{sock} kill-session -t {}"#,
        shell_escape_single_quoted(&valid_sid)
    ))
}

fn is_no_server_running_err(err_text: &str) -> bool {
    let lower = err_text.to_ascii_lowercase();
    lower.contains("no server running")
        || lower.contains("failed to connect to server")
        || (lower.contains("error connecting to") && lower.contains("no such file or directory"))
        || lower.contains("no current client")
}

fn parse_opt_u64(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.is_empty() { None } else { t.parse().ok() }
}

fn parse_opt_i64(s: &str) -> Option<i64> {
    let t = s.trim();
    if t.is_empty() { None } else { t.parse().ok() }
}

fn parse_opt_u32(s: &str) -> Option<u32> {
    let t = s.trim();
    if t.is_empty() { None } else { t.parse().ok() }
}

fn sanitize_display_field(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    redact_text(cleaned.trim(), &[]).redacted_text
}

fn build_session_identity(
    conn_hash: &str,
    socket_name: Option<&str>,
    server_pid: Option<u64>,
    server_start_time: Option<i64>,
    session_id: String,
    session_created: Option<i64>,
    session_name: String,
) -> TmuxSessionIdentity {
    let strength = if server_pid.is_some()
        && server_start_time.is_some()
        && session_created.is_some()
    {
        TmuxIdentityStrength::Strong
    } else {
        TmuxIdentityStrength::WeakLegacyTmux
    };
    TmuxSessionIdentity {
        connection_identity_hash: conn_hash.to_string(),
        socket_name: socket_name.map(str::to_string),
        server_pid,
        server_start_time,
        session_id,
        session_created,
        session_name,
        identity_strength: strength,
    }
}

/// Pure parser for the single-exec best-effort discovery output.
#[allow(clippy::too_many_arguments)]
pub fn parse_discover_output(
    stdout: &str,
    truncated: bool,
    host_id: &str,
    host_label: &str,
    environment: &str,
    protection_mode: HostProtectionMode,
    connection_identity_hash: &str,
    socket_name: Option<String>,
    transport_source: TmuxTransportSource,
) -> TmuxHostInventory {
    let collected_at = now_iso_utc();
    if stdout.lines().any(|l| l.trim() == NOT_FOUND_MARKER) {
        return TmuxHostInventory {
            host_id: host_id.to_string(),
            host_label: host_label.to_string(),
            environment: environment.to_string(),
            protection_mode,
            installed: false,
            server_running: false,
            version_raw: None,
            version_major_minor: None,
            capabilities: TmuxCapabilities::from_version(None),
            socket_name,
            server_pid: None,
            server_start_time: None,
            connection_identity_hash: connection_identity_hash.to_string(),
            sessions: Vec::new(),
            total_clients: 0,
            truncated,
            incomplete: truncated,
            warning: None,
            collected_at,
            transport_source,
        };
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Sec {
        None,
        Version,
        Sessions,
        Windows,
        Panes,
        Clients,
        Err,
    }

    let mut sec = Sec::None;
    let mut version_raw: Option<String> = None;
    let mut err_lines: Vec<String> = Vec::new();
    let mut session_lines: Vec<&str> = Vec::new();
    let mut window_lines: Vec<&str> = Vec::new();
    let mut pane_lines: Vec<&str> = Vec::new();
    let mut client_lines: Vec<&str> = Vec::new();
    let mut saw_clients_section = false;
    let mut saw_err_section = false;

    for line in stdout.lines() {
        let t = line.trim_end_matches('\r');
        match t {
            SECTION_VERSION => {
                sec = Sec::Version;
                continue;
            }
            SECTION_SESSIONS => {
                sec = Sec::Sessions;
                continue;
            }
            SECTION_WINDOWS => {
                sec = Sec::Windows;
                continue;
            }
            SECTION_PANES => {
                sec = Sec::Panes;
                continue;
            }
            SECTION_CLIENTS => {
                sec = Sec::Clients;
                saw_clients_section = true;
                continue;
            }
            SECTION_ERR => {
                sec = Sec::Err;
                saw_err_section = true;
                continue;
            }
            _ => {}
        }
        if t.trim().is_empty() {
            continue;
        }
        match sec {
            Sec::None => {}
            Sec::Version => {
                if version_raw.is_none() {
                    version_raw = Some(sanitize_display_field(t));
                }
            }
            Sec::Sessions => session_lines.push(t),
            Sec::Windows => window_lines.push(t),
            Sec::Panes => pane_lines.push(t),
            Sec::Clients => client_lines.push(t),
            Sec::Err => err_lines.push(sanitize_display_field(t)),
        }
    }

    let version_major_minor = version_raw.as_deref().and_then(parse_tmux_version);
    let capabilities = TmuxCapabilities::from_version(version_major_minor);

    if saw_err_section {
        let joined_err = err_lines.join("\n");
        if is_no_server_running_err(&joined_err) {
            return TmuxHostInventory {
                host_id: host_id.to_string(),
                host_label: host_label.to_string(),
                environment: environment.to_string(),
                protection_mode,
                installed: true,
                server_running: false,
                version_raw,
                version_major_minor,
                capabilities,
                socket_name,
                server_pid: None,
                server_start_time: None,
                connection_identity_hash: connection_identity_hash.to_string(),
                sessions: Vec::new(),
                total_clients: 0,
                truncated,
                incomplete: truncated,
                warning: None,
                collected_at,
                transport_source,
            };
        }
        return TmuxHostInventory {
            host_id: host_id.to_string(),
            host_label: host_label.to_string(),
            environment: environment.to_string(),
            protection_mode,
            installed: true,
            server_running: false,
            version_raw,
            version_major_minor,
            capabilities,
            socket_name,
            server_pid: None,
            server_start_time: None,
            connection_identity_hash: connection_identity_hash.to_string(),
            sessions: Vec::new(),
            total_clients: 0,
            truncated,
            incomplete: true,
            warning: Some(if joined_err.is_empty() {
                "tmux list-sessions returned a non-zero exit code".into()
            } else {
                joined_err
            }),
            collected_at,
            transport_source,
        };
    }

    let mut server_pid: Option<u64> = None;
    let mut server_start_time: Option<i64> = None;
    let mut sessions_map: BTreeMap<String, TmuxSessionInfo> = BTreeMap::new();
    let mut session_order: Vec<String> = Vec::new();
    let mut name_to_sid: HashMap<String, String> = HashMap::new();

    for line in session_lines {
        let cols: Vec<&str> = line.split(FIELD_SEP).collect();
        if cols.len() < 6 {
            continue;
        }
        let pid = parse_opt_u64(cols[0]);
        let start = parse_opt_i64(cols[1]);
        if server_pid.is_none() {
            server_pid = pid;
        }
        if server_start_time.is_none() {
            server_start_time = start;
        }
        let sid = cols[2].trim().to_string();
        if validate_tmux_session_id(&sid).is_err() {
            continue;
        }
        let name = cols[3].trim().to_string();
        let windows_count = parse_opt_u32(cols[4]).unwrap_or(0);
        let attached_clients = parse_opt_u32(cols[5]).unwrap_or(0);
        let created_epoch_secs = cols.get(6).and_then(|s| parse_opt_i64(s));
        let activity_epoch_secs = cols.get(7).and_then(|s| parse_opt_i64(s));
        let group_name = cols
            .get(8)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(sanitize_display_field);

        let identity = build_session_identity(
            connection_identity_hash,
            socket_name.as_deref(),
            pid.or(server_pid),
            start.or(server_start_time),
            sid.clone(),
            created_epoch_secs,
            name.clone(),
        );
        name_to_sid.insert(name.clone(), sid.clone());
        session_order.push(sid.clone());
        sessions_map.insert(
            sid.clone(),
            TmuxSessionInfo {
                id: sid,
                name,
                windows_count,
                attached_clients,
                created_epoch_secs,
                activity_epoch_secs,
                group_name,
                identity,
                windows: Vec::new(),
                clients: Vec::new(),
                flip_attached_session_ids: Vec::new(),
            },
        );
    }

    let mut windows_by_id: HashMap<String, (String, usize)> = HashMap::new();
    let mut dropped_orphans = 0usize;

    for line in window_lines {
        let cols: Vec<&str> = line.split(FIELD_SEP).collect();
        if cols.len() < 6 {
            continue;
        }
        let sid = cols[0].trim();
        let wid = cols[1].trim().to_string();
        if validate_tmux_window_id(&wid).is_err() {
            continue;
        }
        let Some(sess) = sessions_map.get_mut(sid) else {
            dropped_orphans += 1;
            continue;
        };
        let win = TmuxWindowInfo {
            id: wid.clone(),
            index: parse_opt_u32(cols[2]).unwrap_or(0),
            name: sanitize_display_field(cols[3]),
            active: cols[4].trim() == "1",
            panes_count: parse_opt_u32(cols[5]).unwrap_or(0),
            layout: cols
                .get(6)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            panes: Vec::new(),
        };
        let idx = sess.windows.len();
        sess.windows.push(win);
        windows_by_id.insert(wid, (sid.to_string(), idx));
    }

    for line in pane_lines {
        let cols: Vec<&str> = line.split(FIELD_SEP).collect();
        if cols.len() < 11 {
            continue;
        }
        let wid = cols[1].trim();
        let Some((sid, win_idx)) = windows_by_id.get(wid) else {
            dropped_orphans += 1;
            continue;
        };
        let Some(sess) = sessions_map.get_mut(sid) else {
            dropped_orphans += 1;
            continue;
        };
        let Some(win) = sess.windows.get_mut(*win_idx) else {
            continue;
        };
        win.panes.push(TmuxPaneInfo {
            id: cols[2].trim().to_string(),
            index: parse_opt_u32(cols[3]).unwrap_or(0),
            active: cols[4].trim() == "1",
            current_command: sanitize_display_field(cols[5]),
            current_path: sanitize_display_field(cols[6]),
            title: sanitize_display_field(cols[7]),
            pid: parse_opt_u32(cols[8]),
            width: parse_opt_u32(cols[9]).unwrap_or(0),
            height: parse_opt_u32(cols[10]).unwrap_or(0),
            dead: cols.get(11).is_some_and(|v| v.trim() == "1"),
        });
    }

    let mut total_clients = 0usize;
    for line in client_lines {
        let cols: Vec<&str> = line.split(FIELD_SEP).collect();
        if cols.len() < 6 {
            continue;
        }
        let tty = cols[0].trim().to_string();
        if tty.is_empty() {
            continue;
        }
        let sess_name = cols[1].trim().to_string();
        let sid = cols[2]
            .trim()
            .strip_prefix('$')
            .map(|_| cols[2].trim().to_string())
            .or_else(|| name_to_sid.get(&sess_name).cloned());
        let client_info = TmuxClientInfo {
            tty,
            session_name: sess_name,
            session_id: sid.clone(),
            width: parse_opt_u32(cols[3]).unwrap_or(0),
            height: parse_opt_u32(cols[4]).unwrap_or(0),
            read_only: cols[5].trim() == "1",
            activity_epoch_secs: cols.get(6).and_then(|s| parse_opt_i64(s)),
        };
        total_clients += 1;
        if let Some(ref target_sid) = sid
            && let Some(sess) = sessions_map.get_mut(target_sid)
        {
            sess.clients.push(client_info);
        }
    }

    let mut sessions = Vec::with_capacity(session_order.len());
    for sid in session_order {
        if let Some(mut s) = sessions_map.remove(&sid) {
            s.windows.sort_by_key(|w| w.index);
            for w in &mut s.windows {
                w.panes.sort_by_key(|p| p.index);
            }
            sessions.push(s);
        }
    }

    let incomplete = truncated || (!sessions.is_empty() && !saw_clients_section);
    let mut warnings = Vec::new();
    if incomplete {
        warnings.push("Snapshot output was truncated (>256 KiB); destructive actions are disabled until complete.".to_string());
    }
    if dropped_orphans > 0 {
        warnings.push(format!(
            "Best-effort snapshot skipped {dropped_orphans} concurrently changed window/pane rows."
        ));
    }

    TmuxHostInventory {
        host_id: host_id.to_string(),
        host_label: host_label.to_string(),
        environment: environment.to_string(),
        protection_mode,
        installed: true,
        server_running: !sessions.is_empty(),
        version_raw,
        version_major_minor,
        capabilities,
        socket_name,
        server_pid,
        server_start_time,
        connection_identity_hash: connection_identity_hash.to_string(),
        sessions,
        total_clients,
        truncated,
        incomplete,
        warning: if warnings.is_empty() {
            None
        } else {
            Some(warnings.join(" "))
        },
        collected_at,
        transport_source,
    }
}

/// Parse single-session identity probe output.
pub fn parse_identity_probe_output(
    stdout: &str,
    connection_identity_hash: &str,
    socket_name: Option<&str>,
) -> TmuxIdentityProbeResult {
    if stdout.lines().any(|l| l.trim() == NOT_FOUND_MARKER) {
        return TmuxIdentityProbeResult::NotInstalled;
    }
    let mut in_version = false;
    let mut in_sessions = false;
    let mut version_raw: Option<String> = None;
    let mut matched_line: Option<&str> = None;
    for line in stdout.lines() {
        let t = line.trim_end_matches('\r');
        if t == SECTION_VERSION {
            in_version = true;
            in_sessions = false;
            continue;
        }
        if t == SECTION_SESSIONS {
            in_version = false;
            in_sessions = true;
            continue;
        }
        if t.trim().is_empty() {
            continue;
        }
        if in_version && version_raw.is_none() {
            version_raw = Some(sanitize_display_field(t));
        } else if in_sessions && matched_line.is_none() {
            matched_line = Some(t);
        }
    }

    let Some(line) = matched_line else {
        return TmuxIdentityProbeResult::NotFound;
    };
    let cols: Vec<&str> = line.split(FIELD_SEP).collect();
    if cols.len() < 6 {
        return TmuxIdentityProbeResult::Unknown("malformed tmux identity probe output".into());
    }
    let sid = cols[2].trim().to_string();
    if validate_tmux_session_id(&sid).is_err() {
        return TmuxIdentityProbeResult::Unknown("invalid session id in probe output".into());
    }
    let identity = build_session_identity(
        connection_identity_hash,
        socket_name,
        parse_opt_u64(cols[0]),
        parse_opt_i64(cols[1]),
        sid,
        parse_opt_i64(cols[3]),
        cols[4].trim().to_string(),
    );
    let attached_clients = parse_opt_u32(cols[5]).unwrap_or(0);
    let version = version_raw.as_deref().and_then(parse_tmux_version);
    TmuxIdentityProbeResult::Found {
        identity,
        attached_clients,
        version,
        version_raw,
    }
}

/// Map `ClusterHostStatus` strictly so ambiguous transport outcomes are NEVER reported as success.
pub fn map_exec_status_to_tmux_op(status: ClusterHostStatus) -> TmuxOpStatus {
    match status {
        ClusterHostStatus::Succeeded => TmuxOpStatus::Succeeded,
        ClusterHostStatus::TimedOut
        | ClusterHostStatus::CompletedMissingExit
        | ClusterHostStatus::CancelledOutcomeUnknown
        | ClusterHostStatus::OutcomeUnknown => TmuxOpStatus::OutcomeUnknown,
        _ => TmuxOpStatus::Failed,
    }
}

// =========================================================================
// Live SSH Handle Resolution & High-Level Engine Operations
// =========================================================================

struct AcquiredTmuxHandle {
    handle: Arc<client::Handle<FlipSshHandler>>,
    is_owned: bool,
    chain_guard: Option<Arc<JumpChainGuard>>,
    source: TmuxTransportSource,
}

impl AcquiredTmuxHandle {
    async fn release(mut self) {
        if self.is_owned {
            let _ = tokio::time::timeout(
                Duration::from_millis(500),
                self.handle.disconnect(
                    russh::Disconnect::ByApplication,
                    "flip tmux temporary exec finished",
                    "en",
                ),
            )
            .await;
            if let Some(cg) = self.chain_guard.take() {
                cg.teardown_now();
            }
        }
    }
}

async fn acquire_host_ssh_handle(
    store: &Arc<Store>,
    sessions: &Arc<SessionManager>,
    host_id: &str,
    expected_conn_hash: &str,
    source_session_id: Option<&str>,
    on_demand_connect: bool,
    accept_new_host_keys: bool,
    timeout: Duration,
) -> FlipResult<AcquiredTmuxHandle> {
    // 1. Explicit source_session_id (e.g. opened from inside a specific tab, including private tabs):
    //    strictly verify it is running, belongs to `host_id`, AND its frozen connect-time
    //    connection identity hash matches the host's current connection identity (CR P1-03).
    //    Fail closed if missing, closed, wrong host, or drifted — NEVER fall back to another handle!
    if let Some(sid) = source_session_id {
        let Ok(info) = sessions.get_session(sid) else {
            return Err(FlipError::PolicyDenied {
                code: "TMUX_SOURCE_SESSION_UNAVAILABLE".into(),
                stage: "tmux".into(),
                message: "Source SSH session is no longer available. Reconnect or refresh before managing tmux.".into(),
            });
        };
        if info.kind != SessionKind::Ssh
            || info.state != SessionState::Running
            || info.host_id.as_deref() != Some(host_id)
        {
            return Err(FlipError::PolicyDenied {
                code: "TMUX_SOURCE_SESSION_UNAVAILABLE".into(),
                stage: "tmux".into(),
                message: "Source SSH session is no longer running for this host. Reconnect or refresh before managing tmux.".into(),
            });
        }
        let Some(h) = sessions.get_ssh_handle(sid).filter(|h| !h.is_closed()) else {
            return Err(FlipError::PolicyDenied {
                code: "TMUX_SOURCE_SESSION_UNAVAILABLE".into(),
                stage: "tmux".into(),
                message: "Source SSH transport is closed. Reconnect before managing tmux.".into(),
            });
        };
        if sessions.get_ssh_connected_identity_hash(sid).as_deref() != Some(expected_conn_hash) {
            return Err(FlipError::PolicyDenied {
                code: "TMUX_CONNECTION_IDENTITY_DRIFT".into(),
                stage: "tmux".into(),
                message: "Host SSH connection settings changed after this terminal was opened. Reconnect to the updated host before managing tmux.".into(),
            });
        }
        return Ok(AcquiredTmuxHandle {
            handle: h,
            is_owned: false,
            chain_guard: None,
            source: TmuxTransportSource::ReusedSession,
        });
    }

    // 2. Otherwise borrow ONLY a live NON-PRIVATE SSH handle whose connect-time identity hash
    //    matches the host's current `expected_conn_hash` (CR P1-03: never reuse a stale pre-edit handle!).
    if let Some((_, _, h)) =
        sessions.get_non_private_ssh_handle_for_host_with_identity(host_id, expected_conn_hash)
    {
        return Ok(AcquiredTmuxHandle {
            handle: h,
            is_owned: false,
            chain_guard: None,
            source: TmuxTransportSource::ReusedSession,
        });
    }

    // 3. Only dial on-demand when explicitly requested by the caller.
    if !on_demand_connect {
        return Err(FlipError::PolicyDenied {
            code: "TMUX_NO_ACTIVE_SSH_SESSION".into(),
            stage: "tmux".into(),
            message: "No active non-private SSH session matching the current host settings. Open a terminal or enable on-demand probe.".into(),
        });
    }

    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let deadline = Instant::now() + timeout.max(Duration::from_secs(10));
    match dial_non_interactive_ssh_handle(
        Arc::clone(store),
        host_id,
        "tmux-probe",
        deadline,
        cancel_rx,
        accept_new_host_keys,
    )
    .await
    {
        Ok(auth) => Ok(AcquiredTmuxHandle {
            handle: Arc::new(auth.handle),
            is_owned: true,
            chain_guard: auth.chain_guard,
            source: TmuxTransportSource::OnDemandSsh,
        }),
        Err(DialSshError::NeedsManualAuth(msg)) => Err(FlipError::SshAuthFailed {
            stage: "tmux_dial".into(),
            message: msg,
        }),
        Err(DialSshError::TimedOut(msg)) => Err(FlipError::SshNetwork {
            stage: "tmux_dial".into(),
            message: msg,
        }),
        Err(DialSshError::Cancelled) => Err(FlipError::Cancelled("tmux SSH dial cancelled".into())),
        Err(DialSshError::Failed(msg)) => Err(FlipError::SshProtocol {
            stage: "tmux_dial".into(),
            message: msg,
        }),
    }
}

/// Fast read-only identity probe on an already-open SSH `Handle` (zero extra TCP/SSH handshake).
/// Used for:
/// 1) Pre-reconnect identity verification before opening a PTY channel;
/// 2) Pre-disconnect post-exit liveness check (`DetachedAlive` / `SessionEnded` / `Unknown`);
/// 3) Pre-kill / pre-rename live identity verification.
pub async fn probe_tmux_identity_on_handle(
    handle: &Arc<client::Handle<FlipSshHandler>>,
    binary_path: Option<&str>,
    socket_name: Option<&str>,
    session_id: &str,
    connection_identity_hash: &str,
    timeout: Duration,
) -> TmuxIdentityProbeResult {
    let script = match build_identity_probe_script(binary_path, socket_name, session_id) {
        Ok(s) => s,
        Err(e) => return TmuxIdentityProbeResult::Unknown(e.to_string()),
    };
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let submitted = AtomicBool::new(false);
    let out = run_ssh_exec_command(
        handle,
        &script,
        timeout,
        MAX_TMUX_CONTROL_BYTES,
        false,
        cancel_rx,
        &submitted,
    )
    .await;
    if out.stdout.lines().any(|l| l.trim() == NOT_FOUND_MARKER) {
        return TmuxIdentityProbeResult::NotInstalled;
    }
    match out.status {
        ClusterHostStatus::Succeeded => {
            parse_identity_probe_output(&out.stdout, connection_identity_hash, socket_name)
        }
        ClusterHostStatus::Failed if out.exit_code == Some(127) => {
            TmuxIdentityProbeResult::NotInstalled
        }
        _ => TmuxIdentityProbeResult::Unknown(
            out.error
                .or_else(|| {
                    let s = out.stderr.trim();
                    if s.is_empty() {
                        None
                    } else {
                        Some(s.to_string())
                    }
                })
                .unwrap_or_else(|| format!("identity probe status {:?}", out.status)),
        ),
    }
}

/// Fast name-based lookup on an already-open SSH `Handle` (used during initial attach by name to
/// freeze `TmuxSessionIdentity` right before attaching, or to check version capabilities).
pub async fn probe_tmux_by_name_on_handle(
    handle: &Arc<client::Handle<FlipSshHandler>>,
    binary_path: Option<&str>,
    socket_name: Option<&str>,
    session_name: &str,
    connection_identity_hash: &str,
    timeout: Duration,
) -> TmuxIdentityProbeResult {
    let script = match build_name_probe_script(binary_path, socket_name, session_name) {
        Ok(s) => s,
        Err(e) => return TmuxIdentityProbeResult::Unknown(e.to_string()),
    };
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let submitted = AtomicBool::new(false);
    let out = run_ssh_exec_command(
        handle,
        &script,
        timeout,
        MAX_TMUX_CONTROL_BYTES,
        false,
        cancel_rx,
        &submitted,
    )
    .await;
    if out.stdout.lines().any(|l| l.trim() == NOT_FOUND_MARKER) {
        return TmuxIdentityProbeResult::NotInstalled;
    }
    match out.status {
        ClusterHostStatus::Succeeded => {
            parse_identity_probe_output(&out.stdout, connection_identity_hash, socket_name)
        }
        ClusterHostStatus::Failed if out.exit_code == Some(127) => {
            TmuxIdentityProbeResult::NotInstalled
        }
        _ => TmuxIdentityProbeResult::Unknown(
            out.error
                .unwrap_or_else(|| format!("name probe status {:?}", out.status)),
        ),
    }
}

fn ensure_host_allows_tmux_mutation(
    store: &Store,
    host_id: &str,
    action_label: &str,
) -> FlipResult<()> {
    let gov = store.resolve_host_governance(host_id)?;
    if gov.protection_mode == HostProtectionMode::StrictReadonly {
        return Err(FlipError::PolicyDenied {
            code: "HOST_STRICT_READONLY_DENIED".into(),
            stage: "tmux".into(),
            message: format!(
                "Host is in Strict Read-Only mode: tmux '{action_label}' is strictly blocked (only read-only discovery is permitted)."
            ),
        });
    }
    Ok(())
}

/// Enforce D1=B: `StrictReadonly` hosts forbid ANY `tmux attach` (including `-r`).
pub fn ensure_host_allows_tmux_attach(store: &Store, host_id: &str) -> FlipResult<()> {
    let gov = store.resolve_host_governance(host_id)?;
    if gov.protection_mode == HostProtectionMode::StrictReadonly {
        return Err(FlipError::PolicyDenied {
            code: "HOST_STRICT_READONLY_DENIED".into(),
            stage: "tmux".into(),
            message: "Host is in Strict Read-Only mode: attaching to remote tmux sessions (including read-only -r) is blocked in v0.6.0.".into(),
        });
    }
    Ok(())
}

fn normalize_opt_socket_name(raw: Option<&str>) -> FlipResult<Option<String>> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_tmux_socket_name)
        .transpose()
}

fn resolve_effective_tmux_host_params(
    store: &Store,
    host_id: &str,
    socket_override: Option<&str>,
) -> FlipResult<(Option<String>, Option<String>, String)> {
    let merged = store.resolve_merged_host_config(host_id)?;
    let binary_path = merged
        .tmux
        .as_ref()
        .and_then(|t| t.binary_path.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_tmux_binary_path)
        .transpose()?;
    let configured_socket = normalize_opt_socket_name(
        merged.tmux.as_ref().and_then(|t| t.socket_name.as_deref()),
    )?;
    let socket_name = match normalize_opt_socket_name(socket_override)? {
        Some(explicit) => Some(explicit),
        None => configured_socket,
    };
    let conn_hash = ConnectionIdentitySnapshot::for_host(store, host_id)?.identity_hash;
    Ok((binary_path, socket_name, conn_hash))
}

/// Resolve mutation parameters for an operation bound to a frozen `expected_identity` (CR P1-02).
/// Treats `expected.socket_name == None` as the explicit default tmux socket (NEVER re-inheriting
/// a newly configured host/group socket), verifies both connection identity and configured socket
/// have not drifted, and returns the exact frozen socket for BOTH verification and execution.
fn resolve_tmux_mutation_params(
    store: &Store,
    host_id: &str,
    expected: &TmuxSessionIdentity,
) -> FlipResult<(Option<String>, Option<String>, String)> {
    let merged = store.resolve_merged_host_config(host_id)?;
    let binary_path = merged
        .tmux
        .as_ref()
        .and_then(|t| t.binary_path.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_tmux_binary_path)
        .transpose()?;
    let configured_socket = normalize_opt_socket_name(
        merged.tmux.as_ref().and_then(|t| t.socket_name.as_deref()),
    )?;
    let frozen_socket = normalize_opt_socket_name(expected.socket_name.as_deref())?;
    let conn_hash = ConnectionIdentitySnapshot::for_host(store, host_id)?.identity_hash;

    if expected.connection_identity_hash != conn_hash {
        return Err(FlipError::PolicyDenied {
            code: "TMUX_CONNECTION_IDENTITY_DRIFT".into(),
            stage: "tmux".into(),
            message: "Host SSH connection identity changed since the tmux list was loaded. Refresh before retrying.".into(),
        });
    }
    if frozen_socket != configured_socket {
        return Err(FlipError::PolicyDenied {
            code: "TMUX_SOCKET_CONFIG_DRIFT".into(),
            stage: "tmux".into(),
            message: "Host tmux socket configuration changed since the tmux list was loaded. Refresh before retrying.".into(),
        });
    }
    Ok((binary_path, frozen_socket, conn_hash))
}

/// Best-effort single-exec discovery of a remote host's `tmux` sessions, windows, panes & clients.
/// Allowed on `Standard`, `Guarded`, and `StrictReadonly` hosts (fixed read-only probe, zero PTY input).
pub async fn discover_host_tmux(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    req: TmuxDiscoverRequest,
) -> FlipResult<TmuxHostInventory> {
    let merged = store.resolve_merged_host_config(&req.host_id)?;
    let (binary_path, socket_name, conn_hash) =
        resolve_effective_tmux_host_params(&store, &req.host_id, req.socket_name.as_deref())?;

    let script = build_discover_script(binary_path.as_deref(), socket_name.as_deref())?;
    let acquired = acquire_host_ssh_handle(
        &store,
        &sessions,
        &req.host_id,
        &conn_hash,
        req.source_session_id.as_deref(),
        req.on_demand_connect,
        req.accept_new_host_keys,
        DEFAULT_TMUX_DISCOVER_TIMEOUT,
    )
    .await?;

    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let submitted = AtomicBool::new(false);
    let out = run_ssh_exec_command(
        &acquired.handle,
        &script,
        DEFAULT_TMUX_DISCOVER_TIMEOUT,
        MAX_TMUX_DISCOVER_BYTES,
        false,
        cancel_rx,
        &submitted,
    )
    .await;
    let source = acquired.source.clone();
    acquired.release().await;

    if out.status == ClusterHostStatus::ExecRejectedBeforeSend {
        return Err(FlipError::PolicyDenied {
            code: "TMUX_EXEC_REJECTED_BY_SERVER".into(),
            stage: "tmux".into(),
            message: "Remote SSH server rejected the exec channel (for example a menu-based bastion host). Flip will not fall back to PTY injection.".into(),
        });
    }
    if out.stdout.lines().any(|l| l.trim() == NOT_FOUND_MARKER) {
        return Ok(parse_discover_output(
            &out.stdout,
            out.truncated,
            &merged.host_id,
            &merged.label,
            merged.environment.as_str(),
            merged.protection_mode,
            &conn_hash,
            socket_name,
            source,
        ));
    }
    if matches!(
        out.status,
        ClusterHostStatus::TimedOut
            | ClusterHostStatus::ConnectFailed
            | ClusterHostStatus::OutcomeUnknown
            | ClusterHostStatus::CompletedMissingExit
    ) {
        return Err(FlipError::SshProtocol {
            stage: "tmux_discover".into(),
            message: out
                .error
                .unwrap_or_else(|| format!("tmux discovery failed ({:?})", out.status)),
        });
    }

    let mut inv = parse_discover_output(
        &out.stdout,
        out.truncated,
        &merged.host_id,
        &merged.label,
        merged.environment.as_str(),
        merged.protection_mode,
        &conn_hash,
        socket_name.clone(),
        source,
    );

    // Correlate currently open Flip tabs attached to each remote tmux session (privacy-isolated!).
    let source_sid = req.source_session_id.as_deref();
    let live_flip_sessions = sessions.list_sessions();
    for fs in live_flip_sessions {
        if fs.kind != SessionKind::Ssh || fs.state != SessionState::Running {
            continue;
        }
        if fs.host_id.as_deref() != Some(merged.host_id.as_str()) {
            continue;
        }
        // Ignore stale tabs whose connect-time SSH identity no longer matches current host config.
        if sessions.get_ssh_connected_identity_hash(&fs.session_id).as_deref()
            != Some(conn_hash.as_str())
        {
            continue;
        }
        // Privacy isolation (P1-6): never expose another private session across tabs.
        if fs.private_mode && source_sid != Some(fs.session_id.as_str()) {
            continue;
        }
        let Some(ref binding) = fs.tmux_binding else {
            continue;
        };
        if binding.socket_name != socket_name {
            continue;
        }
        for ts in &mut inv.sessions {
            let id_match = binding
                .session_id
                .as_deref()
                .is_some_and(|id| id == ts.id);
            let name_match = binding.session_id.is_none() && binding.session_name == ts.name;
            if id_match || name_match {
                ts.flip_attached_session_ids.push(fs.session_id.clone());
            }
        }
    }

    Ok(inv)
}

pub async fn create_tmux_session(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    req: TmuxCreateSessionRequest,
) -> FlipResult<TmuxOpResult> {
    ensure_host_allows_tmux_mutation(&store, &req.host_id, "create_session")?;
    let (binary_path, socket_name, conn_hash) =
        resolve_effective_tmux_host_params(&store, &req.host_id, req.socket_name.as_deref())?;

    // Validate parameters up-front before touching SSH.
    validate_tmux_session_name(&req.name)?;
    if let Some(ref wn) = req.window_name
        && !wn.trim().is_empty()
    {
        validate_tmux_window_name(wn)?;
    }
    if let Some(ref dir) = req.start_dir
        && !dir.trim().is_empty()
    {
        validate_tmux_start_dir(dir)?;
    }

    let acquired = acquire_host_ssh_handle(
        &store,
        &sessions,
        &req.host_id,
        &conn_hash,
        req.source_session_id.as_deref(),
        req.on_demand_connect,
        req.accept_new_host_keys,
        DEFAULT_TMUX_CONTROL_TIMEOUT,
    )
    .await?;

    // Check remote tmux version when `start_dir` is specified so tmux 1.8 fails with explicit capability error.
    let mut remote_version: Option<(u32, u32)> = None;
    if req.start_dir.as_deref().is_some_and(|d| !d.trim().is_empty()) {
        let ver_cmd = {
            let (preamble, _) = build_tmux_preamble(binary_path.as_deref(), socket_name.as_deref())?;
            format!(r#"{preamble}; "$TMUX_BIN" -V 2>&1 || true"#)
        };
        let (_tx, rx) = watch::channel(false);
        let sub = AtomicBool::new(false);
        let ver_out = run_ssh_exec_command(
            &acquired.handle,
            &ver_cmd,
            DEFAULT_TMUX_IDENTITY_PROBE_TIMEOUT,
            4096,
            false,
            rx,
            &sub,
        )
        .await;
        if ver_out.stdout.lines().any(|l| l.trim() == NOT_FOUND_MARKER) {
            acquired.release().await;
            return Err(FlipError::NotFound("tmux is not installed on the remote host".into()));
        }
        remote_version = parse_tmux_version(&ver_out.stdout);
    }

    let cmd = match build_create_session_command(
        binary_path.as_deref(),
        socket_name.as_deref(),
        &req.name,
        req.window_name.as_deref(),
        req.start_dir.as_deref(),
        remote_version,
    ) {
        Ok(c) => c,
        Err(e) => {
            acquired.release().await;
            return Err(e);
        }
    };

    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let submitted = AtomicBool::new(false);
    let out = run_ssh_exec_command(
        &acquired.handle,
        &cmd,
        DEFAULT_TMUX_CONTROL_TIMEOUT,
        MAX_TMUX_CONTROL_BYTES,
        false,
        cancel_rx,
        &submitted,
    )
    .await;
    acquired.release().await;

    let op_status = map_exec_status_to_tmux_op(out.status);
    let created_identity = if op_status == TmuxOpStatus::Succeeded {
        out.stdout
            .lines()
            .find(|l| !l.trim().is_empty())
            .and_then(|line| {
                let cols: Vec<&str> = line.trim_end_matches('\r').split(FIELD_SEP).collect();
                if cols.len() >= 5 && validate_tmux_session_id(cols[2].trim()).is_ok() {
                    Some(build_session_identity(
                        &conn_hash,
                        socket_name.as_deref(),
                        parse_opt_u64(cols[0]),
                        parse_opt_i64(cols[1]),
                        cols[2].trim().to_string(),
                        parse_opt_i64(cols[3]),
                        cols[4].trim().to_string(),
                    ))
                } else {
                    None
                }
            })
    } else {
        None
    };

    Ok(TmuxOpResult {
        status: op_status,
        outcome_unknown: op_status == TmuxOpStatus::OutcomeUnknown,
        created_identity,
        message: match op_status {
            TmuxOpStatus::Succeeded => Some(format!("Created tmux session '{}'", req.name.trim())),
            TmuxOpStatus::OutcomeUnknown => Some(
                "Connection lost or timed out after submitting tmux new-session; refresh to confirm remote state (never auto-retried).".into(),
            ),
            TmuxOpStatus::Failed => Some(
                out.stderr
                    .trim()
                    .non_empty_or(out.error.as_deref().unwrap_or("tmux new-session failed")),
            ),
        },
        error_code: match op_status {
            TmuxOpStatus::Succeeded => None,
            TmuxOpStatus::OutcomeUnknown => Some("TMUX_OUTCOME_UNKNOWN".into()),
            TmuxOpStatus::Failed => Some(if out.status == ClusterHostStatus::ExecRejectedBeforeSend {
                "TMUX_EXEC_REJECTED_BY_SERVER".into()
            } else {
                "TMUX_OP_FAILED".into()
            }),
        },
    })
}

async fn verify_expected_identity_before_mutation(
    handle: &Arc<client::Handle<FlipSshHandler>>,
    binary_path: Option<&str>,
    frozen_socket: Option<&str>,
    expected: &TmuxSessionIdentity,
    current_conn_hash: &str,
) -> FlipResult<(TmuxSessionIdentity, Option<(u32, u32)>)> {
    if expected.connection_identity_hash != current_conn_hash {
        return Err(FlipError::PolicyDenied {
            code: "TMUX_CONNECTION_IDENTITY_DRIFT".into(),
            stage: "tmux".into(),
            message: "Host SSH connection identity changed since the tmux list was loaded. Refresh before retrying.".into(),
        });
    }
    match probe_tmux_identity_on_handle(
        handle,
        binary_path,
        frozen_socket,
        &expected.session_id,
        current_conn_hash,
        DEFAULT_TMUX_IDENTITY_PROBE_TIMEOUT,
    )
    .await
    {
        TmuxIdentityProbeResult::Found {
            identity: live,
            version,
            ..
        } => {
            if !expected.matches_live_manual(&live) {
                return Err(FlipError::PolicyDenied {
                    code: "TMUX_SESSION_IDENTITY_MISMATCH".into(),
                    stage: "tmux".into(),
                    message: "Remote tmux session identity no longer matches the selected target (session recreated or server restarted). Refresh and re-select.".into(),
                });
            }
            Ok((live, version))
        }
        TmuxIdentityProbeResult::NotFound => Err(FlipError::NotFound(format!(
            "Remote tmux session '{}' ({}) no longer exists",
            expected.session_name, expected.session_id
        ))),
        TmuxIdentityProbeResult::NotInstalled => {
            Err(FlipError::NotFound("tmux is not installed on the remote host".into()))
        }
        TmuxIdentityProbeResult::Unknown(reason) => Err(FlipError::SshProtocol {
            stage: "tmux_verify".into(),
            message: format!("Could not verify remote tmux session identity: {reason}"),
        }),
    }
}

pub async fn rename_tmux_session(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    req: TmuxRenameSessionRequest,
) -> FlipResult<TmuxOpResult> {
    ensure_host_allows_tmux_mutation(&store, &req.host_id, "rename_session")?;
    validate_tmux_session_name(&req.new_name)?;
    let (binary_path, frozen_socket, conn_hash) =
        resolve_tmux_mutation_params(&store, &req.host_id, &req.expected_identity)?;

    let acquired = acquire_host_ssh_handle(
        &store,
        &sessions,
        &req.host_id,
        &conn_hash,
        req.source_session_id.as_deref(),
        req.on_demand_connect,
        req.accept_new_host_keys,
        DEFAULT_TMUX_CONTROL_TIMEOUT,
    )
    .await?;

    if let Err(e) = verify_expected_identity_before_mutation(
        &acquired.handle,
        binary_path.as_deref(),
        frozen_socket.as_deref(),
        &req.expected_identity,
        &conn_hash,
    )
    .await
    {
        acquired.release().await;
        return Err(e);
    }

    let cmd = build_rename_session_command(
        binary_path.as_deref(),
        frozen_socket.as_deref(),
        &req.expected_identity.session_id,
        &req.new_name,
    )?;
    let (_tx, rx) = watch::channel(false);
    let sub = AtomicBool::new(false);
    let out = run_ssh_exec_command(
        &acquired.handle,
        &cmd,
        DEFAULT_TMUX_CONTROL_TIMEOUT,
        MAX_TMUX_CONTROL_BYTES,
        false,
        rx,
        &sub,
    )
    .await;
    acquired.release().await;

    let op_status = map_exec_status_to_tmux_op(out.status);
    Ok(TmuxOpResult {
        status: op_status,
        outcome_unknown: op_status == TmuxOpStatus::OutcomeUnknown,
        created_identity: None,
        message: match op_status {
            TmuxOpStatus::Succeeded => Some(format!("Renamed tmux session to '{}'", req.new_name.trim())),
            TmuxOpStatus::OutcomeUnknown => Some(
                "Connection lost or timed out after submitting tmux rename-session; refresh to confirm remote state.".into(),
            ),
            TmuxOpStatus::Failed => Some(
                out.stderr
                    .trim()
                    .non_empty_or(out.error.as_deref().unwrap_or("tmux rename-session failed")),
            ),
        },
        error_code: match op_status {
            TmuxOpStatus::Succeeded => None,
            TmuxOpStatus::OutcomeUnknown => Some("TMUX_OUTCOME_UNKNOWN".into()),
            TmuxOpStatus::Failed => Some("TMUX_OP_FAILED".into()),
        },
    })
}

pub async fn create_tmux_window(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    req: TmuxCreateWindowRequest,
) -> FlipResult<TmuxOpResult> {
    ensure_host_allows_tmux_mutation(&store, &req.host_id, "create_window")?;
    let (binary_path, frozen_socket, conn_hash) =
        resolve_tmux_mutation_params(&store, &req.host_id, &req.expected_identity)?;

    let acquired = acquire_host_ssh_handle(
        &store,
        &sessions,
        &req.host_id,
        &conn_hash,
        req.source_session_id.as_deref(),
        req.on_demand_connect,
        req.accept_new_host_keys,
        DEFAULT_TMUX_CONTROL_TIMEOUT,
    )
    .await?;

    let (_, version) = match verify_expected_identity_before_mutation(
        &acquired.handle,
        binary_path.as_deref(),
        frozen_socket.as_deref(),
        &req.expected_identity,
        &conn_hash,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            acquired.release().await;
            return Err(e);
        }
    };

    let cmd = match build_create_window_command(
        binary_path.as_deref(),
        frozen_socket.as_deref(),
        &req.expected_identity.session_id,
        req.window_name.as_deref(),
        req.start_dir.as_deref(),
        version,
    ) {
        Ok(c) => c,
        Err(e) => {
            acquired.release().await;
            return Err(e);
        }
    };

    let (_tx, rx) = watch::channel(false);
    let sub = AtomicBool::new(false);
    let out = run_ssh_exec_command(
        &acquired.handle,
        &cmd,
        DEFAULT_TMUX_CONTROL_TIMEOUT,
        MAX_TMUX_CONTROL_BYTES,
        false,
        rx,
        &sub,
    )
    .await;
    acquired.release().await;

    let op_status = map_exec_status_to_tmux_op(out.status);
    Ok(TmuxOpResult {
        status: op_status,
        outcome_unknown: op_status == TmuxOpStatus::OutcomeUnknown,
        created_identity: None,
        message: match op_status {
            TmuxOpStatus::Succeeded => Some("Created new tmux window".into()),
            TmuxOpStatus::OutcomeUnknown => Some(
                "Connection lost or timed out after submitting tmux new-window; refresh to confirm remote state.".into(),
            ),
            TmuxOpStatus::Failed => Some(
                out.stderr
                    .trim()
                    .non_empty_or(out.error.as_deref().unwrap_or("tmux new-window failed")),
            ),
        },
        error_code: match op_status {
            TmuxOpStatus::Succeeded => None,
            TmuxOpStatus::OutcomeUnknown => Some("TMUX_OUTCOME_UNKNOWN".into()),
            TmuxOpStatus::Failed => Some("TMUX_OP_FAILED".into()),
        },
    })
}

pub async fn detach_tmux_client(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    req: TmuxDetachClientRequest,
) -> FlipResult<TmuxOpResult> {
    ensure_host_allows_tmux_mutation(&store, &req.host_id, "detach_client")?;
    validate_tmux_client_tty(&req.client_tty)?;
    let (binary_path, socket_name, conn_hash) = if req.socket_frozen {
        let merged = store.resolve_merged_host_config(&req.host_id)?;
        let bin = merged
            .tmux
            .as_ref()
            .and_then(|t| t.binary_path.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(validate_tmux_binary_path)
            .transpose()?;
        let configured_socket = normalize_opt_socket_name(
            merged.tmux.as_ref().and_then(|t| t.socket_name.as_deref()),
        )?;
        let frozen_socket = normalize_opt_socket_name(req.socket_name.as_deref())?;
        let hash = ConnectionIdentitySnapshot::for_host(&store, &req.host_id)?.identity_hash;
        if let Some(ref exp_hash) = req.expected_connection_identity_hash
            && exp_hash != &hash
        {
            return Err(FlipError::PolicyDenied {
                code: "TMUX_CONNECTION_IDENTITY_DRIFT".into(),
                stage: "tmux".into(),
                message: "Host SSH connection identity changed since the tmux list was loaded. Refresh before retrying.".into(),
            });
        }
        if frozen_socket != configured_socket {
            return Err(FlipError::PolicyDenied {
                code: "TMUX_SOCKET_CONFIG_DRIFT".into(),
                stage: "tmux".into(),
                message: "Host tmux socket configuration changed since the tmux list was loaded. Refresh before retrying.".into(),
            });
        }
        (bin, frozen_socket, hash)
    } else {
        let (bin, sock, hash) =
            resolve_effective_tmux_host_params(&store, &req.host_id, req.socket_name.as_deref())?;
        if let Some(ref exp_hash) = req.expected_connection_identity_hash
            && exp_hash != &hash
        {
            return Err(FlipError::PolicyDenied {
                code: "TMUX_CONNECTION_IDENTITY_DRIFT".into(),
                stage: "tmux".into(),
                message: "Host SSH connection identity changed since the tmux list was loaded. Refresh before retrying.".into(),
            });
        }
        (bin, sock, hash)
    };

    let cmd = build_detach_client_command(
        binary_path.as_deref(),
        socket_name.as_deref(),
        &req.client_tty,
    )?;
    let acquired = acquire_host_ssh_handle(
        &store,
        &sessions,
        &req.host_id,
        &conn_hash,
        req.source_session_id.as_deref(),
        req.on_demand_connect,
        req.accept_new_host_keys,
        DEFAULT_TMUX_CONTROL_TIMEOUT,
    )
    .await?;

    let (_tx, rx) = watch::channel(false);
    let sub = AtomicBool::new(false);
    let out = run_ssh_exec_command(
        &acquired.handle,
        &cmd,
        DEFAULT_TMUX_CONTROL_TIMEOUT,
        MAX_TMUX_CONTROL_BYTES,
        false,
        rx,
        &sub,
    )
    .await;
    acquired.release().await;

    let op_status = map_exec_status_to_tmux_op(out.status);
    Ok(TmuxOpResult {
        status: op_status,
        outcome_unknown: op_status == TmuxOpStatus::OutcomeUnknown,
        created_identity: None,
        message: match op_status {
            TmuxOpStatus::Succeeded => Some(format!("Detached client {}", req.client_tty)),
            TmuxOpStatus::OutcomeUnknown => Some(
                "Connection lost or timed out after submitting tmux detach-client; refresh to confirm remote state.".into(),
            ),
            TmuxOpStatus::Failed => Some(
                out.stderr
                    .trim()
                    .non_empty_or(out.error.as_deref().unwrap_or("tmux detach-client failed")),
            ),
        },
        error_code: match op_status {
            TmuxOpStatus::Succeeded => None,
            TmuxOpStatus::OutcomeUnknown => Some("TMUX_OUTCOME_UNKNOWN".into()),
            TmuxOpStatus::Failed => Some("TMUX_OP_FAILED".into()),
        },
    })
}

pub async fn kill_tmux_session(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    req: TmuxKillSessionRequest,
) -> FlipResult<TmuxOpResult> {
    ensure_host_allows_tmux_mutation(&store, &req.host_id, "kill_session")?;
    let (binary_path, frozen_socket, conn_hash) =
        resolve_tmux_mutation_params(&store, &req.host_id, &req.expected_identity)?;

    let acquired = acquire_host_ssh_handle(
        &store,
        &sessions,
        &req.host_id,
        &conn_hash,
        req.source_session_id.as_deref(),
        req.on_demand_connect,
        req.accept_new_host_keys,
        DEFAULT_TMUX_CONTROL_TIMEOUT,
    )
    .await?;

    // Strict live identity re-verification before destructive kill (P1-1 + CR P1-02).
    let (live, _) = match verify_expected_identity_before_mutation(
        &acquired.handle,
        binary_path.as_deref(),
        frozen_socket.as_deref(),
        &req.expected_identity,
        &conn_hash,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            acquired.release().await;
            return Err(e);
        }
    };

    if req.confirm_session_name.trim() != live.session_name {
        acquired.release().await;
        return Err(FlipError::PolicyDenied {
            code: "TMUX_KILL_CONFIRM_MISMATCH".into(),
            stage: "tmux".into(),
            message: format!(
                "Kill confirmation name '{}' does not match live remote session name '{}'. Refresh and confirm again.",
                req.confirm_session_name.trim(),
                live.session_name
            ),
        });
    }

    let cmd = build_kill_session_command(
        binary_path.as_deref(),
        frozen_socket.as_deref(),
        &live.session_id,
    )?;
    let (_tx, rx) = watch::channel(false);
    let sub = AtomicBool::new(false);
    let out = run_ssh_exec_command(
        &acquired.handle,
        &cmd,
        DEFAULT_TMUX_CONTROL_TIMEOUT,
        MAX_TMUX_CONTROL_BYTES,
        false,
        rx,
        &sub,
    )
    .await;
    acquired.release().await;

    let op_status = map_exec_status_to_tmux_op(out.status);
    Ok(TmuxOpResult {
        status: op_status,
        outcome_unknown: op_status == TmuxOpStatus::OutcomeUnknown,
        created_identity: None,
        message: match op_status {
            TmuxOpStatus::Succeeded => Some(format!(
                "Killed tmux session '{}' ({})",
                live.session_name, live.session_id
            )),
            TmuxOpStatus::OutcomeUnknown => Some(
                "Connection lost or timed out after submitting tmux kill-session; refresh to confirm remote state (never auto-retried).".into(),
            ),
            TmuxOpStatus::Failed => Some(
                out.stderr
                    .trim()
                    .non_empty_or(out.error.as_deref().unwrap_or("tmux kill-session failed")),
            ),
        },
        error_code: match op_status {
            TmuxOpStatus::Succeeded => None,
            TmuxOpStatus::OutcomeUnknown => Some("TMUX_OUTCOME_UNKNOWN".into()),
            TmuxOpStatus::Failed => Some("TMUX_OP_FAILED".into()),
        },
    })
}

trait StrFallback {
    fn non_empty_or(&self, fallback: &str) -> String;
}

impl StrFallback for str {
    fn non_empty_or(&self, fallback: &str) -> String {
        if self.is_empty() {
            fallback.to_string()
        } else {
            self.to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_name_validator_blocks_dot_colon_hash_and_leading_dash() {
        assert!(validate_tmux_session_name("ops-deploy_01").is_ok());
        assert!(validate_tmux_session_name("ops.deploy").is_err());
        assert!(validate_tmux_session_name("ops:1").is_err());
        assert!(validate_tmux_session_name("ops#(id)").is_err());
        assert!(validate_tmux_session_name("-t").is_err());
        assert!(validate_tmux_session_name("$0").is_err());
        assert!(validate_tmux_session_name("has space").is_err());
    }

    #[test]
    fn start_dir_and_window_name_block_tmux_format_injection() {
        assert!(validate_tmux_start_dir("/opt/app/current").is_ok());
        assert!(validate_tmux_start_dir("/tmp/#(id)").is_err());
        assert!(validate_tmux_start_dir("/tmp/#{pane_pid}").is_err());
        assert!(validate_tmux_start_dir("/tmp/a\nb").is_err());

        assert!(validate_tmux_window_name("logs-api").is_ok());
        assert!(validate_tmux_window_name("#(curl evil)").is_err());
        assert!(validate_tmux_window_name("win$(id)").is_err());
    }

    #[test]
    fn binary_path_validator_restricts_to_tmux_basename() {
        assert_eq!(validate_tmux_binary_path("tmux").unwrap(), "tmux");
        assert_eq!(
            validate_tmux_binary_path("/opt/homebrew/bin/tmux").unwrap(),
            "/opt/homebrew/bin/tmux"
        );
        assert!(validate_tmux_binary_path("/usr/bin/sh").is_err());
        assert!(validate_tmux_binary_path("/usr/bin/../bin/tmux").is_err());
        assert!(validate_tmux_binary_path("tmux; id").is_err());
    }

    #[test]
    fn version_parser_and_capability_matrix_handle_legacy_and_modern_tmux() {
        assert_eq!(parse_tmux_version("tmux 1.8"), Some((1, 8)));
        assert_eq!(parse_tmux_version("tmux 2.9a"), Some((2, 9)));
        assert_eq!(parse_tmux_version("tmux 3.5a"), Some((3, 5)));
        assert_eq!(parse_tmux_version("tmux next-3.6"), Some((3, 6)));

        let c18 = TmuxCapabilities::from_version(Some((1, 8)));
        assert!(!c18.supports_start_dir);
        assert!(!c18.supports_strong_identity);
        assert!(!c18.supports_attach_no_env);
        assert!(!c18.supports_exact_name_prefix);
        assert!(!c18.supports_passthrough);

        let c34 = TmuxCapabilities::from_version(Some((3, 4)));
        assert!(c34.supports_start_dir);
        assert!(c34.supports_strong_identity);
        assert!(c34.supports_attach_no_env);
        assert!(c34.supports_exact_name_prefix);
        assert!(c34.supports_passthrough);

        // tmux 1.8 rejects `-c` start_dir cleanly
        let err = build_create_session_command(None, None, "ops", None, Some("/tmp"), Some((1, 8)))
            .unwrap_err();
        assert!(err.to_string().contains("1.9"));
    }

    #[test]
    fn discover_parser_handles_3_4_and_1_8_and_redacts_secrets_and_truncation() {
        let sep = FIELD_SEP;
        let sample = format!(
            "{SECTION_VERSION}\ntmux 3.4\n\
             {SECTION_SESSIONS}\n12345{sep}1700000000{sep}$0{sep}ops-deploy{sep}1{sep}1{sep}1700000100{sep}1700000200{sep}\n\
             {SECTION_WINDOWS}\n$0{sep}@0{sep}0{sep}deploy{sep}1{sep}1{sep}abcd\n\
             {SECTION_PANES}\n$0{sep}@0{sep}%0{sep}0{sep}1{sep}curl{sep}/opt/app{sep}Authorization: Bearer sk-secret1234567890abcdef{sep}2222{sep}120{sep}40{sep}0\n\
             {SECTION_CLIENTS}\n/dev/pts/1{sep}ops-deploy{sep}$0{sep}120{sep}40{sep}0{sep}1700000200\n"
        );
        let inv = parse_discover_output(
            &sample,
            false,
            "h1",
            "prod-01",
            "prod",
            HostProtectionMode::Guarded,
            "hash-a",
            None,
            TmuxTransportSource::ReusedSession,
        );
        assert!(inv.installed);
        assert!(inv.server_running);
        assert!(!inv.incomplete);
        assert_eq!(inv.version_major_minor, Some((3, 4)));
        assert_eq!(inv.sessions.len(), 1);
        let s = &inv.sessions[0];
        assert_eq!(s.id, "$0");
        assert_eq!(s.identity.identity_strength, TmuxIdentityStrength::Strong);
        assert_eq!(s.identity.server_pid, Some(12345));
        assert_eq!(s.windows.len(), 1);
        assert_eq!(s.windows[0].panes.len(), 1);
        assert!(!s.windows[0].panes[0].title.contains("sk-secret1234567890abcdef"));
        assert_eq!(s.clients.len(), 1);

        // Truncated output marks incomplete = true
        let trunc_inv = parse_discover_output(
            &sample,
            true,
            "h1",
            "prod-01",
            "prod",
            HostProtectionMode::Standard,
            "hash-a",
            None,
            TmuxTransportSource::ReusedSession,
        );
        assert!(trunc_inv.truncated);
        assert!(trunc_inv.incomplete);

        // Legacy tmux 1.8 (empty pid / start_time / activity / pane_dead) degrades to WeakLegacyTmux
        let legacy = format!(
            "{SECTION_VERSION}\ntmux 1.8\n\
             {SECTION_SESSIONS}\n{sep}{sep}$0{sep}legacy{sep}1{sep}0{sep}1700000100{sep}{sep}\n\
             {SECTION_WINDOWS}\n$0{sep}@0{sep}0{sep}bash{sep}1{sep}1{sep}\n\
             {SECTION_PANES}\n$0{sep}@0{sep}%0{sep}0{sep}1{sep}bash{sep}/root{sep}title{sep}99{sep}80{sep}24{sep}\n\
             {SECTION_CLIENTS}\n"
        );
        let linv = parse_discover_output(
            &legacy,
            false,
            "h1",
            "centos7",
            "dev",
            HostProtectionMode::Standard,
            "hash-b",
            None,
            TmuxTransportSource::ReusedSession,
        );
        assert!(linv.installed);
        assert!(linv.server_running);
        assert_eq!(linv.sessions[0].identity.identity_strength, TmuxIdentityStrength::WeakLegacyTmux);
    }

    #[test]
    fn identity_matching_detects_server_restart_recreated_session_and_host_drift() {
        let base = TmuxSessionIdentity {
            connection_identity_hash: "conn-1".into(),
            socket_name: None,
            server_pid: Some(1000),
            server_start_time: Some(1700000000),
            session_id: "$0".into(),
            session_created: Some(1700000100),
            session_name: "deploy".into(),
            identity_strength: TmuxIdentityStrength::Strong,
        };
        let mut renamed = base.clone();
        renamed.session_name = "deploy-v2".into();
        assert!(base.matches_live(&renamed));

        let mut recreated = base.clone();
        recreated.session_created = Some(1700000999);
        assert!(!base.matches_live(&recreated));

        let mut server_restarted = base.clone();
        server_restarted.server_pid = Some(2000);
        assert!(!base.matches_live(&server_restarted));

        let mut host_drifted = base.clone();
        host_drifted.connection_identity_hash = "conn-2".into();
        assert!(!base.matches_live(&host_drifted));

        let mut weak = base.clone();
        weak.identity_strength = TmuxIdentityStrength::WeakLegacyTmux;
        assert!(!weak.matches_live(&weak));
    }

    #[test]
    fn outcome_unknown_mapping_never_reports_ambiguous_states_as_success() {
        assert_eq!(
            map_exec_status_to_tmux_op(ClusterHostStatus::Succeeded),
            TmuxOpStatus::Succeeded
        );
        for st in [
            ClusterHostStatus::TimedOut,
            ClusterHostStatus::CompletedMissingExit,
            ClusterHostStatus::CancelledOutcomeUnknown,
            ClusterHostStatus::OutcomeUnknown,
        ] {
            assert_eq!(map_exec_status_to_tmux_op(st), TmuxOpStatus::OutcomeUnknown);
        }
        assert_eq!(
            map_exec_status_to_tmux_op(ClusterHostStatus::ExecRejectedBeforeSend),
            TmuxOpStatus::Failed
        );
    }

    #[test]
    fn attach_command_skips_select_window_when_read_only_and_uses_no_env_on_modern_tmux() {
        let ro_cmd = build_attach_exec_command(&TmuxAttachConfig {
            session_name: "deploy".into(),
            session_id: Some("$0".into()),
            window_id: Some("@2".into()),
            socket_name: None,
            binary_path: None,
            read_only: true,
            create_if_missing: false,
            expected_identity: None,
            tmux_version: Some((3, 4)),
            intent: TmuxAttachIntent::ManualInitial,
        })
        .unwrap();
        assert!(ro_cmd.contains("attach-session -r -E -t '$0'"));
        assert!(!ro_cmd.contains("select-window"));

        let rw_cmd = build_attach_exec_command(&TmuxAttachConfig {
            session_name: "deploy".into(),
            session_id: Some("$0".into()),
            window_id: Some("@2".into()),
            socket_name: Some("ops".into()),
            binary_path: None,
            read_only: false,
            create_if_missing: false,
            expected_identity: None,
            tmux_version: Some((3, 4)),
            intent: TmuxAttachIntent::ManualInitial,
        })
        .unwrap();
        assert!(rw_cmd.contains("-L 'ops' attach-session -t '$0' \\; select-window -t '@2'"));
    }
}

