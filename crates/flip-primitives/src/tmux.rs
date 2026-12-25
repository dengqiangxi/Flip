//! Remote `tmux` leaf data types and pure input validators shared across `store`, `ssh`, and `tmux`.

use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TmuxAutoAttachMode {
    #[default]
    Off,
    Prompt,
    AttachOrCreate,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TmuxHostConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_name: Option<String>,
    #[serde(default)]
    pub auto_attach_mode: TmuxAutoAttachMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_session_name: Option<String>,
}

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
            false
        }
    }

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TmuxAttachIntent {
    #[default]
    ManualInitial,
    WorkspaceRestore,
    AutoReconnect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TmuxPostExitState {
    #[default]
    Active,
    DetachedAlive,
    SessionEnded,
    Unknown,
}

/// Request payload carried on `SshConnectRequest.tmux_attach` when opening/reconnecting a tmux tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TmuxAttachConfig {
    pub session_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default)]
    pub read_only: bool,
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
