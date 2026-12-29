//! Remote `tmux` leaf data types and pure input validators shared across `store`, `ssh`, and `tmux`.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};

/// Default fast identity probe timeout (pre-reconnect / post-exit liveness).
pub const DEFAULT_TMUX_IDENTITY_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
pub const TMUX_NOT_FOUND_MARKER: &str = "__FLIP_TMUX_NOT_FOUND__";
pub const TMUX_SECTION_VERSION: &str = "__FLIP_TMUX_VERSION__";
pub const TMUX_SECTION_SESSIONS: &str = "__FLIP_TMUX_SESSIONS__";
pub const TMUX_FIELD_SEP: &str = "::FLIP_SEP::";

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
            matches!(
                (
                    self.server_pid,
                    live.server_pid,
                    self.server_start_time,
                    live.server_start_time,
                ),
                (Some(p1), Some(p2), Some(t1), Some(t2)) if p1 == p2 && t1 == t2
            )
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
    #[serde(default)]
    pub control_mode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_pane_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_window_id: Option<String>,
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

pub fn build_tmux_preamble(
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
        r#"PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:/snap/bin:$PATH"; {bin_resolve}; if [ -z "$TMUX_BIN" ]; then printf '{TMUX_NOT_FOUND_MARKER}\n'; exit 127; fi"#
    );
    Ok((preamble, sock_flag))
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
        r##"{preamble}; SEP='{TMUX_FIELD_SEP}'; printf '{TMUX_SECTION_VERSION}\n'; "$TMUX_BIN" -V 2>&1 || true; printf '{TMUX_SECTION_SESSIONS}\n'; "$TMUX_BIN"{sock} list-sessions -F "#{{pid}}${{SEP}}#{{start_time}}${{SEP}}#{{session_id}}${{SEP}}#{{session_created}}${{SEP}}#{{session_name}}${{SEP}}#{{session_attached}}" 2>/dev/null | awk -F "$SEP" -v target={sid_esc} '$3 == target {{ print; exit 0 }}'"##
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
        r##"{preamble}; SEP='{TMUX_FIELD_SEP}'; printf '{TMUX_SECTION_VERSION}\n'; "$TMUX_BIN" -V 2>&1 || true; printf '{TMUX_SECTION_SESSIONS}\n'; "$TMUX_BIN"{sock} list-sessions -F "#{{pid}}${{SEP}}#{{start_time}}${{SEP}}#{{session_id}}${{SEP}}#{{session_created}}${{SEP}}#{{session_name}}${{SEP}}#{{session_attached}}" 2>/dev/null | awk -F "$SEP" -v target={name_esc} '$5 == target {{ print; exit 0 }}'"##
    ))
}

/// Build the POSIX `exec tmux attach-session ...` command for `request_pty + channel.exec`.
pub fn build_attach_exec_command(cfg: &TmuxAttachConfig) -> FlipResult<String> {
    let (preamble, sock) =
        build_tmux_preamble(cfg.binary_path.as_deref(), cfg.socket_name.as_deref())?;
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

pub fn build_session_identity(
    conn_hash: &str,
    socket_name: Option<&str>,
    server_pid: Option<u64>,
    server_start_time: Option<i64>,
    session_id: String,
    session_created: Option<i64>,
    session_name: String,
) -> TmuxSessionIdentity {
    let strength =
        if server_pid.is_some() && server_start_time.is_some() && session_created.is_some() {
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
