use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::discovery::resolve_identity_agent_path;
use crate::error::{FlipError, FlipResult};
use crate::store::Store;
use crate::store::entities::KeyStorageMode;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MoshAvailability {
    pub available: bool,
    pub binary_path: Option<String>,
    pub version: Option<String>,
    pub install_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MoshConnectRequest {
    pub host_id: String,
    #[serde(default)]
    pub mosh_binary: Option<String>,
    #[serde(default)]
    pub server_binary: Option<String>,
    #[serde(default)]
    pub port_range: Option<String>,
    #[serde(default)]
    pub predict_mode: Option<String>,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
    #[serde(default)]
    pub private_mode: bool,
}

fn default_cols() -> u16 {
    120
}
fn default_rows() -> u16 {
    34
}

#[derive(Debug, Clone)]
pub struct MoshLaunchSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub title: String,
}

pub fn find_mosh_binary(explicit: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let cand = dir.join("mosh");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for cand in [
        "/opt/homebrew/bin/mosh",
        "/usr/local/bin/mosh",
        "/usr/bin/mosh",
    ] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub fn check_mosh_availability(custom_binary: Option<&str>) -> MoshAvailability {
    let install_hint = "brew install mosh".to_string();
    let Some(bin) = find_mosh_binary(custom_binary) else {
        return MoshAvailability {
            available: false,
            binary_path: None,
            version: None,
            install_hint,
        };
    };
    let version = Command::new(&bin)
        .arg("--version")
        .output()
        .ok()
        .and_then(|out| {
            let text = String::from_utf8_lossy(&out.stdout);
            text.lines().next().map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty());

    MoshAvailability {
        available: true,
        binary_path: Some(bin.display().to_string()),
        version,
        install_hint,
    }
}

/// POSIX single-quote escaping for safely embedding paths/flags inside `mosh --ssh="..."`.
pub fn posix_shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':' | b'=' | b'@')
        })
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn validate_port_range(raw: &str) -> FlipResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(FlipError::InvalidArgument(
            "mosh port range cannot be empty".into(),
        ));
    }
    if let Some((a, b)) = trimmed.split_once(':') {
        let start: u16 = a.parse().map_err(|_| {
            FlipError::InvalidArgument(format!("invalid mosh port range: {trimmed}"))
        })?;
        let end: u16 = b.parse().map_err(|_| {
            FlipError::InvalidArgument(format!("invalid mosh port range: {trimmed}"))
        })?;
        if start == 0 || end < start {
            return Err(FlipError::InvalidArgument(format!(
                "invalid mosh port range {start}:{end}"
            )));
        }
        Ok(format!("{start}:{end}"))
    } else {
        let port: u16 = trimmed
            .parse()
            .map_err(|_| FlipError::InvalidArgument(format!("invalid mosh UDP port: {trimmed}")))?;
        if port == 0 {
            return Err(FlipError::InvalidArgument(
                "mosh UDP port must be > 0".into(),
            ));
        }
        Ok(port.to_string())
    }
}

pub fn build_mosh_launch_spec(
    store: &Store,
    req: &MoshConnectRequest,
) -> FlipResult<MoshLaunchSpec> {
    let merged = store.resolve_merged_host_config(&req.host_id)?;
    let host_mosh = merged.mosh.clone().unwrap_or_default();

    let bin_pref = req
        .mosh_binary
        .as_deref()
        .or(host_mosh.mosh_binary.as_deref());
    let mosh_bin = find_mosh_binary(bin_pref).ok_or_else(|| {
        FlipError::NotFound(
            "Local `mosh` client not found. Install via `brew install mosh` or configure custom binary path."
                .into(),
        )
    })?;

    let mut username = merged.username.clone();
    let mut explicit_key_id = merged.ssh_key_id.clone();
    if let Some(ref ident_id) = merged.identity_id
        && let Ok(ident) = store.get_identity(ident_id)
    {
        if username.is_none() {
            username = Some(ident.username);
        }
        if explicit_key_id.is_none() {
            explicit_key_id = ident.ssh_key_id;
        }
    }

    let mut ssh_parts: Vec<String> = vec!["ssh".into()];
    if merged.port != 22 {
        ssh_parts.push("-p".into());
        ssh_parts.push(merged.port.to_string());
    }
    if merged.identities_only {
        ssh_parts.push("-o".into());
        ssh_parts.push("IdentitiesOnly=yes".into());
    }
    if !merged.strict_host_key_checking {
        ssh_parts.push("-o".into());
        ssh_parts.push("StrictHostKeyChecking=no".into());
    }
    if let Some(ref key_id) = explicit_key_id
        && let Ok(rec) = store.get_ssh_key(key_id)
        && rec.storage_mode == KeyStorageMode::FileRef
        && let Some(ref kp) = rec.private_key_path
        && Path::new(kp).is_file()
    {
        ssh_parts.push("-i".into());
        ssh_parts.push(posix_shell_quote(kp));
    }

    let mut args: Vec<String> = Vec::new();
    let predict = req
        .predict_mode
        .as_deref()
        .or(host_mosh.predict_mode.as_deref())
        .unwrap_or("adaptive");
    if matches!(predict, "adaptive" | "always" | "never") {
        args.push(format!("--predict={predict}"));
    }
    if let Some(pr) = req
        .port_range
        .as_deref()
        .or(host_mosh.port_range.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let valid = validate_port_range(pr)?;
        args.push("-p".into());
        args.push(valid);
    }
    if let Some(srv) = req
        .server_binary
        .as_deref()
        .or(host_mosh.server_binary.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if srv.starts_with('-') || srv.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(FlipError::InvalidArgument(format!(
                "invalid mosh server binary path: {srv}"
            )));
        }
        args.push(format!("--server={srv}"));
    }
    if ssh_parts.len() > 1 {
        args.push(format!("--ssh={}", ssh_parts.join(" ")));
    }

    let target_spec = match username.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => format!("{u}@{}", merged.address),
        None => merged.address.clone(),
    };
    args.push("--".into());
    args.push(target_spec);

    let mut env = merged.env_variables.clone();
    if let Some(agent_path) = resolve_identity_agent_path(merged.identity_agent.as_deref()) {
        env.push(("SSH_AUTH_SOCK".into(), agent_path.display().to_string()));
    } else if merged.identity_agent.as_deref() == Some("none") {
        env.push(("SSH_AUTH_SOCK".into(), String::new()));
    }

    Ok(MoshLaunchSpec {
        program: mosh_bin.display().to_string(),
        args,
        env,
        title: format!("mosh: {}", merged.label),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_shell_quote_escapes_spaces_and_single_quotes() {
        assert_eq!(
            posix_shell_quote("/Users/me/.ssh/id_ed25519"),
            "/Users/me/.ssh/id_ed25519"
        );
        assert_eq!(
            posix_shell_quote("/Users/my key/id's"),
            "'/Users/my key/id'\\''s'"
        );
    }

    #[test]
    fn port_range_validation_accepts_single_and_range_and_rejects_bad() {
        assert_eq!(validate_port_range("60000:61000").unwrap(), "60000:61000");
        assert_eq!(validate_port_range("60001").unwrap(), "60001");
        assert!(validate_port_range("61000:60000").is_err());
        assert!(validate_port_range("0").is_err());
        assert!(validate_port_range("abc").is_err());
    }
}
