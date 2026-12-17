pub mod client;
pub mod config_gen;
pub mod control;
pub mod proxy;
pub mod store;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::random_bytes;
use crate::error::{FlipError, FlipResult};
use crate::paths::set_mode_0600;
use crate::ssh::types::redact_sensitive;
use crate::store::{new_uuid_v7, now_iso_utc};

pub const ALL_MCP_SCOPES: &[&str] = &[
    "hosts:read",
    "sessions:read",
    "history:read",
    "logs:read",
    "sessions:write",
    "sessions:exec",
    "sftp:read",
    "sftp:write",
    "pf:write",
    "config:write",
];

pub const DEFAULT_MINIMAL_SCOPES: &[&str] = &["hosts:read", "sessions:read"];

pub const MAX_AUDIT_SUMMARY_BYTES: usize = 1024;
pub const MAX_GLOBAL_MCP_CONCURRENCY: usize = 4;

/// Constant-time byte comparison to prevent timing leaks on Bearer tokens (§6.16A).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Control file written atomically with 0600 permissions inside data_dir (0700) (§6.16A).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlFile {
    pub port: u16,
    pub token: String,
    pub pid: u32,
    pub started_at: String,
}

impl ControlFile {
    pub fn generate(port: u16) -> FlipResult<Self> {
        let rand = random_bytes::<32>()?;
        Ok(Self {
            port,
            token: HEXLOWER.encode(&rand),
            pid: std::process::id(),
            started_at: now_iso_utc(),
        })
    }

    pub fn path_in(data_dir: &Path) -> PathBuf {
        data_dir.join("control.json")
    }

    pub fn write_atomic(&self, data_dir: &Path) -> FlipResult<PathBuf> {
        let dest = Self::path_in(data_dir);
        let tmp = data_dir.join(format!("control.json.tmp.{}", new_uuid_v7()));
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| FlipError::Storage(format!("serialize control.json failed: {e}")))?;
        {
            let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
            f.write_all(&bytes)?;
            f.flush()?;
        }
        set_mode_0600(&tmp)?;
        fs::rename(&tmp, &dest)?;
        set_mode_0600(&dest)?;
        Ok(dest)
    }

    pub fn read_from(data_dir: &Path) -> FlipResult<Self> {
        let path = Self::path_in(data_dir);
        if !path.exists() {
            return Err(FlipError::NotFound(
                "FLIP_NOT_RUNNING: control.json not found — start flip first".into(),
            ));
        }
        let raw = fs::read_to_string(&path)?;
        serde_json::from_str(&raw)
            .map_err(|e| FlipError::Storage(format!("corrupt control.json: {e}")))
    }

    pub fn remove_if_owned(data_dir: &Path, expected_token: &str) {
        let path = Self::path_in(data_dir);
        if let Ok(cur) = Self::read_from(data_dir)
            && ct_eq(cur.token.as_bytes(), expected_token.as_bytes())
        {
            let _ = fs::remove_file(path);
        }
    }
}

/// Shell metacharacters or control characters that ALWAYS disqualify a command from session prefix allowlisting (§6.16A).
pub fn has_shell_metacharacters(cmd: &str) -> bool {
    cmd.contains(';')
        || cmd.contains('&')
        || cmd.contains('|')
        || cmd.contains('`')
        || cmd.contains('$')
        || cmd.contains('(')
        || cmd.contains(')')
        || cmd.contains('{')
        || cmd.contains('}')
        || cmd.contains('>')
        || cmd.contains('<')
        || cmd.contains('\\')
        || cmd.chars().any(|c| c.is_control())
}

/// Binaries (shells, interpreters, privilege escalators, destructive tools, network exfil)
/// that MUST NEVER be eligible for session prefix allowlisting even without metacharacters.
pub fn is_allowlist_blocked_binary(cmd: &str) -> bool {
    let Some(first) = cmd.split_whitespace().next() else {
        return true;
    };
    let base = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "fish"
            | "csh"
            | "tcsh"
            | "ksh"
            | "sudo"
            | "su"
            | "doas"
            | "eval"
            | "exec"
            | "env"
            | "nohup"
            | "xargs"
            | "find"
            | "rm"
            | "rmdir"
            | "mv"
            | "dd"
            | "mkfs"
            | "chmod"
            | "chown"
            | "kill"
            | "killall"
            | "pkill"
            | "curl"
            | "wget"
            | "nc"
            | "ncat"
            | "socat"
            | "ssh"
            | "scp"
            | "sftp"
            | "rsync"
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "node"
            | "deno"
            | "bun"
            | "osascript"
            | "launchctl"
            | "systemctl"
            | "diskutil"
            | "fdisk"
            | "parted"
            | "shred"
            | "wipefs"
            | "passwd"
            | "visudo"
            | "reboot"
            | "shutdown"
            | "halt"
            | "poweroff"
    )
}

/// Heuristic dangerous command detector — matches ALWAYS require interactive UI confirmation (§6.16A).
pub fn is_dangerous_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    let trimmed = lower.trim();
    if trimmed.is_empty() {
        return false;
    }
    let patterns = [
        "rm -rf",
        "rm -fr",
        "rm -r /",
        "rm -f /",
        "mkfs",
        "dd if=",
        "shutdown",
        "reboot",
        "halt",
        "poweroff",
        "init 0",
        "init 6",
        "chmod -r 777 /",
        "chown -r ",
        ":(){:|:&};:",
        "kill -9 1",
        "pkill -9",
        "diskutil erase",
        "fdisk",
        "parted",
        "wipefs",
        "shred ",
        "drop database",
        "drop table",
        "truncate table",
        "curl ",
        "wget ",
        "sudo ",
        "su -",
        "passwd",
        "visudo",
        "launchctl unload",
        "systemctl stop",
        "systemctl disable",
    ];
    for p in patterns {
        if lower.contains(p) {
            return true;
        }
    }
    false
}

/// Redact secrets and enforce `<= 1024 bytes` on MCP audit parameter summaries (§6.16A).
pub fn redact_audit_summary(raw: &str) -> String {
    let mut cleaned = redact_sensitive(raw);
    // Also mask JSON password/token/passphrase/key/cookie/secret fields
    for key in [
        "password",
        "passphrase",
        "privateKey",
        "private_key",
        "token",
        "secret",
        "authorization",
        "cookie",
        "apiKey",
        "api_key",
    ] {
        let needle = format!("\"{key}\":\"");
        let lower = cleaned.to_ascii_lowercase();
        let needle_lower = needle.to_ascii_lowercase();
        if lower.contains(&needle_lower) {
            cleaned = mask_json_string_field(&cleaned, key);
        }
    }
    if cleaned.len() > MAX_AUDIT_SUMMARY_BYTES {
        let mut cut = MAX_AUDIT_SUMMARY_BYTES.saturating_sub(3);
        while cut > 0 && !cleaned.is_char_boundary(cut) {
            cut -= 1;
        }
        cleaned.truncate(cut);
        cleaned.push_str("...");
    }
    cleaned
}

fn mask_json_string_field(input: &str, key: &str) -> String {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(input) else {
        return input.to_string();
    };
    fn walk(v: &mut serde_json::Value, key_lower: &str) {
        match v {
            serde_json::Value::Object(map) => {
                for (k, child) in map.iter_mut() {
                    if k.to_ascii_lowercase().contains(key_lower) {
                        *child = serde_json::Value::String("***".into());
                    } else {
                        walk(child, key_lower);
                    }
                }
            }
            serde_json::Value::Array(arr) => {
                for child in arr.iter_mut() {
                    walk(child, key_lower);
                }
            }
            _ => {}
        }
    }
    walk(&mut val, &key.to_ascii_lowercase());
    serde_json::to_string(&val).unwrap_or_else(|_| input.to_string())
}

/// Client identity gathered for stdio (ancestor process walk skipping shell wrappers)
/// or loopback HTTP (`initialize.clientInfo` + Origin) (§6.16A).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpCallerIdentity {
    pub client_name: String,
    pub client_version: String,
    pub transport: String, // "stdio" | "http"
    pub executable_path: Option<String>,
    pub ancestor_chain: Vec<String>,
    pub origin: Option<String>,
    pub fingerprint: String,
}

fn is_shell_wrapper(comm: &str) -> bool {
    let base = Path::new(comm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(comm)
        .trim_start_matches('-')
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "sh" | "zsh" | "bash" | "fish" | "csh" | "tcsh" | "dash" | "ksh" | "env" | "login" | "su"
    )
}

/// Walk parent process chain on Unix (`ps -o ppid=,comm=`) skipping shell wrappers to identify
/// the launching MCP host application (Claude Desktop, Cursor, Codex, VS Code, etc.) (§6.16A).
pub fn resolve_stdio_client_identity(
    client_name: &str,
    client_version: &str,
) -> McpCallerIdentity {
    let mut ancestors = Vec::new();
    let mut primary_exec: Option<String> = None;

    #[cfg(unix)]
    {
        let mut pid = std::process::id();
        for _ in 0..10 {
            let out = Command::new("ps")
                .args(["-p", &pid.to_string(), "-o", "ppid=,comm="])
                .output();
            let Ok(out) = out else { break };
            if !out.status.success() {
                break;
            }
            let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if line.is_empty() {
                break;
            }
            let mut parts = line.splitn(2, char::is_whitespace);
            let ppid_str = parts.next().unwrap_or("").trim();
            let comm = parts.next().unwrap_or("").trim().to_string();
            let Ok(ppid) = ppid_str.parse::<u32>() else {
                break;
            };
            if pid != std::process::id() && !comm.is_empty() {
                ancestors.push(format!("{comm} (pid={pid})"));
                if primary_exec.is_none() && !is_shell_wrapper(&comm) {
                    primary_exec = Some(comm.clone());
                }
            }
            if ppid <= 1 || ppid == pid {
                break;
            }
            pid = ppid;
        }
    }

    let eff_name = if !client_name.trim().is_empty() {
        client_name.trim().to_string()
    } else if let Some(ref exe) = primary_exec {
        Path::new(exe)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("mcp-client")
            .to_string()
    } else {
        "unknown-mcp-client".into()
    };

    let mut hasher = Sha256::new();
    hasher.update(b"flip-mcp-client:v1:stdio:");
    hasher.update(eff_name.as_bytes());
    hasher.update(b":");
    if let Some(ref exe) = primary_exec {
        hasher.update(exe.as_bytes());
    }
    let fingerprint = format!("sha256:{}", &HEXLOWER.encode(&hasher.finalize())[..24]);

    McpCallerIdentity {
        client_name: eff_name,
        client_version: client_version.trim().to_string(),
        transport: "stdio".into(),
        executable_path: primary_exec,
        ancestor_chain: ancestors,
        origin: None,
        fingerprint,
    }
}

pub fn build_http_client_identity(
    client_name: &str,
    client_version: &str,
    origin: Option<&str>,
) -> McpCallerIdentity {
    let eff_name = if client_name.trim().is_empty() {
        "http-mcp-client".to_string()
    } else {
        client_name.trim().to_string()
    };
    let mut hasher = Sha256::new();
    hasher.update(b"flip-mcp-client:v1:http:");
    hasher.update(eff_name.as_bytes());
    hasher.update(b":");
    hasher.update(origin.unwrap_or("none").as_bytes());
    let fingerprint = format!("sha256:{}", &HEXLOWER.encode(&hasher.finalize())[..24]);

    McpCallerIdentity {
        client_name: eff_name,
        client_version: client_version.trim().to_string(),
        transport: "http".into(),
        executable_path: None,
        ancestor_chain: Vec::new(),
        origin: origin.map(str::to_string),
        fingerprint,
    }
}

/// Parse and verify an HTTP authority (`host` or `host:port`) is strictly loopback (`127.0.0.1`, `localhost`, or `[::1]`).
/// Blocks suffix spoofing such as `localhost.evil.com`, `127.0.0.1.nip.io`, or `[::1].evil.com`.
pub fn is_strict_loopback_authority(authority: &str) -> bool {
    let a = authority.trim().to_ascii_lowercase();
    if a.is_empty() || a.contains('@') || a.contains('/') || a.contains(' ') {
        return false;
    }
    let (host, port_opt) = if let Some(rest) = a.strip_prefix("[::1]") {
        if rest.is_empty() {
            ("[::1]", None)
        } else if let Some(p) = rest.strip_prefix(':') {
            ("[::1]", Some(p))
        } else {
            return false;
        }
    } else if let Some((h, p)) = a.split_once(':') {
        (h, Some(p))
    } else {
        (a.as_str(), None)
    };

    let host_ok = host == "127.0.0.1" || host == "localhost" || host == "[::1]";
    if !host_ok {
        return false;
    }
    match port_opt {
        None => true,
        Some(p) => !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok(),
    }
}

/// Strictly verify an `Origin` header belongs to loopback (`http(s)://127.0.0.1[:port]`, `http(s)://localhost[:port]`, `http(s)://[::1][:port]`, or `tauri://localhost`).
pub fn is_strict_loopback_origin(origin: &str) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    if o == "tauri://localhost" {
        return true;
    }
    let Some(rest) = o
        .strip_prefix("http://")
        .or_else(|| o.strip_prefix("https://"))
    else {
        return false;
    };
    // Origin header must contain authority only (no path, query, fragment, or userinfo)
    is_strict_loopback_authority(rest)
}

/// Strictly verify a URL is `http://127.0.0.1[:port][/...]`, `http://localhost[:port][/...]`, or `http://[::1][:port][/...]`.
pub fn is_strict_loopback_http_url(url: &str) -> bool {
    let u = url.trim();
    let lower = u.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    is_strict_loopback_authority(authority)
}

/// Validate `Host` (REQUIRED) and optional `Origin` headers on loopback HTTP MCP / control servers (§6.16A).
pub fn validate_loopback_http_headers(
    host_header: Option<&str>,
    origin_header: Option<&str>,
) -> FlipResult<()> {
    let Some(host) = host_header else {
        return Err(FlipError::InvalidArgument(
            "rejected HTTP request missing loopback Host header".into(),
        ));
    };
    if !is_strict_loopback_authority(host) {
        return Err(FlipError::InvalidArgument(format!(
            "rejected non-loopback Host header: '{host}'"
        )));
    }
    if let Some(origin) = origin_header
        && !is_strict_loopback_origin(origin)
    {
        return Err(FlipError::InvalidArgument(format!(
            "rejected non-loopback Origin header: '{origin}'"
        )));
    }
    Ok(())
}
