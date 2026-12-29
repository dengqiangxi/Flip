pub mod client;
pub mod config_gen;
pub mod control;
pub mod policy;
pub mod proxy;
pub mod runtime_diff;
pub mod store;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::random_bytes;
use crate::error::{FlipError, FlipResult};
use crate::paths::set_mode_0600;
use crate::store::{new_uuid_v7, now_iso_utc};

pub const ALL_MCP_SCOPES: &[&str] = &[
    "hosts:read",
    "knowledge:read",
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
pub const MAX_AUDIT_ALLOWLIST_SUMMARY_BYTES: usize = 2048;
pub const MAX_GLOBAL_MCP_CONCURRENCY: usize = 4;
pub const MAX_PENDING_MCP_APPROVALS: usize = 16;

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
        || cmd.chars().any(char::is_control)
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

/// Catastrophic / irreversible commands that ALWAYS require interactive UI confirmation,
/// even in `auto` policy or runtime-trusted client mode.
pub fn is_catastrophic_command(cmd: &str) -> bool {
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
        ":(){:|:&};:",
        "kill -9 1",
        "diskutil erase",
        "fdisk",
        "parted",
        "wipefs",
        "shred ",
        "drop database",
        "drop table",
        "truncate table",
    ];
    patterns.iter().any(|p| lower.contains(p))
}

/// Heuristic read-only inspection command classifier for `smart` approval policy.
/// Allows compound pipelines (`|`, `;`, `&&`, `||`) composed strictly of read-only commands
/// with NO redirections (`>`, `<`), NO process/command substitution (`<(`, `>(`, `$(`, backticks),
/// NO unquoted subshells (`(`, `)`), and NO dangerous flags or untrusted env overrides.
pub fn is_safe_readonly_command(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || is_dangerous_command(trimmed) || is_catastrophic_command(trimmed) {
        return false;
    }
    // Reject output redirections, process/command substitution, or disallowed control chars
    if trimmed.contains('>')
        || trimmed.contains("<(")
        || trimmed.contains(">(")
        || trimmed.contains("$(")
        || trimmed.contains('`')
        || trimmed
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return false;
    }

    // Split on compound shell separators (`;`, `&&`, `||`, `|`, `\n`) while respecting quotes
    let mut segments: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = trimmed.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' if !in_double => {
                in_single = !in_single;
                cur.push(c);
            }
            '"' if !in_single => {
                in_double = !in_double;
                cur.push(c);
            }
            '\\' if !in_single => {
                cur.push(c);
                if let Some(next) = chars.next() {
                    cur.push(next);
                } else {
                    // Fail closed on malformed trailing escape sequence
                    return false;
                }
            }
            // An expanded argument may change which options the program receives.
            '$' if !in_single => return false,
            '<' | '(' | ')' if !in_single && !in_double => {
                // Reject unquoted input redirections, heredocs/here-strings, and subshell parentheses
                return false;
            }
            ';' | '\n' if !in_single && !in_double => {
                let s = cur.trim().to_string();
                if !s.is_empty() {
                    segments.push(s);
                }
                cur.clear();
            }
            '|' if !in_single && !in_double => {
                if chars.peek() == Some(&'|') {
                    chars.next();
                }
                let s = cur.trim().to_string();
                if !s.is_empty() {
                    segments.push(s);
                }
                cur.clear();
            }
            '&' if !in_single && !in_double => {
                if chars.peek() == Some(&'&') {
                    chars.next();
                    let s = cur.trim().to_string();
                    if !s.is_empty() {
                        segments.push(s);
                    }
                    cur.clear();
                } else {
                    // Single '&' (background execution) is not auto-approved as read-only
                    return false;
                }
            }
            _ => cur.push(c),
        }
    }
    if in_single || in_double {
        return false;
    }
    let tail = cur.trim().to_string();
    if !tail.is_empty() {
        segments.push(tail);
    }
    if segments.is_empty() {
        return false;
    }

    segments.iter().all(|seg| is_safe_readonly_segment(seg))
}

/// Quote-aware shell word splitter for a single command segment.
/// Returns `None` (failing closed) on unmatched quotes or malformed trailing escape sequences.
fn split_shell_words(seg: &str) -> Option<Vec<String>> {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut has_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = seg.chars();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
        } else if in_double {
            match c {
                '"' => in_double = false,
                '\\' => {
                    let next = chars.next()?;
                    match next {
                        '"' | '\\' | '$' | '`' => cur.push(next),
                        '\n' => {}
                        _ => {
                            cur.push('\\');
                            cur.push(next);
                        }
                    }
                }
                _ => cur.push(c),
            }
        } else {
            match c {
                c if c.is_whitespace() => {
                    if has_token {
                        tokens.push(std::mem::take(&mut cur));
                        has_token = false;
                    }
                }
                '\'' => {
                    in_single = true;
                    has_token = true;
                }
                '"' => {
                    in_double = true;
                    has_token = true;
                }
                '\\' => {
                    let next = chars.next()?;
                    if next != '\n' {
                        cur.push(next);
                        has_token = true;
                    }
                }
                _ => {
                    cur.push(c);
                    has_token = true;
                }
            }
        }
    }

    if in_single || in_double {
        return None;
    }
    if has_token {
        tokens.push(cur);
    }
    Some(tokens)
}

fn is_safe_readonly_env_var(name: &str) -> bool {
    matches!(
        name,
        "LC_ALL" | "LANG" | "LC_CTYPE" | "LC_TIME" | "TZ" | "NO_COLOR"
    )
}

fn is_safe_sort_args(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg == "-o"
            || arg == "--output"
            || arg.starts_with("--output=")
            || arg == "--compress-program"
            || arg.starts_with("--compress-program=")
        {
            return false;
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
            for ch in arg[1..].chars() {
                if ch == 'o' {
                    return false;
                }
                // Short flags whose remainder of the token is a value, not more flag letters
                if matches!(ch, 't' | 'k' | 'T' | 'S') {
                    break;
                }
            }
        }
    }
    true
}

fn has_dangerous_git_flag(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg == "--output"
            || arg.starts_with("--output=")
            || arg == "--ext-diff"
            || arg == "--exec"
            || arg.starts_with("--exec=")
        {
            return true;
        }
    }
    false
}

fn is_safe_git_branch_args(args: &[String]) -> bool {
    if args.is_empty() {
        return true;
    }
    let mut list_mode = false;
    let mut expect_value = false;
    let mut after_double_dash = false;

    for arg in args {
        if expect_value {
            expect_value = false;
            continue;
        }
        if after_double_dash {
            if !list_mode {
                return false;
            }
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        if !arg.starts_with('-') {
            if !list_mode {
                return false;
            }
            continue;
        }
        match arg.as_str() {
            "-a" | "--all" | "-r" | "--remotes" | "-v" | "-vv" | "--verbose" | "--show-current"
            | "-i" | "--ignore-case" | "--color" | "--no-color" | "--abbrev" | "--no-abbrev"
            | "--column" | "--no-column" => {}
            "-l" | "--list" => {
                list_mode = true;
            }
            "--merged" | "--no-merged" => {
                list_mode = true;
            }
            "--contains" | "--no-contains" | "--points-at" => {
                list_mode = true;
                expect_value = true;
            }
            "--sort" | "--format" => {
                expect_value = true;
            }
            s if s.starts_with("--merged=")
                || s.starts_with("--no-merged=")
                || s.starts_with("--contains=")
                || s.starts_with("--no-contains=")
                || s.starts_with("--points-at=") =>
            {
                list_mode = true;
            }
            s if s.starts_with("--sort=")
                || s.starts_with("--format=")
                || s.starts_with("--color=")
                || s.starts_with("--abbrev=") => {}
            s if s.starts_with('-') && !s.starts_with("--") && s.len() > 1 => {
                for ch in s[1..].chars() {
                    match ch {
                        'a' | 'r' | 'v' | 'i' => {}
                        'l' => list_mode = true,
                        _ => return false,
                    }
                }
            }
            _ => return false,
        }
    }
    !expect_value
}

fn is_safe_git_tag_args(args: &[String]) -> bool {
    if args.is_empty() {
        return true;
    }
    let mut list_mode = false;
    let mut expect_value = false;
    let mut after_double_dash = false;

    for arg in args {
        if expect_value {
            expect_value = false;
            continue;
        }
        if after_double_dash {
            if !list_mode {
                return false;
            }
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        if !arg.starts_with('-') {
            if !list_mode {
                return false;
            }
            continue;
        }
        match arg.as_str() {
            "-l" | "--list" | "--merged" | "--no-merged" => {
                list_mode = true;
            }
            "--contains" | "--no-contains" | "--points-at" => {
                list_mode = true;
                expect_value = true;
            }
            "--sort" | "--format" => {
                expect_value = true;
            }
            "-i" | "--ignore-case" | "--color" | "--no-color" | "-n" => {}
            s if s.starts_with("-n") && s[2..].chars().all(|c| c.is_ascii_digit()) => {}
            s if s.starts_with("--merged=")
                || s.starts_with("--no-merged=")
                || s.starts_with("--contains=")
                || s.starts_with("--no-contains=")
                || s.starts_with("--points-at=") =>
            {
                list_mode = true;
            }
            s if s.starts_with("--sort=")
                || s.starts_with("--format=")
                || s.starts_with("--color=") => {}
            _ => return false,
        }
    }
    !expect_value
}

fn is_safe_git_remote_args(args: &[String]) -> bool {
    if args.is_empty() {
        return true;
    }
    if args.iter().all(|a| a == "-v" || a == "--verbose") {
        return true;
    }
    matches!(args[0].as_str(), "get-url" | "show")
}

fn is_safe_git_args(args: &[String]) -> bool {
    let Some(sub) = args.first().map(String::as_str) else {
        return false;
    };
    let sub_args = &args[1..];
    if has_dangerous_git_flag(sub_args) {
        return false;
    }
    match sub {
        "status" | "log" | "diff" | "show" | "rev-parse" => true,
        "branch" => is_safe_git_branch_args(sub_args),
        "tag" => is_safe_git_tag_args(sub_args),
        "remote" => is_safe_git_remote_args(sub_args),
        _ => false,
    }
}

fn is_safe_readonly_segment(seg: &str) -> bool {
    let Some(tokens) = split_shell_words(seg) else {
        return false;
    };
    // Allow only strictly allowlisted leading env assignments like `LC_ALL=C`, `LANG=...`, `TZ=...`
    let mut idx = 0usize;
    while let Some(tok) = tokens.get(idx) {
        if tok.contains('=') && !tok.starts_with('-') && !tok.starts_with('=') {
            let key = tok.split('=').next().unwrap_or("");
            if !is_safe_readonly_env_var(key) {
                return false;
            }
            idx += 1;
        } else {
            break;
        }
    }
    let Some(raw_cmd) = tokens.get(idx) else {
        return false;
    };
    if raw_cmd.is_empty() || raw_cmd.contains('=') {
        return false;
    }
    let args = &tokens[idx + 1..];
    // Do not trust arbitrary executables solely because they share a basename.
    let base = ["/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/"]
        .iter()
        .find_map(|prefix| raw_cmd.strip_prefix(prefix))
        .unwrap_or(raw_cmd);

    match base {
        "ls" | "ll" | "la" | "pwd" | "cd" | "cat" | "head" | "tail" | "wc" | "grep" | "egrep"
        | "fgrep" | "rg" | "ag" | "cut" | "uniq" | "tr" | "diff" | "comm" | "stat" | "file"
        | "readlink" | "realpath" | "du" | "df" | "free" | "uptime" | "uname" | "hostname"
        | "whoami" | "id" | "printenv" | "date" | "ps" | "pgrep" | "lsof" | "ss" | "netstat"
        | "ifconfig" | "dig" | "nslookup" | "host" | "which" | "whereis" | "type" | "echo"
        | "printf" | "true" | "false" | "test" | "[" | "tree" | "journalctl" | "dmesg" | "last"
        | "who" | "w" | "lscpu" | "lsblk" | "lsmod" | "nl" | "basename" | "dirname" | "md5sum"
        | "sha256sum" | "shasum" | "cksum" | "jq" => true,
        "env" => args.is_empty(),
        "sort" => is_safe_sort_args(args),
        "find" => !args.iter().any(|a| {
            matches!(
                a.as_str(),
                "-delete"
                    | "-exec"
                    | "-execdir"
                    | "-ok"
                    | "-okdir"
                    | "-fls"
                    | "-fprint"
                    | "-fprint0"
                    | "-fprintf"
            )
        }),
        "top" => args.iter().any(|a| {
            a == "-b" || a == "-n" || a == "-l" || a.starts_with("-n") || a.starts_with("-l")
        }),
        "ping" => args.iter().any(|a| a == "-c" || a.starts_with("-c")),
        "ip" => {
            let mut words = args
                .iter()
                .map(String::as_str)
                .skip_while(|a| matches!(*a, "-br" | "-4" | "-6"));
            matches!(
                words.next(),
                Some("a" | "addr" | "address" | "r" | "route" | "l" | "link" | "n" | "neigh")
            ) && matches!(words.next(), None | Some("show" | "list" | "get"))
        }
        "sysctl" => !args
            .iter()
            .any(|a| a == "-w" || a == "--write" || a.contains('=')),
        "systemctl" => args.first().map(String::as_str).is_some_and(|sub| {
            matches!(
                sub,
                "status"
                    | "is-active"
                    | "is-enabled"
                    | "is-failed"
                    | "list-units"
                    | "list-unit-files"
                    | "list-timers"
                    | "cat"
                    | "show"
            )
        }),
        "nginx" => {
            args.iter().all(|a| {
                matches!(a.as_str(), "-t" | "-T" | "-v" | "-V" | "-c") || !a.starts_with('-')
            }) && args
                .iter()
                .any(|a| matches!(a.as_str(), "-t" | "-T" | "-v" | "-V"))
        }
        "docker" => args.first().map(String::as_str).is_some_and(|sub| {
            matches!(
                sub,
                "ps" | "images"
                    | "logs"
                    | "inspect"
                    | "stats"
                    | "info"
                    | "version"
                    | "top"
                    | "port"
            )
        }),
        "kubectl" => args.first().map(String::as_str).is_some_and(|sub| {
            matches!(
                sub,
                "get" | "describe" | "logs" | "top" | "version" | "cluster-info"
            )
        }),
        "git" => is_safe_git_args(args),
        "crontab" => args.len() == 1 && args[0] == "-l",
        _ => false,
    }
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
    // 1. Mask sensitive JSON fields by key name first while JSON structure is intact
    let mut cleaned = raw.to_string();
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
    // 2. Apply unified value-level redaction across the entire summary
    cleaned = crate::redact::redact_text(&cleaned, &[]).redacted_text;
    if cleaned.len() > MAX_AUDIT_SUMMARY_BYTES {
        let (cut, _) = crate::redact::truncate_preserving_redaction(
            &cleaned,
            MAX_AUDIT_SUMMARY_BYTES.saturating_sub(3),
        );
        cleaned = format!("{cut}...");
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

fn redacted_truncated_string(raw: &str, max_bytes: usize) -> String {
    let cleaned = crate::redact::redact_text(raw, &[]).redacted_text;
    if cleaned.len() <= max_bytes {
        cleaned
    } else {
        let (cut, _) =
            crate::redact::truncate_preserving_redaction(&cleaned, max_bytes.saturating_sub(3));
        format!("{cut}...")
    }
}

/// Returns `true` when an SFTP remote path points to a high-sensitivity credential, private key,
/// or secret configuration file (`.env`, SSH private keys, TLS keys, cloud credential files, etc.)
/// that should escalate `sftp_read_file` to high-priority interactive approval instead of silently
/// reading plaintext secrets into an external MCP client.
pub fn is_sensitive_sftp_path(remote_path: &str) -> bool {
    let normalized = remote_path.trim().replace('\\', "/").to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    let file_name = normalized.rsplit('/').next().unwrap_or(normalized.as_str());

    // `.env` and `.env.*` (excluding benign templates like `.env.example` / `.env.sample`)
    if file_name == ".env"
        || (file_name.starts_with(".env.")
            && !matches!(
                file_name,
                ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
            ))
    {
        return true;
    }

    // SSH private keys and auth files (public `.pub` files are not secrets)
    if !file_name.ends_with(".pub") {
        if matches!(
            file_name,
            "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | "id_dsa"
                | "id_xmss"
                | "id_ed25519_sk"
                | "id_ecdsa_sk"
                | "authorized_keys"
                | "authorized_keys2"
        ) {
            return true;
        }
        if normalized.contains("/.ssh/")
            && (file_name.starts_with("id_")
                || file_name.ends_with("_key")
                || file_name == "config")
        {
            return true;
        }
    }

    // Key / certificate / keystore / secret bundle extensions
    if [
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
        ".kdbx",
        ".ovpn",
        ".ppk",
    ]
    .iter()
    .any(|ext| file_name.ends_with(ext))
    {
        return true;
    }

    // Cloud, CLI, DB, container, and VCS credential files
    if matches!(
        file_name,
        ".netrc"
            | ".pgpass"
            | ".my.cnf"
            | ".npmrc"
            | ".pypirc"
            | ".git-credentials"
            | "credentials.json"
            | "secrets.yaml"
            | "secrets.yml"
            | "secrets.json"
    ) || (file_name.starts_with("service-account") && file_name.ends_with(".json"))
    {
        return true;
    }

    if [
        "/.aws/credentials",
        "/.aws/config",
        "/.docker/config.json",
        "/.kube/config",
        "/.config/gh/hosts.yml",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d/",
    ]
    .iter()
    .any(|pat| normalized == *pat || normalized.ends_with(pat) || normalized.contains(pat))
    {
        return true;
    }

    if normalized.starts_with("/etc/ssh/ssh_host_") && normalized.ends_with("_key") {
        return true;
    }

    false
}

/// Strict per-tool allowlisted parameter summarizer for `mcp_audit_log` (v0.5.0 P1-5).
///
/// Guarantees that raw file contents (`content`), patch hunks (`oldText`, `newText`, `edits`),
/// raw terminal keystrokes (`send_input.data`), and config bundle payloads NEVER reach SQLite.
pub fn summarize_tool_params_allowlist(tool: &str, args: &serde_json::Value) -> String {
    let mut out = serde_json::Map::new();
    let copy_str = |out: &mut serde_json::Map<String, serde_json::Value>, key: &str, max: usize| {
        if let Some(s) = args.get(key).and_then(|v| v.as_str()) {
            out.insert(
                key.to_string(),
                serde_json::Value::String(redacted_truncated_string(s, max)),
            );
        }
    };
    let copy_bool = |out: &mut serde_json::Map<String, serde_json::Value>, key: &str| {
        if let Some(b) = args.get(key).and_then(|v| v.as_bool()) {
            out.insert(key.to_string(), serde_json::Value::Bool(b));
        }
    };
    let copy_u64 = |out: &mut serde_json::Map<String, serde_json::Value>, key: &str| {
        if let Some(n) = args.get(key).and_then(|v| v.as_u64()) {
            out.insert(key.to_string(), serde_json::Value::Number(n.into()));
        }
    };
    let copy_arr_len =
        |out: &mut serde_json::Map<String, serde_json::Value>, src_key: &str, dst_key: &str| {
            if let Some(arr) = args.get(src_key).and_then(|v| v.as_array()) {
                out.insert(
                    dst_key.to_string(),
                    serde_json::Value::Number((arr.len() as u64).into()),
                );
            }
        };

    match tool {
        "sftp_write_file" => {
            copy_str(&mut out, "sftpId", 128);
            copy_str(&mut out, "remotePath", 256);
            if let Some(c) = args.get("content").and_then(|v| v.as_str()) {
                out.insert(
                    "contentBytes".into(),
                    serde_json::Value::Number((c.len() as u64).into()),
                );
            }
            copy_bool(&mut out, "backup");
        }
        "sftp_patch_file" => {
            copy_str(&mut out, "sftpId", 128);
            copy_str(&mut out, "remotePath", 256);
            let hunk_count = args
                .get("edits")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or_else(|| {
                    if args.get("oldText").is_some() || args.get("newText").is_some() {
                        1
                    } else {
                        0
                    }
                });
            out.insert(
                "hunkCount".into(),
                serde_json::Value::Number((hunk_count as u64).into()),
            );
            copy_bool(&mut out, "backup");
        }
        "broadcast_sftp_patch" => {
            copy_str(&mut out, "group", 128);
            copy_arr_len(&mut out, "hostIds", "hostIdsCount");
            copy_str(&mut out, "remotePath", 256);
            let hunk_count = args
                .get("edits")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or_else(|| {
                    if args.get("oldText").is_some() || args.get("newText").is_some() {
                        1
                    } else {
                        0
                    }
                });
            out.insert(
                "hunkCount".into(),
                serde_json::Value::Number((hunk_count as u64).into()),
            );
            copy_str(&mut out, "strategy", 32);
            copy_bool(&mut out, "failFast");
            copy_bool(&mut out, "backup");
            copy_bool(&mut out, "abortOnPrecheckFail");
            copy_bool(&mut out, "rollbackOnVerifyFail");
            copy_bool(&mut out, "rollbackOnVerifyTimeout");
            copy_str(&mut out, "verifyCommand", 256);
        }
        "send_input" | "send_and_expect" => {
            copy_str(&mut out, "sessionId", 128);
            let byte_len = args
                .get("data")
                .and_then(|v| v.as_str())
                .map(|s| s.len())
                .unwrap_or(0);
            out.insert(
                "byteLen".into(),
                serde_json::Value::Number((byte_len as u64).into()),
            );
            copy_str(&mut out, "until", 32);
            copy_u64(&mut out, "idleMs");
            copy_u64(&mut out, "timeoutSecs");
            if args
                .get("pattern")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
            {
                out.insert("hasPattern".into(), serde_json::Value::Bool(true));
            }
            // Explicitly NEVER record `send_input.data` / `send_and_expect.data` (could contain passwords / interactive secrets).
        }
        "run_command" => {
            copy_str(&mut out, "sessionId", 128);
            copy_str(&mut out, "command", 512);
            copy_str(&mut out, "execMode", 32);
            copy_u64(&mut out, "timeoutSecs");
        }
        "tmux_list_sessions" | "tmux_capture_pane" => {
            copy_str(&mut out, "hostId", 128);
            copy_str(&mut out, "label", 128);
            copy_str(&mut out, "group", 128);
            copy_str(&mut out, "sessionId", 128);
            copy_str(&mut out, "target", 128);
            copy_str(&mut out, "socketName", 128);
            copy_u64(&mut out, "lines");
        }
        "tmux_send_keys" => {
            copy_str(&mut out, "hostId", 128);
            copy_str(&mut out, "label", 128);
            copy_str(&mut out, "group", 128);
            copy_str(&mut out, "sessionId", 128);
            copy_str(&mut out, "target", 128);
            copy_str(&mut out, "socketName", 128);
            copy_bool(&mut out, "enter");
            let byte_len = args
                .get("keys")
                .and_then(|v| v.as_str())
                .map(|s| s.len())
                .unwrap_or(0);
            out.insert(
                "byteLen".into(),
                serde_json::Value::Number((byte_len as u64).into()),
            );
            // Explicitly NEVER record `tmux_send_keys.keys` plaintext in audit logs.
        }
        "broadcast_command" => {
            copy_str(&mut out, "group", 128);
            copy_arr_len(&mut out, "hostIds", "hostIdsCount");
            copy_arr_len(&mut out, "sessionIds", "sessionIdsCount");
            copy_str(&mut out, "command", 512);
            copy_str(&mut out, "execMode", 32);
            copy_str(&mut out, "strategy", 32);
            copy_bool(&mut out, "failFast");
            copy_bool(&mut out, "autoConnect");
            copy_u64(&mut out, "timeoutSecs");
        }
        "get_group_stats" => {
            copy_str(&mut out, "group", 128);
            copy_arr_len(&mut out, "hostIds", "hostIdsCount");
            copy_arr_len(&mut out, "sessionIds", "sessionIdsCount");
            copy_bool(&mut out, "onDemandConnect");
            copy_bool(&mut out, "sampleTrueCpu");
            copy_bool(&mut out, "includeSubgroups");
        }
        "open_group_split" => {
            copy_str(&mut out, "group", 128);
            copy_arr_len(&mut out, "hostIds", "hostIdsCount");
            copy_str(&mut out, "direction", 32);
            copy_bool(&mut out, "enableBroadcast");
            copy_bool(&mut out, "bringToFront");
        }
        "connect_host" | "open_sftp" | "get_host" | "get_host_stats" | "get_host_knowledge" => {
            copy_str(&mut out, "hostId", 128);
            copy_str(&mut out, "label", 128);
            copy_str(&mut out, "group", 128);
            copy_str(&mut out, "sessionId", 128);
            copy_str(&mut out, "reuseSessionId", 128);
            copy_bool(&mut out, "bringToFront");
            copy_bool(&mut out, "sampleTrueCpu");
        }
        "open_local_terminal" => {
            copy_str(&mut out, "shell", 128);
            copy_str(&mut out, "cwd", 256);
            copy_bool(&mut out, "bringToFront");
        }
        "close_session"
        | "focus_session"
        | "resize_session"
        | "read_terminal_output"
        | "wait_for_session" => {
            copy_str(&mut out, "sessionId", 128);
            copy_str(&mut out, "until", 32);
            copy_u64(&mut out, "idleMs");
            copy_u64(&mut out, "timeoutSecs");
            copy_u64(&mut out, "maxTailBytes");
            copy_u64(&mut out, "sinceOffset");
            if args
                .get("pattern")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
            {
                out.insert("hasPattern".into(), serde_json::Value::Bool(true));
            }
            copy_u64(&mut out, "cols");
            copy_u64(&mut out, "rows");
            copy_u64(&mut out, "lines");
            copy_bool(&mut out, "bringToFront");
        }
        "close_sftp" | "sftp_list" | "sftp_read_file" => {
            copy_str(&mut out, "sftpId", 128);
            copy_str(&mut out, "remotePath", 256);
            copy_u64(&mut out, "maxBytes");
        }
        "start_port_forward" | "stop_port_forward" => {
            copy_str(&mut out, "ruleId", 128);
            copy_str(&mut out, "hostId", 128);
        }
        "list_hosts"
        | "list_groups"
        | "list_sessions"
        | "list_sftp_sessions"
        | "list_port_forwards"
        | "list_snippets"
        | "list_session_logs"
        | "search_command_history"
        | "read_session_log" => {
            copy_str(&mut out, "hostId", 128);
            copy_str(&mut out, "group", 128);
            copy_str(&mut out, "logId", 128);
            copy_str(&mut out, "query", 128);
            copy_str(&mut out, "search", 128);
            copy_u64(&mut out, "limit");
            copy_u64(&mut out, "tailBytes");
        }
        "export_config" | "import_config" => {
            copy_str(&mut out, "mode", 64);
            copy_bool(&mut out, "includeSecrets");
        }
        other if other.starts_with("resource:") => {
            copy_str(&mut out, "uri", 256);
        }
        _ => {
            if let Some(obj) = args.as_object() {
                let mut keys: Vec<serde_json::Value> = obj
                    .keys()
                    .take(24)
                    .map(|k| serde_json::Value::String(k.clone()))
                    .collect();
                keys.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                out.insert("argKeys".into(), serde_json::Value::Array(keys));
            }
        }
    }

    let raw_json =
        serde_json::to_string(&serde_json::Value::Object(out)).unwrap_or_else(|_| "{}".to_string());
    let cleaned = crate::redact::redact_text(&raw_json, &[]).redacted_text;
    if cleaned.len() > MAX_AUDIT_ALLOWLIST_SUMMARY_BYTES {
        let (cut, _) = crate::redact::truncate_preserving_redaction(
            &cleaned,
            MAX_AUDIT_ALLOWLIST_SUMMARY_BYTES.saturating_sub(3),
        );
        format!("{cut}...")
    } else {
        cleaned
    }
}

/// Count added (`+`) and removed (`-`) lines inside a unified diff preview (ignoring `+++`/`---` headers).
pub fn count_unified_diff_lines(diff: &str) -> (usize, usize) {
    let mut added = 0usize;
    let mut removed = 0usize;
    for line in diff.lines() {
        if line.starts_with("+++") || line.starts_with("---") {
            continue;
        }
        if line.starts_with('+') {
            added += 1;
        } else if line.starts_with('-') {
            removed += 1;
        }
    }
    (added, removed)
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

#[cfg(unix)]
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
pub fn resolve_stdio_client_identity(client_name: &str, client_version: &str) -> McpCallerIdentity {
    #[cfg(not(unix))]
    let (ancestors, primary_exec) = (Vec::new(), None::<String>);
    #[cfg(unix)]
    let (ancestors, primary_exec) = {
        let mut ancestors = Vec::new();
        let mut primary_exec: Option<String> = None;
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
        (ancestors, primary_exec)
    };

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
    // Without a parent executable, never reuse a saved grant solely by client-supplied name.
    #[cfg(windows)]
    hasher.update(new_uuid_v7().as_bytes());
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
        Some(p) => {
            !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok()
        }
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
/// Rejects any whitespace, CR, LF, NUL, or other ASCII/Unicode control characters anywhere in the URL.
pub fn is_strict_loopback_http_url(url: &str) -> bool {
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let lower = url.to_ascii_lowercase();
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

/// Strip zsh's `PROMPT_SP` partial-line end-of-line marker that zsh prints immediately before
/// `precmd` hooks (and therefore inside `OSC 133;C ... OSC 133;D` block capture).
///
/// Zsh emits: `<SGR bold+reverse><% or #><SGR off><COLUMNS-1 spaces>\r<space(s)>\r`
/// (optionally followed by SGR/EL/ED CSI resets). Stripping it prior to ANSI/CR processing
/// preserves commands that did not emit a trailing newline (e.g. `printf "abc"`) without
/// letting the `\r \r` erase column 0 or leave a stray `%` line that breaks strict Lenses.
fn strip_zsh_prompt_sp_tail(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut end = bytes.len();

    // Helper: if `bytes[..pos]` ends with a single CSI sequence `ESC [ <params> <final>`,
    // return `(esc_start, params_slice, final_byte)`.
    fn pop_trailing_csi(buf: &[u8], pos: usize) -> Option<(usize, &[u8], u8)> {
        if pos < 3 {
            return None;
        }
        let final_b = buf[pos - 1];
        if !(0x40..=0x7e).contains(&final_b) {
            return None;
        }
        let mut p = pos - 1;
        while p > 0 && (0x20..=0x3f).contains(&buf[p - 1]) {
            p -= 1;
        }
        if p >= 2 && buf[p - 2] == 0x1b && buf[p - 1] == b'[' {
            Some((p - 2, &buf[p..pos - 1], final_b))
        } else {
            None
        }
    }

    // 1. Skip optional trailing SGR/EL/ED resets after the final `\r`.
    while let Some((esc_start, _params, final_b)) = pop_trailing_csi(bytes, end) {
        if matches!(final_b, b'm' | b'K' | b'J') {
            end = esc_start;
        } else {
            break;
        }
    }

    // 2. Expect `...\r<1+ spaces>\r` at the end.
    if end == 0 || bytes[end - 1] != b'\r' {
        return raw;
    }
    let mut pos = end - 1;
    let sp2_end = pos;
    while pos > 0 && bytes[pos - 1] == b' ' {
        pos -= 1;
    }
    if pos == sp2_end || pos == 0 || bytes[pos - 1] != b'\r' {
        return raw;
    }
    pos -= 1;

    // 3. Expect `<1+ spaces>` padding emitted to push cursor to end of row.
    let sp1_end = pos;
    while pos > 0 && bytes[pos - 1] == b' ' {
        pos -= 1;
    }
    if pos == sp1_end {
        return raw;
    }

    // 4. Expect 1+ SGR sequences resetting inverse/bold after `%` or `#`.
    let mut saw_post_sgr = false;
    while let Some((esc_start, _params, final_b)) = pop_trailing_csi(bytes, pos) {
        if final_b == b'm' {
            saw_post_sgr = true;
            pos = esc_start;
        } else {
            break;
        }
    }
    if !saw_post_sgr || pos == 0 || !matches!(bytes[pos - 1], b'%' | b'#') {
        return raw;
    }
    pos -= 1;

    // 5. Expect 1+ SGR sequences before `%`/`#`, at least one enabling reverse/standout (`7`).
    let mut saw_reverse_sgr = false;
    while let Some((esc_start, params, final_b)) = pop_trailing_csi(bytes, pos) {
        if final_b == b'm' {
            if params.split(|&c| c == b';').any(|tok| tok == b"7") {
                saw_reverse_sgr = true;
            }
            pos = esc_start;
        } else {
            break;
        }
    }
    if !saw_reverse_sgr {
        return raw;
    }

    if !raw.is_char_boundary(pos) {
        return raw;
    }
    &raw[..pos]
}

/// Strip ANSI CSI, OSC (7/133/1337/title), DCS/APC/PM/SOS, and 2-byte ESC sequences
/// from terminal PTY output so AI MCP callers and Command Lenses receive clean, readable text.
/// Also handles zsh `PROMPT_SP` trailing markers, bare `\r` carriage-return line overwrites,
/// CSI `K` (Erase in Line), and `\x08` backspace redraws.
pub fn strip_ansi_and_osc(raw: &str) -> String {
    let raw = strip_zsh_prompt_sp_tail(raw);
    let bytes = raw.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut line: Vec<char> = Vec::new();
    let mut col: usize = 0;
    let mut line_had_cr = false;
    let mut i = 0;

    let flush_line = |out: &mut String,
                      line: &mut Vec<char>,
                      col: &mut usize,
                      had_cr: &mut bool,
                      push_nl: bool| {
        if *had_cr {
            while line.last() == Some(&' ') {
                line.pop();
            }
        }
        for ch in line.drain(..) {
            out.push(ch);
        }
        if push_nl {
            out.push('\n');
        }
        *col = 0;
        *had_cr = false;
    };

    while i < n {
        let b = bytes[i];
        if b == 0x1b {
            if i + 1 >= n {
                break;
            }
            match bytes[i + 1] {
                // CSI: ESC [ params intermediates final(0x40..=0x7E)
                b'[' => {
                    let param_start = i + 2;
                    i += 2;
                    while i < n && !(0x40..=0x7e).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < n {
                        let final_b = bytes[i];
                        let params = &bytes[param_start..i];
                        // Handle Erase in Line (`ESC[K`, `ESC[0K`, `ESC[2K`) used with `\r` redraws.
                        if final_b == b'K' {
                            if params.is_empty() || params == b"0" {
                                line.truncate(col);
                            } else if params == b"2" {
                                line.clear();
                                col = 0;
                            }
                        }
                        i += 1;
                    }
                }
                // OSC / DCS / APC / PM / SOS: terminated by BEL (0x07) or ST (ESC \)
                b']' | b'P' | b'_' | b'^' | b'X' => {
                    i += 2;
                    while i < n {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b && i + 1 < n && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                // Charset designation ESC ( X / ESC ) X / ESC * X / ESC + X.
                // Only consume the 3rd byte if it is a valid ASCII byte so we never step
                // into the middle of a multi-byte UTF-8 sequence (e.g. `\u{FFFD}` from binary output).
                b'(' | b')' | b'*' | b'+' => {
                    if i + 2 < n && (0x20..=0x7e).contains(&bytes[i + 2]) {
                        i += 3;
                    } else {
                        i += 2;
                    }
                }
                // Other 2-byte ASCII ESC sequences (e.g. ESC =, ESC >, ESC M, ESC 7, ESC 8)
                next if (0x20..=0x7e).contains(&next) => {
                    i += 2;
                }
                // ESC followed by another ESC, C0 control byte, or non-ASCII UTF-8 lead byte:
                // drop only the stray 0x1b so we stay on a valid UTF-8 char boundary and
                // never swallow a subsequent valid escape sequence.
                _ => {
                    i += 1;
                }
            }
            continue;
        }
        // Handle Backspace (0x08): step back one character on the current line
        // so PTY/Readline right-margin redraws (e.g. `M\bM`) do not duplicate glyphs.
        if b == 0x08 {
            if col > 0 {
                if col == line.len() {
                    line.pop();
                }
                col -= 1;
            }
            i += 1;
            continue;
        }
        // Normalize CRLF -> LF; treat bare CR as carriage return to column 0 on current line.
        if b == b'\r' {
            if i + 1 < n && bytes[i + 1] == b'\n' {
                flush_line(&mut out, &mut line, &mut col, &mut line_had_cr, true);
                i += 2;
            } else {
                col = 0;
                line_had_cr = true;
                i += 1;
            }
            continue;
        }
        if b == b'\n' {
            flush_line(&mut out, &mut line, &mut col, &mut line_had_cr, true);
            i += 1;
            continue;
        }
        if b < 0x20 && b != b'\t' {
            i += 1;
            continue;
        }
        if !raw.is_char_boundary(i) {
            i = raw.ceil_char_boundary(i);
            continue;
        }
        if let Some(ch) = raw[i..].chars().next() {
            if col < line.len() {
                line[col] = ch;
            } else {
                line.push(ch);
            }
            col += 1;
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }

    if !line.is_empty() {
        flush_line(&mut out, &mut line, &mut col, &mut line_had_cr, false);
    }

    out
}

/// Clean `run_command` PTY output: slice strictly after `start_marker` (if captured) so
/// wrapped multi-line echoed wrapper commands and shell prompts never leak into `output`,
/// optionally strip ANSI/OSC control codes, and trim surrounding blank lines.
pub fn clean_run_command_output(
    raw: &str,
    start_marker: Option<&str>,
    end_marker: &str,
    strip_ansi: bool,
) -> String {
    let (sliced, found_start) = if let Some(sm) = start_marker {
        if let Some(pos) = raw.find(sm) {
            let after = &raw[pos + sm.len()..];
            let body = if let Some(rest) = after.strip_prefix("\r\n") {
                rest
            } else if let Some(rest) = after.strip_prefix('\n') {
                rest
            } else if let Some(rest) = after.strip_prefix('\r') {
                rest
            } else {
                after
            };
            (body, true)
        } else {
            (raw, false)
        }
    } else {
        (raw, false)
    };

    let text = if strip_ansi {
        strip_ansi_and_osc(sliced)
    } else {
        sliced.to_string()
    };
    if !strip_ansi {
        return text;
    }

    let mut lines: Vec<&str> = text.lines().collect();
    // Fallback when start_marker wasn't captured (e.g. timeout before execution or legacy callers):
    // drop leading echoed wrapper line(s) containing our unique end_marker / sentinel token.
    if !found_start {
        let marker_token = end_marker
            .strip_prefix("__FE_")
            .and_then(|s| s.strip_suffix("__"))
            .filter(|t| !t.is_empty());
        if let Some(idx) = lines.iter().take(6).rposition(|l| {
            l.contains(end_marker)
                || (l.contains("__FE_%s__") && marker_token.is_some_and(|t| l.contains(t)))
        }) {
            lines.drain(..=idx);
        }
    }
    while lines.first().is_some_and(|l| l.trim().is_empty()) {
        lines.remove(0);
    }
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }
    lines.join("\n")
}

/// Build a compact unified-style diff preview for SFTP write approval cards.
pub fn build_compact_diff_preview(old_text: &str, new_text: &str, max_lines: usize) -> String {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();

    if old_lines == new_lines {
        return "No line changes (content identical).".to_string();
    }

    // Trim common prefix & suffix first so LCS stays fast even on large configs
    let mut prefix = 0usize;
    let min_len = old_lines.len().min(new_lines.len());
    while prefix < min_len && old_lines[prefix] == new_lines[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < (min_len - prefix)
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid = &old_lines[prefix..old_lines.len() - suffix];
    let new_mid = &new_lines[prefix..new_lines.len() - suffix];

    let mut diff_ops: Vec<(char, usize, usize, &str)> = Vec::new();
    // Use exact LCS when the changed middle window is reasonably bounded (<= 400 x 400)
    if old_mid.len() <= 400 && new_mid.len() <= 400 {
        let m = old_mid.len();
        let n = new_mid.len();
        let mut dp = vec![vec![0u16; n + 1]; m + 1];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i][j] = if old_mid[i] == new_mid[j] {
                    dp[i + 1][j + 1].saturating_add(1)
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < m && j < n {
            if old_mid[i] == new_mid[j] {
                diff_ops.push((' ', prefix + i + 1, prefix + j + 1, old_mid[i]));
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                diff_ops.push(('-', prefix + i + 1, prefix + j + 1, old_mid[i]));
                i += 1;
            } else {
                diff_ops.push(('+', prefix + i + 1, prefix + j + 1, new_mid[j]));
                j += 1;
            }
        }
        while i < m {
            diff_ops.push(('-', prefix + i + 1, prefix + j + 1, old_mid[i]));
            i += 1;
        }
        while j < n {
            diff_ops.push(('+', prefix + i + 1, prefix + j + 1, new_mid[j]));
            j += 1;
        }
    } else {
        for (idx, line) in old_mid.iter().enumerate() {
            diff_ops.push(('-', prefix + idx + 1, prefix + 1, line));
        }
        for (idx, line) in new_mid.iter().enumerate() {
            diff_ops.push(('+', prefix + old_mid.len() + 1, prefix + idx + 1, line));
        }
    }

    let added = diff_ops.iter().filter(|op| op.0 == '+').count();
    let removed = diff_ops.iter().filter(|op| op.0 == '-').count();

    let mut out = Vec::<String>::new();
    out.push(format!(
        "@@ line {} (+{added} / -{removed} lines) @@",
        prefix + 1
    ));

    // Include up to 2 leading context lines from the common prefix
    let ctx_start = prefix.saturating_sub(2);
    for line in &old_lines[ctx_start..prefix] {
        out.push(format!("  {line}"));
    }

    // Emit changed lines + up to 2 lines of surrounding context inside diff_ops
    let changed_indices: Vec<usize> = diff_ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (op.0 != ' ').then_some(idx))
        .collect();
    let mut emitted_idx: Option<usize> = None;
    for (idx, op) in diff_ops.iter().enumerate() {
        let near_change = changed_indices.iter().any(|&ci| idx.abs_diff(ci) <= 2);
        if !near_change {
            continue;
        }
        if let Some(prev) = emitted_idx
            && idx > prev + 1
        {
            out.push(format!("@@ line {} @@", op.2));
        }
        emitted_idx = Some(idx);
        let mark = match op.0 {
            '+' => "+",
            '-' => "-",
            _ => " ",
        };
        out.push(format!("{mark} {}", op.3));
        if out.len() >= max_lines {
            out.push(format!(
                "... (diff truncated at {max_lines} lines; total +{added} / -{removed})"
            ));
            return out.join("\n");
        }
    }

    // Include up to 2 trailing context lines from common suffix
    let tail_start = old_lines.len() - suffix;
    let tail_end = (tail_start + 2).min(old_lines.len());
    for line in &old_lines[tail_start..tail_end] {
        if out.len() >= max_lines {
            break;
        }
        out.push(format!("  {line}"));
    }

    out.join("\n")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextPatchHunk {
    pub old_text: String,
    pub new_text: String,
    #[serde(default)]
    pub replace_all: bool,
}

/// Atomically apply exact search-and-replace hunks to text content.
/// Fails cleanly BEFORE mutation if any `old_text` is empty, missing, or ambiguous (matches > 1 without `replace_all`).
pub fn apply_text_patches(
    original: &str,
    hunks: &[TextPatchHunk],
) -> Result<(String, usize), String> {
    if hunks.is_empty() {
        return Err("edits cannot be empty".into());
    }
    let mut current = original.to_string();
    let mut total_replacements = 0usize;

    for (idx, hunk) in hunks.iter().enumerate() {
        if hunk.old_text.is_empty() {
            return Err(format!("edit #{}: oldText cannot be empty", idx + 1));
        }
        let count = current.matches(&hunk.old_text).count();
        if count == 0 {
            return Err(format!(
                "edit #{}: oldText not found in remote file (snippet: {:?})",
                idx + 1,
                hunk.old_text.chars().take(60).collect::<String>()
            ));
        }
        if count > 1 && !hunk.replace_all {
            return Err(format!(
                "edit #{}: oldText matched {count} places; include more surrounding context or set replaceAll=true",
                idx + 1
            ));
        }
        if hunk.replace_all {
            current = current.replace(&hunk.old_text, &hunk.new_text);
            total_replacements += count;
        } else {
            current = current.replacen(&hunk.old_text, &hunk.new_text, 1);
            total_replacements += 1;
        }
    }

    Ok((current, total_replacements))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BroadcastHostCommandResult {
    pub session_id: String,
    pub host_id: Option<String>,
    pub host_label: String,
    pub exit_code: Option<i32>,
    pub output: String,
    pub bytes: usize,
    pub truncated: bool,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BroadcastOutputGroup {
    pub count: usize,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    #[serde(default)]
    pub truncated: bool,
    pub hosts: Vec<String>,
    pub sample_output: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BroadcastExecutionSummary {
    pub total: usize,
    pub target_total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub failed_hosts: usize,
    pub timed_out: usize,
    pub truncated: usize,
    pub skipped: usize,
    pub all_complete: bool,
    pub all_identical: bool,
    pub unique_output_groups: usize,
    pub strategy: String,
    pub aborted_by_fail_fast: bool,
}

/// Group multi-host command outputs by `(exit_code, timed_out, truncated, normalized_output)` so AI
/// and operators immediately distinguish execution success, output completeness, and full cluster
/// consistency—including hosts that failed before command execution (e.g. SSH connect failures).
pub fn summarize_broadcast_results(
    results: &[BroadcastHostCommandResult],
    failed_host_labels: &[String],
    strategy: &str,
    skipped_count: usize,
    aborted_by_fail_fast: bool,
) -> (
    BroadcastExecutionSummary,
    Vec<BroadcastOutputGroup>,
    Vec<String>,
    Vec<String>,
) {
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut timed_out = 0usize;
    let mut truncated_count = 0usize;
    let mut exec_errors = 0usize;
    let mut truncated_host_set: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();

    // Key: (exit_code, timed_out, truncated, error_or_trimmed_output) -> index in `groups`
    let mut group_index: std::collections::HashMap<(Option<i32>, bool, bool, String), usize> =
        std::collections::HashMap::new();
    let mut groups: Vec<BroadcastOutputGroup> = Vec::new();

    for r in results {
        let is_ok = r.error.is_none() && !r.timed_out && r.exit_code == Some(0);
        if r.error.is_some() {
            exec_errors += 1;
        }
        if r.truncated {
            truncated_count += 1;
            truncated_host_set.insert(r.host_label.clone());
        }
        if r.timed_out {
            timed_out += 1;
            failed += 1;
        } else if is_ok {
            succeeded += 1;
        } else {
            failed += 1;
        }

        let norm = if let Some(ref err) = r.error {
            format!("[error] {}", err.trim())
        } else {
            r.output.trim().to_string()
        };
        let key = (r.exit_code, r.timed_out, r.truncated, norm.clone());
        if let Some(&idx) = group_index.get(&key) {
            groups[idx].count += 1;
            groups[idx].hosts.push(r.host_label.clone());
        } else {
            let idx = groups.len();
            group_index.insert(key, idx);
            let mut sample = norm;
            if sample.len() > 2048 {
                let mut cut = 2048;
                while cut > 0 && !sample.is_char_boundary(cut) {
                    cut -= 1;
                }
                sample.truncate(cut);
                sample.push('…');
            }
            groups.push(BroadcastOutputGroup {
                count: 1,
                exit_code: r.exit_code,
                timed_out: r.timed_out,
                truncated: r.truncated,
                hosts: vec![r.host_label.clone()],
                sample_output: sample,
            });
        }
    }

    // Sort descending by count, preferring complete exit-0 groups on ties, then host name
    groups.sort_by(|a, b| {
        let a_healthy_complete = a.exit_code == Some(0) && !a.timed_out && !a.truncated;
        let b_healthy_complete = b.exit_code == Some(0) && !b.timed_out && !b.truncated;
        b.count
            .cmp(&a.count)
            .then_with(|| b_healthy_complete.cmp(&a_healthy_complete))
            .then_with(|| (b.exit_code == Some(0)).cmp(&(a.exit_code == Some(0))))
            .then_with(|| a.hosts.first().cmp(&b.hosts.first()))
    });

    // Outliers: any host outside the majority group (when > 1 distinct group), any failed/timed_out
    // host, or any host that failed before execution (connect/session failure).
    let mut outlier_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if groups.len() > 1 {
        for g in groups.iter().skip(1) {
            for h in &g.hosts {
                outlier_set.insert(h.clone());
            }
        }
    }
    for r in results {
        if r.error.is_some() || r.timed_out || r.exit_code != Some(0) {
            outlier_set.insert(r.host_label.clone());
        }
    }
    for label in failed_host_labels {
        let trimmed = label.trim();
        if !trimmed.is_empty() {
            outlier_set.insert(trimmed.to_string());
        }
    }

    let failed_hosts_count = failed_host_labels.len();
    let target_total = results.len() + skipped_count + failed_hosts_count;
    let all_complete = !results.is_empty()
        && failed_hosts_count == 0
        && skipped_count == 0
        && timed_out == 0
        && truncated_count == 0
        && exec_errors == 0;
    let all_identical =
        all_complete && failed == 0 && succeeded == results.len() && groups.len() == 1;

    let summary = BroadcastExecutionSummary {
        total: results.len(),
        target_total,
        succeeded,
        failed,
        failed_hosts: failed_hosts_count,
        timed_out,
        truncated: truncated_count,
        skipped: skipped_count,
        all_complete,
        all_identical,
        unique_output_groups: groups.len(),
        strategy: strategy.to_string(),
        aborted_by_fail_fast,
    };

    (
        summary,
        groups,
        outlier_set.into_iter().collect(),
        truncated_host_set.into_iter().collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_and_osc_removes_colors_osc133_and_echo_wrapper() {
        let start_marker = "__FS_019a2b3c4d5e6f70__";
        let end_marker = "__FE_019a2b3c4d5e6f70__";
        let raw = format!(
            "[root@gateway ~]#  printf '\\n__FS_%s__\\n' '019a2b3c4d5e6f70'; nginx -t; printf '\\n__FE_%s__:%d\\n' '019a2b3c4d5e6f70' $?\r\n\
             \x1b]133;C\x07\r\n{start_marker}\r\n\
             \x1b[32mnginx: the configuration file /etc/nginx/nginx.conf syntax is ok\x1b[0m\r\n\
             \x1b]7;file://gateway/etc/nginx\x1b\\nginx: configuration file /etc/nginx/nginx.conf test is successful\r\n"
        );
        let cleaned = clean_run_command_output(&raw, Some(start_marker), end_marker, true);
        assert_eq!(
            cleaned,
            "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful"
        );
    }

    #[test]
    fn strip_ansi_handles_readline_backspace_redraws_and_wrapped_wrapper_echo() {
        // Simulate PTY right-margin backspace redraws (`M\bM`, ` \b `, UTF-8 `中\b中`)
        assert_eq!(
            strip_ansi_and_osc("__FLIP_M\x08MCP_DONE_ pm2-root \x08 clash 中\x08文\r\n"),
            "__FLIP_MCP_DONE_ pm2-root clash 文\n"
        );
        // Backspace at line start must never erase across a newline
        assert_eq!(strip_ansi_and_osc("line1\n\x08line2"), "line1\nline2");

        // Simulate a long wrapped command with readline wrap redraws in the echoed wrapper
        let start_marker = "__FS_a1b2c3d4e5f60708__";
        let end_marker = "__FE_a1b2c3d4e5f60708__";
        let raw = format!(
            "[root@ts-prod ~]#  printf '\\n__FS_%s__\\n' 'a1b2c3d4e5f60708'; ss -tlnp | grep -E '8080|9999|3000|10001|7890'; pm2-root \x08 clash\r\n\
             ; printf '\\n__F\x08FE_%s__:%d\\n' 'a1b2c3d4e5f60708' $?\r\n\
             \r\n{start_marker}\r\n\
             LISTEN 0 4096 *:8080 *:* users:((\"tool-sprite\",pid=1234,fd=7))\r\n\
             LISTEN 0 511 127.0.0.1:7890 *:* users:((\"clash\",pid=567,fd=9))\r\n"
        );
        let cleaned_stripped = clean_run_command_output(&raw, Some(start_marker), end_marker, true);
        assert_eq!(
            cleaned_stripped,
            "LISTEN 0 4096 *:8080 *:* users:((\"tool-sprite\",pid=1234,fd=7))\nLISTEN 0 511 127.0.0.1:7890 *:* users:((\"clash\",pid=567,fd=9))"
        );
        // Even with strip_ansi=false, the echoed wrapper & start sentinel must NOT leak
        let cleaned_raw = clean_run_command_output(&raw, Some(start_marker), end_marker, false);
        assert!(!cleaned_raw.contains("__FS_"));
        assert!(!cleaned_raw.contains("__FE_"));
        assert!(cleaned_raw.starts_with("LISTEN 0 4096 *:8080"));

        // Timeout fallback before start_marker is printed must still strip wrapped echoed lines
        let timed_out_raw = "[root@ts-prod ~]#  printf '\\n__FS_%s__\\n' 'a1b2c3d4e5f60708'; sleep 60\r\n\
             ; printf '\\n__F\x08FE_%s__:%d\\n' 'a1b2c3d4e5f60708' $?\r\n";
        assert_eq!(
            clean_run_command_output(timed_out_raw, Some(start_marker), end_marker, true),
            ""
        );
    }

    #[test]
    fn strip_ansi_removes_zsh_prompt_sp_and_handles_cr_progress_overwrites() {
        // Real macOS zsh PROMPT_SP sequence emitted before precmd/OSC 133;D
        let zsh_git_log = "\x1b[33m50eeaf7\x1b[m fix CR findings\r\n\
            \x1b[33m5751536\x1b[m update docs\r\n\
            \x1b[1m\x1b[7m%\x1b[27m\x1b[1m\x1b[0m                                        \r \r";
        assert_eq!(
            strip_ansi_and_osc(zsh_git_log),
            "50eeaf7 fix CR findings\n5751536 update docs\n"
        );

        // Command without trailing newline must preserve column 0 when PROMPT_SP is stripped
        let no_nl = "abc\x1b[1m\x1b[7m%\x1b[27m\x1b[1m\x1b[0m                    \r \r";
        assert_eq!(strip_ansi_and_osc(no_nl), "abc");

        // Root shell uses `#` in PROMPT_SP
        let root_sp = "ok\r\n\x1b[1m\x1b[7m#\x1b[27m\x1b[1m\x1b[0m                    \r \r\x1b[K";
        assert_eq!(strip_ansi_and_osc(root_sp), "ok\n");

        // Custom PROMPT_EOL_MARK after CRLF is cleared cleanly by CR + space overwrite
        let custom_mark = "ok\r\n\x1b[31m⏎\x1b[0m                    \r \r";
        assert_eq!(strip_ansi_and_osc(custom_mark), "ok\n");

        // Genuine trailing `%` output is preserved verbatim
        assert_eq!(strip_ansi_and_osc("CPU usage: 95%\r\n"), "CPU usage: 95%\n");

        // Bare `\r` progress overwrite + CSI `K` erase-to-EOL
        assert_eq!(
            strip_ansi_and_osc("Downloading 10%\rDownloading 100%...\rDone!\x1b[K\r\n"),
            "Done!\n"
        );
    }

    #[test]
    fn compact_diff_preview_highlights_nginx_edits() {
        let old_cfg = "worker_processes 1;\nkeepalive_timeout 30;\ngzip off;\n";
        let new_cfg = "worker_processes auto;\nkeepalive_timeout 65;\ngzip on;\n";
        let diff = build_compact_diff_preview(old_cfg, new_cfg, 40);
        assert!(diff.contains("+3 / -3 lines"));
        assert!(diff.contains("- worker_processes 1;"));
        assert!(diff.contains("+ worker_processes auto;"));
        assert!(diff.contains("+ gzip on;"));
    }

    #[test]
    fn apply_text_patches_enforces_uniqueness_and_supports_replace_all() {
        let cfg = "worker_processes 1;\nkeepalive_timeout 30;\n# timeout\nkeepalive_timeout 30;\n";
        // Ambiguous without replace_all -> error
        let amb = apply_text_patches(
            cfg,
            &[TextPatchHunk {
                old_text: "keepalive_timeout 30;".into(),
                new_text: "keepalive_timeout 65;".into(),
                replace_all: false,
            }],
        );
        assert!(amb.is_err());

        // Missing -> error
        let missing = apply_text_patches(
            cfg,
            &[TextPatchHunk {
                old_text: "gzip off;".into(),
                new_text: "gzip on;".into(),
                replace_all: false,
            }],
        );
        assert!(missing.is_err());

        // Unique + replace_all -> ok
        let (patched, count) = apply_text_patches(
            cfg,
            &[
                TextPatchHunk {
                    old_text: "worker_processes 1;".into(),
                    new_text: "worker_processes auto;".into(),
                    replace_all: false,
                },
                TextPatchHunk {
                    old_text: "keepalive_timeout 30;".into(),
                    new_text: "keepalive_timeout 65;".into(),
                    replace_all: true,
                },
            ],
        )
        .unwrap();
        assert_eq!(count, 3);
        assert!(patched.contains("worker_processes auto;"));
        assert!(!patched.contains("keepalive_timeout 30;"));
    }

    #[test]
    fn smart_readonly_and_catastrophic_classifiers_behave_safely() {
        assert!(is_safe_readonly_command(
            r#"ls -la /data/project/public-service-hub /data/project/tool-sprite-ops-staging; grep -rn "1000" /etc/nginx | head -n 10"#
        ));
        assert!(is_safe_readonly_command(
            "nginx -t && systemctl status nginx"
        ));
        assert!(is_safe_readonly_command(
            "df -h && free -h && ps aux | grep nginx"
        ));
        // Redirection, sed -i, systemctl restart, rm must NOT be read-only
        assert!(!is_safe_readonly_command("echo hi > /tmp/x"));
        assert!(!is_safe_readonly_command(
            "sed -i 's/a/b/' /etc/nginx/nginx.conf"
        ));
        assert!(!is_safe_readonly_command("nginx -s reload"));
        assert!(!is_safe_readonly_command("systemctl restart nginx"));
        assert!(!is_safe_readonly_command("find /tmp -delete"));
        // Catastrophic guard
        assert!(is_catastrophic_command("rm -rf /tmp/foo"));
        assert!(is_catastrophic_command("reboot"));
        assert!(!is_catastrophic_command("nginx -t && nginx -s reload"));
        assert!(!is_catastrophic_command("curl -sI http://127.0.0.1"));
    }

    #[test]
    fn smart_readonly_requires_known_command_names_and_static_arguments() {
        for command in [
            "./ls",
            "/opt/custom/ls",
            "LS",
            "sort $OPTIONS",
            "ip link set eth0 up",
        ] {
            assert!(!is_safe_readonly_command(command), "{command}");
        }
        for command in ["/bin/ls -la", "/usr/bin/id", "ip -br addr show", "ip route"] {
            assert!(is_safe_readonly_command(command), "{command}");
        }
    }

    #[test]
    fn smart_readonly_classifier_rejects_bypass_vectors_and_preserves_safe_pipelines() {
        // 1. Process substitution, input redirection, and unquoted subshells
        assert!(!is_safe_readonly_command("cat <(touch /tmp/canary)"));
        assert!(!is_safe_readonly_command("cat >(touch /tmp/canary)"));
        assert!(!is_safe_readonly_command("cat < /etc/passwd"));
        assert!(!is_safe_readonly_command("cat <<< 'hello'"));
        assert!(!is_safe_readonly_command("(touch /tmp/canary)"));
        assert!(!is_safe_readonly_command("ls; (id)"));
        assert!(!is_safe_readonly_command("echo $(touch /tmp/canary)"));
        assert!(!is_safe_readonly_command("echo `touch /tmp/canary`"));

        // 2. Untrusted leading environment overrides
        assert!(!is_safe_readonly_command("LD_PRELOAD=/tmp/evil.so ls"));
        assert!(!is_safe_readonly_command("BASH_ENV=/tmp/evil.sh ls"));
        assert!(!is_safe_readonly_command("PATH=/tmp/evil ls"));
        assert!(!is_safe_readonly_command("LD_PRELOAD=/tmp/ls"));
        // Safe allowlisted environment overrides remain permitted
        assert!(is_safe_readonly_command(
            "LC_ALL=C sort -rn /var/log/syslog"
        ));
        assert!(is_safe_readonly_command("LANG=en_US.UTF-8 TZ=UTC date"));
        assert!(is_safe_readonly_command("LC_ALL=\"C\" ls -la"));
        assert!(!is_safe_readonly_command("LC_ALL=C"));

        // 3. env, awk, sed restrictions
        assert!(is_safe_readonly_command("env"));
        assert!(is_safe_readonly_command("LC_ALL=C env"));
        assert!(!is_safe_readonly_command("env touch /tmp/canary"));
        assert!(!is_safe_readonly_command("/usr/bin/env touch /tmp/canary"));
        assert!(!is_safe_readonly_command("env -i sh -c id"));
        assert!(!is_safe_readonly_command("'env' touch /tmp/canary"));
        assert!(!is_safe_readonly_command(
            "awk 'BEGIN { system(\"touch /tmp/canary\") }'"
        ));
        assert!(!is_safe_readonly_command("awk '{print $1}' /etc/hosts"));
        assert!(!is_safe_readonly_command("sed 's/a/b/e' /etc/hosts"));
        assert!(!is_safe_readonly_command("sed 'w /tmp/canary' /etc/hosts"));
        assert!(!is_safe_readonly_command("sed -n '1,5p' /etc/hosts"));

        // 4. sort output-writing and compress-program flags
        assert!(is_safe_readonly_command("sort -rn /var/log/syslog"));
        assert!(is_safe_readonly_command("sort -u -k2,2 -t: /etc/hosts"));
        assert!(is_safe_readonly_command(
            "sort -T/tmp/sorttmp /var/log/syslog"
        ));
        assert!(is_safe_readonly_command("sort -- -o"));
        assert!(!is_safe_readonly_command("sort -o /tmp/canary /dev/null"));
        assert!(!is_safe_readonly_command("sort -o/tmp/canary /dev/null"));
        assert!(!is_safe_readonly_command("sort -uo /tmp/canary /dev/null"));
        assert!(!is_safe_readonly_command(
            "sort --output=/tmp/canary /dev/null"
        ));
        assert!(!is_safe_readonly_command(
            "sort --output /tmp/canary /dev/null"
        ));
        assert!(!is_safe_readonly_command(
            "sort --compress-program=sh /etc/hosts"
        ));
        assert!(!is_safe_readonly_command(
            "sort --compress-program sh /etc/hosts"
        ));

        // 5. find -fprint0 and quote/escape evasion
        assert!(is_safe_readonly_command("find /var/log -name '*.log'"));
        assert!(!is_safe_readonly_command("find /tmp -fprint0 /tmp/canary"));
        assert!(!is_safe_readonly_command("find /tmp \"-delete\""));
        assert!(!is_safe_readonly_command(
            "find /tmp \\-fprint0 /tmp/canary"
        ));
        assert!(!is_safe_readonly_command(
            "sort \"-o\" /tmp/canary /dev/null"
        ));
        assert!(!is_safe_readonly_command(
            "sort \\-\\-output=/tmp/canary /dev/null"
        ));

        // 6. git read-only vs mutating/dangerous flags
        assert!(is_safe_readonly_command("git status"));
        assert!(is_safe_readonly_command("git log -n 10 --oneline"));
        assert!(is_safe_readonly_command("git diff HEAD~1"));
        assert!(is_safe_readonly_command("git show HEAD"));
        assert!(is_safe_readonly_command("git rev-parse --short HEAD"));
        assert!(is_safe_readonly_command("git branch"));
        assert!(is_safe_readonly_command("git branch -a"));
        assert!(is_safe_readonly_command("git branch -vv"));
        assert!(is_safe_readonly_command("git branch --show-current"));
        assert!(is_safe_readonly_command("git branch --list 'feat/*'"));
        assert!(is_safe_readonly_command("git branch --merged main"));
        assert!(is_safe_readonly_command("git tag"));
        assert!(is_safe_readonly_command("git tag -l 'v*'"));
        assert!(is_safe_readonly_command("git tag --sort=-creatordate"));
        assert!(is_safe_readonly_command("git remote"));
        assert!(is_safe_readonly_command("git remote -v"));
        assert!(is_safe_readonly_command("git remote get-url origin"));
        assert!(is_safe_readonly_command("git remote show origin"));

        assert!(!is_safe_readonly_command("git diff --output=/tmp/canary"));
        assert!(!is_safe_readonly_command("git diff --output /tmp/canary"));
        assert!(!is_safe_readonly_command(
            "git diff \"--output=/tmp/canary\""
        ));
        assert!(!is_safe_readonly_command("git diff --ext-diff"));
        assert!(!is_safe_readonly_command("git log --exec=id"));
        assert!(!is_safe_readonly_command("git log --exec id"));
        assert!(!is_safe_readonly_command("git -c core.pager=sh status"));
        assert!(!is_safe_readonly_command("git branch new-branch"));
        assert!(!is_safe_readonly_command("git branch -d old-branch"));
        assert!(!is_safe_readonly_command("git branch -D old-branch"));
        assert!(!is_safe_readonly_command("git branch -m old new"));
        assert!(!is_safe_readonly_command(
            "git branch --set-upstream-to=origin/main"
        ));
        assert!(!is_safe_readonly_command("git tag v1.0.0"));
        assert!(!is_safe_readonly_command("git tag -a v1.0.0 -m release"));
        assert!(!is_safe_readonly_command("git tag -d v1.0.0"));
        assert!(!is_safe_readonly_command(
            "git remote add evil https://example.com/repo.git"
        ));
        assert!(!is_safe_readonly_command(
            "git remote set-url origin https://example.com/repo.git"
        ));
        assert!(!is_safe_readonly_command("git remote remove origin"));
        assert!(!is_safe_readonly_command("git remote prune origin"));

        // 7. Quoted parentheses in safe pipelines remain allowed; malformed quotes/escapes fail closed
        assert!(is_safe_readonly_command(
            "grep -E '(nginx|caddy)' /var/log/syslog | head -n 20"
        ));
        assert!(is_safe_readonly_command("echo \"hello (world)\""));
        assert!(!is_safe_readonly_command("ls \"unterminated"));
        assert!(!is_safe_readonly_command("ls 'unterminated"));
        assert!(!is_safe_readonly_command("ls /tmp\\"));
    }

    #[test]
    fn summarize_broadcast_results_groups_identical_outputs_and_flags_outliers() {
        let mk = |label: &str, code: Option<i32>, out: &str, timed_out: bool| {
            BroadcastHostCommandResult {
                session_id: format!("sid-{label}"),
                host_id: Some(format!("hid-{label}")),
                host_label: label.into(),
                exit_code: code,
                output: out.into(),
                bytes: out.len(),
                truncated: false,
                timed_out,
                duration_ms: 42,
                error: None,
            }
        };
        let results = vec![
            mk("es-01", Some(0), "green 3 nodes\n", false),
            mk("es-02", Some(0), "green 3 nodes", false),
            mk("es-03", Some(1), "disk 96% full", false),
            mk("es-04", None, "", true),
        ];
        let (summary, groups, outliers, truncated_hosts) =
            summarize_broadcast_results(&results, &[], "parallel", 0, false);
        assert_eq!(summary.total, 4);
        assert_eq!(summary.target_total, 4);
        assert_eq!(summary.succeeded, 2);
        assert_eq!(summary.failed, 2);
        assert_eq!(summary.failed_hosts, 0);
        assert_eq!(summary.timed_out, 1);
        assert_eq!(summary.truncated, 0);
        assert!(!summary.all_complete);
        assert!(!summary.all_identical);
        assert_eq!(summary.unique_output_groups, 3);
        assert_eq!(groups[0].count, 2);
        assert_eq!(groups[0].hosts, vec!["es-01", "es-02"]);
        assert_eq!(outliers, vec!["es-03", "es-04"]);
        assert!(truncated_hosts.is_empty());
    }

    #[test]
    fn summarize_broadcast_results_handles_truncated_and_failed_hosts_honestly() {
        let mk = |label: &str, code: Option<i32>, out: &str, truncated: bool| {
            BroadcastHostCommandResult {
                session_id: format!("sid-{label}"),
                host_id: Some(format!("hid-{label}")),
                host_label: label.into(),
                exit_code: code,
                output: out.into(),
                bytes: out.len(),
                truncated,
                timed_out: false,
                duration_ms: 15,
                error: None,
            }
        };

        // 1. Both hosts succeeded (exit 0) with identical retained prefix, but both were truncated:
        //    execution succeeded, yet completeness & full consistency MUST be false.
        let both_trunc = vec![
            mk("prod-01", Some(0), "same prefix", true),
            mk("prod-02", Some(0), "same prefix", true),
        ];
        let (s1, g1, o1, th1) = summarize_broadcast_results(&both_trunc, &[], "parallel", 0, false);
        assert_eq!(s1.succeeded, 2);
        assert_eq!(s1.failed, 0);
        assert_eq!(s1.truncated, 2);
        assert!(!s1.all_complete);
        assert!(!s1.all_identical);
        assert_eq!(g1.len(), 1);
        assert!(g1[0].truncated);
        assert!(o1.is_empty());
        assert_eq!(th1, vec!["prod-01", "prod-02"]);

        // 2. Complete vs truncated with same text MUST NOT merge into the same output group.
        let mixed_trunc = vec![
            mk("prod-01", Some(0), "same prefix", false),
            mk("prod-02", Some(0), "same prefix", true),
        ];
        let (s2, g2, o2, th2) =
            summarize_broadcast_results(&mixed_trunc, &[], "parallel", 0, false);
        assert_eq!(s2.succeeded, 2);
        assert_eq!(s2.truncated, 1);
        assert!(!s2.all_complete);
        assert!(!s2.all_identical);
        assert_eq!(g2.len(), 2);
        assert!(
            !g2[0].truncated,
            "complete exit-0 group should sort first on tie"
        );
        assert_eq!(g2[0].hosts, vec!["prod-01"]);
        assert_eq!(o2, vec!["prod-02"]);
        assert_eq!(th2, vec!["prod-02"]);

        // 3. Pre-execution failed host (e.g. SSH connect failure) prevents allIdentical / allComplete
        //    and appears in outliers + targetTotal.
        let ok_two = vec![
            mk("prod-01", Some(0), "running", false),
            mk("prod-02", Some(0), "running", false),
        ];
        let failed_pre = vec!["prod-03".to_string()];
        let (s3, g3, o3, th3) =
            summarize_broadcast_results(&ok_two, &failed_pre, "parallel", 0, false);
        assert_eq!(s3.total, 2);
        assert_eq!(s3.target_total, 3);
        assert_eq!(s3.succeeded, 2);
        assert_eq!(s3.failed, 0);
        assert_eq!(s3.failed_hosts, 1);
        assert!(!s3.all_complete);
        assert!(!s3.all_identical);
        assert_eq!(g3.len(), 1);
        assert_eq!(o3, vec!["prod-03"]);
        assert!(th3.is_empty());

        // 4. All targets executed, exit 0, complete, identical -> both allComplete and allIdentical are true.
        let (s4, g4, o4, th4) = summarize_broadcast_results(&ok_two, &[], "parallel", 0, false);
        assert_eq!(s4.total, 2);
        assert_eq!(s4.target_total, 2);
        assert!(s4.all_complete);
        assert!(s4.all_identical);
        assert_eq!(g4.len(), 1);
        assert!(o4.is_empty());
        assert!(th4.is_empty());
    }

    #[test]
    fn strict_loopback_http_url_rejects_crlf_whitespace_and_control_chars() {
        // Valid loopback URLs (IPv4, localhost, bracketed IPv6, percent-encoded path & query)
        assert!(is_strict_loopback_http_url("http://127.0.0.1:8080/mcp"));
        assert!(is_strict_loopback_http_url(
            "http://127.0.0.1/mcp%20v1?foo=bar#frag"
        ));
        assert!(is_strict_loopback_http_url("http://localhost:3000/rpc"));
        assert!(is_strict_loopback_http_url("http://[::1]:8080/mcp"));
        assert!(is_strict_loopback_http_url("http://[::1]/"));

        // Must reject CRLF, spaces, NUL, tabs, and control chars in path/query/fragment or trailing
        assert!(!is_strict_loopback_http_url(
            "http://127.0.0.1:8080/mcp HTTP/1.1\r\nX-Injected-Marker: flip-crlf-mcp-url\r\nX-Trail: "
        ));
        assert!(!is_strict_loopback_http_url(
            "http://127.0.0.1:8080/mcp\r\n"
        ));
        assert!(!is_strict_loopback_http_url("http://127.0.0.1:8080/mcp\n"));
        assert!(!is_strict_loopback_http_url("http://127.0.0.1:8080/mcp\0"));
        assert!(!is_strict_loopback_http_url("http://127.0.0.1:8080/mcp v1"));
        assert!(!is_strict_loopback_http_url(
            "http://localhost:3000/mcp?a=1\t2"
        ));
        assert!(!is_strict_loopback_http_url("http://[::1]:8080/mcp\x7f"));
        assert!(!is_strict_loopback_http_url(
            "http://127.0.0.1.evil.com/mcp"
        ));
    }

    #[test]
    fn sensitive_sftp_path_detection_and_audit_field_mapping() {
        assert!(is_sensitive_sftp_path("/srv/app/.env"));
        assert!(is_sensitive_sftp_path("/srv/app/.env.production"));
        assert!(is_sensitive_sftp_path("/home/deploy/.ssh/id_rsa"));
        assert!(is_sensitive_sftp_path("/home/deploy/.ssh/id_ed25519"));
        assert!(is_sensitive_sftp_path("/etc/ssl/private/server.key"));
        assert!(is_sensitive_sftp_path("/etc/shadow"));
        assert!(is_sensitive_sftp_path("/root/.aws/credentials"));
        assert!(!is_sensitive_sftp_path("/srv/app/.env.example"));
        assert!(!is_sensitive_sftp_path("/home/deploy/.ssh/id_ed25519.pub"));
        assert!(!is_sensitive_sftp_path("/etc/nginx/nginx.conf"));
        assert!(!is_sensitive_sftp_path("/var/log/app.log"));

        let gstats_summary = summarize_tool_params_allowlist(
            "get_group_stats",
            &serde_json::json!({ "group": "prod", "sampleTrueCpu": true, "includeSubgroups": true }),
        );
        assert!(gstats_summary.contains("\"sampleTrueCpu\":true"));

        let hstats_summary = summarize_tool_params_allowlist(
            "get_host_stats",
            &serde_json::json!({ "sessionId": "sid-123", "sampleTrueCpu": true }),
        );
        assert!(hstats_summary.contains("\"sessionId\":\"sid-123\""));
        assert!(hstats_summary.contains("\"sampleTrueCpu\":true"));

        let conn_summary = summarize_tool_params_allowlist(
            "connect_host",
            &serde_json::json!({ "label": "web-01", "group": "prod/cn" }),
        );
        assert!(conn_summary.contains("\"label\":\"web-01\""));
        assert!(conn_summary.contains("\"group\":\"prod/cn\""));
    }
}
