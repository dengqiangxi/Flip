use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{FlipError, FlipResult};
use crate::mcp::ControlFile;
use crate::mcp::control::McpServerRuntimeStatus;
use crate::mcp::proxy::probe_running_control;
use crate::store::new_uuid_v7;

const MAX_CLIENT_CONFIG_BYTES: u64 = 2 * 1024 * 1024;
const MCP_STDIO_ARGS: [&str; 3] = ["mcp", "serve", "--stdio"];
pub const SUPPORTED_MCP_CLIENTS: [&str; 5] = ["claude", "cursor", "codex", "vscode", "antigravity"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpClientConfigSnippet {
    pub client: String,
    pub target_file_hint: String,
    pub command_resolved: String,
    pub snippet: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpClientInstallState {
    NotInstalled,
    NotConfigured,
    Configured,
    Outdated,
    ParseError,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpClientInstallStatus {
    pub client: String,
    pub display_name: String,
    pub config_path: String,
    pub config_exists: bool,
    pub client_detected: bool,
    pub status: McpClientInstallState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_command: Option<String>,
    pub recommended_command: String,
    pub can_auto_apply: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpClientConfigPreview {
    pub client: String,
    pub display_name: String,
    pub config_path: String,
    pub action: String,
    pub changed: bool,
    pub file_existed: bool,
    pub before_content: String,
    pub after_content: String,
    pub unified_diff: String,
    pub recommended_command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpClientConfigApplyResult {
    pub client: String,
    pub config_path: String,
    pub action: String,
    pub applied: bool,
    pub changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    pub status: McpClientInstallStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpHandshakeCheckItem {
    pub id: String,
    pub label: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpHandshakeReport {
    pub ok: bool,
    pub server_enabled: bool,
    pub server_running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_port: Option<u16>,
    pub control_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_pid: Option<u32>,
    pub resolved_command: String,
    pub command_executable: bool,
    pub latency_ms: u64,
    pub checks: Vec<McpHandshakeCheckItem>,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientConfigFormat {
    JsonMcpServers,
    JsonVsCodeServers,
    TomlCodex,
}

#[derive(Debug, Clone)]
struct ClientSpec {
    id: &'static str,
    display_name: &'static str,
    format: ClientConfigFormat,
    config_path: PathBuf,
    detect_paths: Vec<PathBuf>,
}

/// Resolve whether `flip` is available in `$PATH`, falling back to the current binary's absolute path (§7.8).
pub fn resolve_flip_command() -> String {
    if let Ok(path_var) = std::env::var("PATH") {
        let candidates: &[&str] = if cfg!(windows) {
            &["flip.exe", "flip"]
        } else {
            &["flip"]
        };
        for dir in std::env::split_paths(&path_var) {
            if candidates.iter().any(|name| dir.join(name).is_file()) {
                return "flip".to_string();
            }
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(s) = exe.to_str()
        && !Path::new(s).to_string_lossy().contains("/deps/")
    {
        return s.to_string();
    }
    "flip".to_string()
}

fn resolve_mcp_stdio_command(standalone: bool) -> FlipResult<String> {
    if standalone || cfg!(windows) {
        let exe = std::env::current_exe()?;
        #[cfg(windows)]
        let exe = if exe
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("flip.exe"))
        {
            exe.with_file_name("flip-cli.exe")
        } else {
            exe
        };
        Ok(exe.display().to_string())
    } else {
        Ok(resolve_flip_command())
    }
}

fn canonical_client_id(raw: &str) -> FlipResult<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "claude" | "claude-desktop" => Ok("claude"),
        "cursor" => Ok("cursor"),
        "codex" => Ok("codex"),
        "vscode" | "vs-code" => Ok("vscode"),
        "antigravity" | "agy" => Ok("antigravity"),
        other => Err(FlipError::InvalidArgument(format!(
            "unsupported MCP client '{other}'; expected one of: claude, cursor, codex, vscode, antigravity"
        ))),
    }
}

fn resolve_client_spec_with_roots(
    client: &str,
    home_dir: &Path,
    config_dir: &Path,
) -> FlipResult<ClientSpec> {
    let id = canonical_client_id(client)?;
    let spec = match id {
        "claude" => {
            let dir = config_dir.join("Claude");
            #[cfg(target_os = "macos")]
            let detect = vec![
                dir.clone(),
                PathBuf::from("/Applications/Claude.app"),
                home_dir.join("Applications/Claude.app"),
            ];
            #[cfg(not(target_os = "macos"))]
            let detect = vec![dir.clone()];
            ClientSpec {
                id,
                display_name: "Claude Desktop",
                format: ClientConfigFormat::JsonMcpServers,
                config_path: dir.join("claude_desktop_config.json"),
                detect_paths: detect,
            }
        }
        "cursor" => {
            let dir = home_dir.join(".cursor");
            #[cfg(target_os = "macos")]
            let detect = vec![
                dir.clone(),
                PathBuf::from("/Applications/Cursor.app"),
                home_dir.join("Applications/Cursor.app"),
            ];
            #[cfg(not(target_os = "macos"))]
            let detect = vec![dir.clone()];
            ClientSpec {
                id,
                display_name: "Cursor",
                format: ClientConfigFormat::JsonMcpServers,
                config_path: dir.join("mcp.json"),
                detect_paths: detect,
            }
        }
        "codex" => {
            let dir = home_dir.join(".codex");
            ClientSpec {
                id,
                display_name: "Codex CLI",
                format: ClientConfigFormat::TomlCodex,
                config_path: dir.join("config.toml"),
                detect_paths: vec![dir],
            }
        }
        "vscode" => {
            let dir = config_dir.join("Code").join("User");
            #[cfg(target_os = "macos")]
            let detect = vec![
                dir.clone(),
                config_dir.join("Code"),
                PathBuf::from("/Applications/Visual Studio Code.app"),
                home_dir.join("Applications/Visual Studio Code.app"),
            ];
            #[cfg(not(target_os = "macos"))]
            let detect = vec![dir.clone(), config_dir.join("Code")];
            ClientSpec {
                id,
                display_name: "VS Code",
                format: ClientConfigFormat::JsonVsCodeServers,
                config_path: dir.join("mcp.json"),
                detect_paths: detect,
            }
        }
        "antigravity" => {
            let dir = home_dir.join(".gemini").join("config");
            ClientSpec {
                id,
                display_name: "Antigravity",
                format: ClientConfigFormat::JsonMcpServers,
                config_path: dir.join("mcp_config.json"),
                detect_paths: vec![dir, home_dir.join(".gemini")],
            }
        }
        _ => unreachable!(),
    };
    Ok(spec)
}

fn default_roots() -> FlipResult<(PathBuf, PathBuf)> {
    let home = dirs::home_dir()
        .ok_or_else(|| FlipError::Storage("cannot determine user home directory".into()))?;
    let cfg = dirs::config_dir().unwrap_or_else(|| {
        #[cfg(target_os = "macos")]
        {
            home.join("Library").join("Application Support")
        }
        #[cfg(not(target_os = "macos"))]
        {
            home.join(".config")
        }
    });
    Ok((home, cfg))
}

fn read_regular_config_file(path: &Path) -> FlipResult<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(FlipError::Constraint(format!(
                    "refusing to read or modify symlinked config file '{}'",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(FlipError::Constraint(format!(
                    "target config path '{}' is not a regular file",
                    path.display()
                )));
            }
            if meta.len() > MAX_CLIENT_CONFIG_BYTES {
                return Err(FlipError::Constraint(format!(
                    "config file '{}' exceeds {} byte safety cap",
                    path.display(),
                    MAX_CLIENT_CONFIG_BYTES
                )));
            }
            let content = fs::read_to_string(path).map_err(|e| {
                FlipError::Storage(format!(
                    "failed to read config file '{}': {e}",
                    path.display()
                ))
            })?;
            Ok(Some(content))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(FlipError::Storage(format!(
            "failed to inspect config file '{}': {e}",
            path.display()
        ))),
    }
}

fn toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn parse_toml_header(line: &str) -> Option<Vec<String>> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') || trimmed.starts_with("[[") {
        return None;
    }
    // Strip comment outside quotes to locate closing ']'
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut close_idx = None;
    for (idx, ch) in trimmed.char_indices().skip(1) {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            ']' => {
                close_idx = Some(idx);
                break;
            }
            '#' => return None,
            _ => {}
        }
    }
    let close = close_idx?;
    let trailing = trimmed[close + 1..].trim();
    if !trailing.is_empty() && !trailing.starts_with('#') {
        return None;
    }
    let inner = trimmed[1..close].trim();
    if inner.is_empty() {
        return None;
    }

    // Parse dotted bare or quoted segments
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if !cur.trim().is_empty() {
                    return None;
                }
                let mut s = String::new();
                let mut esc = false;
                let mut closed = false;
                for c in chars.by_ref() {
                    if esc {
                        s.push(c);
                        esc = false;
                    } else if c == '\\' {
                        esc = true;
                    } else if c == '"' {
                        closed = true;
                        break;
                    } else {
                        s.push(c);
                    }
                }
                if !closed {
                    return None;
                }
                parts.push(s);
                cur.clear();
                while let Some(&next_ch) = chars.peek() {
                    if next_ch.is_whitespace() {
                        chars.next();
                    } else if next_ch == '.' {
                        chars.next();
                        break;
                    } else {
                        return None;
                    }
                }
            }
            '\'' => {
                if !cur.trim().is_empty() {
                    return None;
                }
                let mut s = String::new();
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '\'' {
                        closed = true;
                        break;
                    }
                    s.push(c);
                }
                if !closed {
                    return None;
                }
                parts.push(s);
                cur.clear();
                while let Some(&next_ch) = chars.peek() {
                    if next_ch.is_whitespace() {
                        chars.next();
                    } else if next_ch == '.' {
                        chars.next();
                        break;
                    } else {
                        return None;
                    }
                }
            }
            '.' => {
                let seg = cur.trim();
                if seg.is_empty() {
                    return None;
                }
                parts.push(seg.to_string());
                cur.clear();
            }
            other => cur.push(other),
        }
    }
    let rem = cur.trim();
    if !rem.is_empty() {
        parts.push(rem.to_string());
    }
    if parts.is_empty() { None } else { Some(parts) }
}

fn strip_toml_inline_comment(raw: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return raw[..idx].trim(),
            _ => {}
        }
    }
    raw.trim()
}

fn parse_toml_string_literal(raw: &str) -> Option<String> {
    let t = strip_toml_inline_comment(raw);
    if let Some(rest) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(rest.len());
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next()? {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            } else {
                out.push(c);
            }
        }
        return Some(out);
    }
    if let Some(rest) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Some(rest.to_string());
    }
    None
}

fn parse_toml_string_array(raw: &str) -> Option<Vec<String>> {
    let t = raw.trim();
    let inner = t.strip_prefix('[')?.strip_suffix(']')?;
    let mut items = Vec::new();
    let mut chars = inner.chars().peekable();
    loop {
        // Skip whitespace, commas, comments
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() || c == ',' {
                chars.next();
            } else if c == '#' {
                for ch in chars.by_ref() {
                    if ch == '\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
        let Some(&quote) = chars.peek() else {
            break;
        };
        if quote == '"' {
            chars.next();
            let mut s = String::new();
            let mut escaped = false;
            let mut closed = false;
            for c in chars.by_ref() {
                if escaped {
                    match c {
                        '\\' => s.push('\\'),
                        '"' => s.push('"'),
                        'n' => s.push('\n'),
                        'r' => s.push('\r'),
                        't' => s.push('\t'),
                        other => s.push(other),
                    }
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    closed = true;
                    break;
                } else {
                    s.push(c);
                }
            }
            if !closed {
                return None;
            }
            items.push(s);
        } else if quote == '\'' {
            chars.next();
            let mut s = String::new();
            let mut closed = false;
            for c in chars.by_ref() {
                if c == '\'' {
                    closed = true;
                    break;
                }
                s.push(c);
            }
            if !closed {
                return None;
            }
            items.push(s);
        } else {
            return None;
        }
    }
    Some(items)
}

#[derive(Debug, Clone)]
struct TomlSectionSpan {
    header: Vec<String>,
    start_line: usize,
    end_line: usize, // exclusive
    is_array_of_tables: bool,
}

fn parse_toml_dotted_segments(inner: &str) -> Option<Vec<String>> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if !cur.trim().is_empty() {
                    return None;
                }
                let mut s = String::new();
                let mut esc = false;
                let mut closed = false;
                for c in chars.by_ref() {
                    if esc {
                        s.push(c);
                        esc = false;
                    } else if c == '\\' {
                        esc = true;
                    } else if c == '"' {
                        closed = true;
                        break;
                    } else {
                        s.push(c);
                    }
                }
                if !closed {
                    return None;
                }
                parts.push(s);
                cur.clear();
                while let Some(&next_ch) = chars.peek() {
                    if next_ch.is_whitespace() {
                        chars.next();
                    } else if next_ch == '.' {
                        chars.next();
                        break;
                    } else {
                        return None;
                    }
                }
            }
            '\'' => {
                if !cur.trim().is_empty() {
                    return None;
                }
                let mut s = String::new();
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '\'' {
                        closed = true;
                        break;
                    }
                    s.push(c);
                }
                if !closed {
                    return None;
                }
                parts.push(s);
                cur.clear();
                while let Some(&next_ch) = chars.peek() {
                    if next_ch.is_whitespace() {
                        chars.next();
                    } else if next_ch == '.' {
                        chars.next();
                        break;
                    } else {
                        return None;
                    }
                }
            }
            '.' => {
                let seg = cur.trim();
                if seg.is_empty() {
                    return None;
                }
                parts.push(seg.to_string());
                cur.clear();
            }
            other => cur.push(other),
        }
    }
    let rem = cur.trim();
    if !rem.is_empty() {
        parts.push(rem.to_string());
    }
    if parts.is_empty() { None } else { Some(parts) }
}

fn parse_toml_array_header(line: &str) -> Option<Vec<String>> {
    let trimmed = line.trim();
    if !trimmed.starts_with("[[") {
        return None;
    }
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let bytes = trimmed.as_bytes();
    let mut i = 2usize;
    let mut close_idx = None;
    while i < bytes.len() {
        if in_double {
            if escaped {
                escaped = false;
                i += 1;
                continue;
            }
            if bytes[i] == b'\\' {
                escaped = true;
                i += 1;
                continue;
            }
            if bytes[i] == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if bytes[i] == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_double = true;
            i += 1;
        } else if bytes[i] == b'\'' {
            in_single = true;
            i += 1;
        } else if bytes[i..].starts_with(b"]]") {
            close_idx = Some(i);
            break;
        } else if bytes[i] == b'#' {
            return None;
        } else {
            i += 1;
        }
    }
    let close = close_idx?;
    let trailing = trimmed[close + 2..].trim();
    if !trailing.is_empty() && !trailing.starts_with('#') {
        return None;
    }
    parse_toml_dotted_segments(&trimmed[2..close])
}

fn scan_toml_sections(lines: &[&str]) -> FlipResult<Vec<TomlSectionSpan>> {
    let mut sections: Vec<TomlSectionSpan> = Vec::new();
    let mut in_ml_double = false;
    let mut in_ml_single = false;
    let mut array_depth: usize = 0;
    let mut brace_depth: usize = 0;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if !in_ml_double
            && !in_ml_single
            && array_depth == 0
            && brace_depth == 0
            && trimmed.starts_with('[')
        {
            if trimmed.starts_with("[[") {
                let Some(header) = parse_toml_array_header(trimmed) else {
                    return Err(FlipError::Constraint(format!(
                        "malformed TOML array-of-tables header at line {}",
                        idx + 1
                    )));
                };
                if let Some(prev) = sections.last_mut() {
                    prev.end_line = idx;
                }
                sections.push(TomlSectionSpan {
                    header,
                    start_line: idx,
                    end_line: lines.len(),
                    is_array_of_tables: true,
                });
                continue;
            }
            let Some(header) = parse_toml_header(trimmed) else {
                return Err(FlipError::Constraint(format!(
                    "malformed TOML table header at line {}",
                    idx + 1
                )));
            };
            if let Some(prev) = sections.last_mut() {
                prev.end_line = idx;
            }
            sections.push(TomlSectionSpan {
                header,
                start_line: idx,
                end_line: lines.len(),
                is_array_of_tables: false,
            });
            continue;
        }

        // Track triple-quoted multiline strings, arrays, and inline tables outside comments
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if in_ml_double {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i..].starts_with(b"\"\"\"") {
                    in_ml_double = false;
                    i += 3;
                    continue;
                }
                i += 1;
            } else if in_ml_single {
                if bytes[i..].starts_with(b"'''") {
                    in_ml_single = false;
                    i += 3;
                    continue;
                }
                i += 1;
            } else {
                if bytes[i] == b'#' {
                    break;
                }
                if bytes[i..].starts_with(b"\"\"\"") {
                    in_ml_double = true;
                    i += 3;
                    continue;
                }
                if bytes[i..].starts_with(b"'''") {
                    in_ml_single = true;
                    i += 3;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' {
                            i += 2;
                        } else if bytes[i] == b'"' {
                            i += 1;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                    continue;
                }
                if bytes[i] == b'\'' {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == b'\'' {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
                match bytes[i] {
                    b'[' => array_depth = array_depth.saturating_add(1),
                    b']' => array_depth = array_depth.saturating_sub(1),
                    b'{' => brace_depth = brace_depth.saturating_add(1),
                    b'}' => brace_depth = brace_depth.saturating_sub(1),
                    _ => {}
                }
                i += 1;
            }
        }
    }

    if in_ml_double || in_ml_single {
        return Err(FlipError::Constraint(
            "unterminated multiline TOML string in config.toml".into(),
        ));
    }
    Ok(sections)
}

fn is_codex_flip_header(header: &[String]) -> bool {
    header.len() == 2 && header[0] == "mcp_servers" && header[1] == "flip"
}

fn is_codex_flip_subtable(header: &[String]) -> bool {
    header.len() >= 2 && header[0] == "mcp_servers" && header[1] == "flip"
}

fn split_toml_key_value_lhs(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in trimmed.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return None,
            '=' => return Some(trimmed[..idx].trim()),
            _ => {}
        }
    }
    None
}

fn has_conflicting_flip_definition(
    lines: &[&str],
    sections: &[TomlSectionSpan],
) -> Option<&'static str> {
    // 1. Top-level dotted/inline definitions before first [table]
    let top_end = sections
        .first()
        .map(|s| s.start_line)
        .unwrap_or(lines.len());
    for line in &lines[..top_end] {
        if let Some(lhs) = split_toml_key_value_lhs(line)
            && let Some(segs) = parse_toml_dotted_segments(lhs)
        {
            if segs.len() == 1 && segs[0] == "mcp_servers" {
                return Some(
                    "Codex config.toml defines an inline top-level `mcp_servers = ...` key; migrate to [mcp_servers.flip] manually",
                );
            }
            if segs.len() >= 2 && segs[0] == "mcp_servers" && segs[1] == "flip" {
                return Some(
                    "Codex config.toml defines a top-level dotted `mcp_servers.flip...` key; migrate to a [mcp_servers.flip] table manually",
                );
            }
        }
    }

    // 2. Inline or dotted `flip` keys inside [mcp_servers] or conflicting [[mcp_servers.flip]] array-of-tables
    for sec in sections {
        if sec.is_array_of_tables && is_codex_flip_subtable(&sec.header) {
            return Some(
                "Codex config.toml defines [[mcp_servers.flip]] as an array-of-tables; migrate to [mcp_servers.flip] manually",
            );
        }
        if !sec.is_array_of_tables && sec.header.len() == 1 && sec.header[0] == "mcp_servers" {
            for line in &lines[sec.start_line + 1..sec.end_line] {
                if let Some(lhs) = split_toml_key_value_lhs(line)
                    && let Some(segs) = parse_toml_dotted_segments(lhs)
                    && segs.first().map(String::as_str) == Some("flip")
                {
                    return Some(
                        "Codex config.toml defines an inline/dotted `flip` key under [mcp_servers]; migrate to a [mcp_servers.flip] table manually to avoid duplicate keys",
                    );
                }
            }
        }
    }
    None
}

fn parse_codex_flip_section(
    lines: &[&str],
    sec: &TomlSectionSpan,
) -> (Option<String>, Option<Vec<String>>) {
    let mut command: Option<String> = None;
    let mut args: Option<Vec<String>> = None;
    let mut idx = sec.start_line + 1;
    while idx < sec.end_line {
        let trimmed = lines[idx].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once('=') {
            let key = lhs.trim();
            if key == "command" {
                command = parse_toml_string_literal(rhs);
            } else if key == "args" {
                let mut buf = strip_toml_inline_comment(rhs).to_string();
                while buf.starts_with('[') && !buf.ends_with(']') && idx + 1 < sec.end_line {
                    idx += 1;
                    buf.push('\n');
                    buf.push_str(strip_toml_inline_comment(lines[idx]));
                }
                args = parse_toml_string_array(&buf);
            }
        }
        idx += 1;
    }
    (command, args)
}

fn render_codex_flip_block(cmd: &str) -> Vec<String> {
    vec![
        "[mcp_servers.flip]".to_string(),
        format!("command = {}", toml_basic_string(cmd)),
        format!(
            "args = [{}]",
            MCP_STDIO_ARGS
                .iter()
                .map(|a| toml_basic_string(a))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ]
}

fn compute_codex_toml_update(before: &str, cmd: &str, remove: bool) -> FlipResult<String> {
    let lines: Vec<&str> = before.lines().collect();
    let sections = scan_toml_sections(&lines)?;

    if let Some(conflict_msg) = has_conflicting_flip_definition(&lines, &sections) {
        return Err(FlipError::Constraint(conflict_msg.into()));
    }

    let flip_sections: Vec<&TomlSectionSpan> = sections
        .iter()
        .filter(|s| !s.is_array_of_tables && is_codex_flip_header(&s.header))
        .collect();
    if flip_sections.len() > 1 {
        return Err(FlipError::Constraint(
            "Codex config.toml contains multiple [mcp_servers.flip] sections; resolve duplicates manually".into(),
        ));
    }

    if remove {
        let to_remove: Vec<(usize, usize)> = sections
            .iter()
            .filter(|s| !s.is_array_of_tables && is_codex_flip_subtable(&s.header))
            .map(|s| (s.start_line, s.end_line))
            .collect();
        if to_remove.is_empty() {
            return Ok(before.to_string());
        }
        let mut out_lines: Vec<String> = Vec::with_capacity(lines.len());
        for (i, line) in lines.iter().enumerate() {
            if to_remove.iter().any(|(s, e)| i >= *s && i < *e) {
                continue;
            }
            out_lines.push((*line).to_string());
        }
        // Collapse trailing extra blank lines cleanly
        while out_lines.last().is_some_and(|l| l.trim().is_empty()) {
            out_lines.pop();
        }
        if out_lines.is_empty() {
            return Ok(String::new());
        }
        return Ok(format!("{}\n", out_lines.join("\n")));
    }

    if let Some(sec) = flip_sections.first() {
        // Update command & args inside existing [mcp_servers.flip] preserving other keys/comments
        let mut out_lines: Vec<String> = Vec::with_capacity(lines.len() + 3);
        for line in &lines[..=sec.start_line] {
            out_lines.push((*line).to_string());
        }
        let mut saw_command = false;
        let mut saw_args = false;
        let mut idx = sec.start_line + 1;
        let mut trailing_blanks: Vec<String> = Vec::new();
        while idx < sec.end_line {
            let line = lines[idx];
            let trimmed = line.trim();
            if trimmed.is_empty() {
                trailing_blanks.push(line.to_string());
                idx += 1;
                continue;
            }
            out_lines.append(&mut trailing_blanks);
            if !trimmed.starts_with('#')
                && let Some((lhs, rhs)) = trimmed.split_once('=')
            {
                let key = lhs.trim();
                if key == "command" {
                    if !saw_command {
                        out_lines.push(format!("command = {}", toml_basic_string(cmd)));
                        saw_command = true;
                    }
                    idx += 1;
                    continue;
                }
                if key == "args" {
                    let mut buf = strip_toml_inline_comment(rhs).to_string();
                    while buf.starts_with('[') && !buf.ends_with(']') && idx + 1 < sec.end_line {
                        idx += 1;
                        buf.push('\n');
                        buf.push_str(strip_toml_inline_comment(lines[idx]));
                    }
                    if !saw_args {
                        out_lines.push(format!(
                            "args = [{}]",
                            MCP_STDIO_ARGS
                                .iter()
                                .map(|a| toml_basic_string(a))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ));
                        saw_args = true;
                    }
                    idx += 1;
                    continue;
                }
            }
            out_lines.push(line.to_string());
            idx += 1;
        }
        if !saw_command {
            out_lines.push(format!("command = {}", toml_basic_string(cmd)));
        }
        if !saw_args {
            out_lines.push(format!(
                "args = [{}]",
                MCP_STDIO_ARGS
                    .iter()
                    .map(|a| toml_basic_string(a))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        out_lines.append(&mut trailing_blanks);
        for line in &lines[sec.end_line..] {
            out_lines.push((*line).to_string());
        }
        return Ok(format!("{}\n", out_lines.join("\n")));
    }

    // Append new [mcp_servers.flip] block cleanly
    let mut out = before.trim_end_matches(['\r', '\n']).to_string();
    if !out.is_empty() {
        out.push_str("\n\n");
    }
    out.push_str(&render_codex_flip_block(cmd).join("\n"));
    out.push('\n');
    Ok(out)
}

fn json_container_key(format: ClientConfigFormat) -> &'static str {
    match format {
        ClientConfigFormat::JsonVsCodeServers => "servers",
        ClientConfigFormat::JsonMcpServers => "mcpServers",
        ClientConfigFormat::TomlCodex => unreachable!(),
    }
}

fn desired_json_flip_entry(format: ClientConfigFormat, cmd: &str) -> Value {
    match format {
        ClientConfigFormat::JsonVsCodeServers => serde_json::json!({
            "type": "stdio",
            "command": cmd,
            "args": MCP_STDIO_ARGS
        }),
        ClientConfigFormat::JsonMcpServers => serde_json::json!({
            "command": cmd,
            "args": MCP_STDIO_ARGS
        }),
        ClientConfigFormat::TomlCodex => unreachable!(),
    }
}

fn compute_json_config_update(
    before: &str,
    format: ClientConfigFormat,
    cmd: &str,
    remove: bool,
) -> FlipResult<String> {
    let container_key = json_container_key(format);
    let mut root: Map<String, Value> = if before.trim().is_empty() {
        Map::new()
    } else {
        let parsed: Value = serde_json::from_str(before)
            .map_err(|e| FlipError::Constraint(format!("existing JSON config is invalid: {e}")))?;
        match parsed {
            Value::Object(obj) => obj,
            _ => {
                return Err(FlipError::Constraint(
                    "existing JSON config root must be a JSON object".into(),
                ));
            }
        }
    };

    if remove {
        let mut removed = false;
        if let Some(container_val) = root.get_mut(container_key) {
            let Some(servers_obj) = container_val.as_object_mut() else {
                return Err(FlipError::Constraint(format!(
                    "JSON config field '{container_key}' must be an object"
                )));
            };
            removed = servers_obj.remove("flip").is_some();
        }
        if !removed {
            return Ok(before.to_string());
        }
        let mut rendered = serde_json::to_string_pretty(&Value::Object(root))
            .map_err(|e| FlipError::Storage(format!("failed to format JSON config: {e}")))?;
        rendered.push('\n');
        return Ok(rendered);
    }

    let entry = root
        .entry(container_key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(servers_obj) = entry.as_object_mut() else {
        return Err(FlipError::Constraint(format!(
            "JSON config field '{container_key}' must be an object"
        )));
    };
    let desired = desired_json_flip_entry(format, cmd);
    let merged = if let Some(Value::Object(existing_flip)) = servers_obj.get("flip") {
        let mut updated = existing_flip.clone();
        if let Value::Object(desired_obj) = desired {
            for (k, v) in desired_obj {
                updated.insert(k, v);
            }
        }
        Value::Object(updated)
    } else {
        desired
    };
    if servers_obj.get("flip") == Some(&merged) && !before.trim().is_empty() {
        return Ok(before.to_string());
    }
    servers_obj.insert("flip".to_string(), merged);
    let mut rendered = serde_json::to_string_pretty(&Value::Object(root))
        .map_err(|e| FlipError::Storage(format!("failed to format JSON config: {e}")))?;
    rendered.push('\n');
    Ok(rendered)
}

fn inspect_client_spec(spec: &ClientSpec, recommended_cmd: &str) -> McpClientInstallStatus {
    let client_detected = spec.config_path.exists() || spec.detect_paths.iter().any(|p| p.exists());
    let config_path_str = spec.config_path.display().to_string();

    let raw_res = read_regular_config_file(&spec.config_path);
    let raw_opt = match raw_res {
        Ok(opt) => opt,
        Err(e) => {
            return McpClientInstallStatus {
                client: spec.id.to_string(),
                display_name: spec.display_name.to_string(),
                config_path: config_path_str,
                config_exists: true,
                client_detected: true,
                status: McpClientInstallState::ParseError,
                current_command: None,
                recommended_command: recommended_cmd.to_string(),
                can_auto_apply: false,
                warning: Some(e.to_string()),
            };
        }
    };

    let Some(raw) = raw_opt else {
        return McpClientInstallStatus {
            client: spec.id.to_string(),
            display_name: spec.display_name.to_string(),
            config_path: config_path_str,
            config_exists: false,
            client_detected,
            status: if client_detected {
                McpClientInstallState::NotConfigured
            } else {
                McpClientInstallState::NotInstalled
            },
            current_command: None,
            recommended_command: recommended_cmd.to_string(),
            can_auto_apply: true,
            warning: None,
        };
    };

    if raw.trim().is_empty() {
        return McpClientInstallStatus {
            client: spec.id.to_string(),
            display_name: spec.display_name.to_string(),
            config_path: config_path_str,
            config_exists: true,
            client_detected: true,
            status: McpClientInstallState::NotConfigured,
            current_command: None,
            recommended_command: recommended_cmd.to_string(),
            can_auto_apply: true,
            warning: None,
        };
    }

    match spec.format {
        ClientConfigFormat::JsonMcpServers | ClientConfigFormat::JsonVsCodeServers => {
            let parsed: Value = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(e) => {
                    return McpClientInstallStatus {
                        client: spec.id.to_string(),
                        display_name: spec.display_name.to_string(),
                        config_path: config_path_str,
                        config_exists: true,
                        client_detected: true,
                        status: McpClientInstallState::ParseError,
                        current_command: None,
                        recommended_command: recommended_cmd.to_string(),
                        can_auto_apply: false,
                        warning: Some(format!("Invalid JSON: {e}")),
                    };
                }
            };
            let Some(root_obj) = parsed.as_object() else {
                return McpClientInstallStatus {
                    client: spec.id.to_string(),
                    display_name: spec.display_name.to_string(),
                    config_path: config_path_str,
                    config_exists: true,
                    client_detected: true,
                    status: McpClientInstallState::ParseError,
                    current_command: None,
                    recommended_command: recommended_cmd.to_string(),
                    can_auto_apply: false,
                    warning: Some("Config root must be a JSON object".into()),
                };
            };
            let container_key = json_container_key(spec.format);
            let Some(container_val) = root_obj.get(container_key) else {
                return McpClientInstallStatus {
                    client: spec.id.to_string(),
                    display_name: spec.display_name.to_string(),
                    config_path: config_path_str,
                    config_exists: true,
                    client_detected: true,
                    status: McpClientInstallState::NotConfigured,
                    current_command: None,
                    recommended_command: recommended_cmd.to_string(),
                    can_auto_apply: true,
                    warning: None,
                };
            };
            let Some(servers_obj) = container_val.as_object() else {
                return McpClientInstallStatus {
                    client: spec.id.to_string(),
                    display_name: spec.display_name.to_string(),
                    config_path: config_path_str,
                    config_exists: true,
                    client_detected: true,
                    status: McpClientInstallState::ParseError,
                    current_command: None,
                    recommended_command: recommended_cmd.to_string(),
                    can_auto_apply: false,
                    warning: Some(format!("Field '{container_key}' must be a JSON object")),
                };
            };
            let Some(flip_val) = servers_obj.get("flip") else {
                return McpClientInstallStatus {
                    client: spec.id.to_string(),
                    display_name: spec.display_name.to_string(),
                    config_path: config_path_str,
                    config_exists: true,
                    client_detected: true,
                    status: McpClientInstallState::NotConfigured,
                    current_command: None,
                    recommended_command: recommended_cmd.to_string(),
                    can_auto_apply: true,
                    warning: None,
                };
            };
            let current_cmd = flip_val
                .get("command")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let current_args: Option<Vec<String>> =
                flip_val.get("args").and_then(|v| v.as_array()).map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                });
            let type_ok = spec.format != ClientConfigFormat::JsonVsCodeServers
                || flip_val.get("type").and_then(|v| v.as_str()) == Some("stdio");
            let args_ok = current_args.as_deref().is_some_and(|a| {
                a.len() == MCP_STDIO_ARGS.len() && a.iter().zip(MCP_STDIO_ARGS).all(|(x, y)| x == y)
            });
            let cmd_ok = current_cmd.as_deref() == Some(recommended_cmd);
            let (status, warning) = if cmd_ok && args_ok && type_ok {
                (McpClientInstallState::Configured, None)
            } else {
                (
                    McpClientInstallState::Outdated,
                    Some(format!(
                        "Existing 'flip' entry differs from recommended command/args ({recommended_cmd} mcp serve --stdio)"
                    )),
                )
            };
            McpClientInstallStatus {
                client: spec.id.to_string(),
                display_name: spec.display_name.to_string(),
                config_path: config_path_str,
                config_exists: true,
                client_detected: true,
                status,
                current_command: current_cmd,
                recommended_command: recommended_cmd.to_string(),
                can_auto_apply: true,
                warning,
            }
        }
        ClientConfigFormat::TomlCodex => {
            let lines: Vec<&str> = raw.lines().collect();
            let sections = match scan_toml_sections(&lines) {
                Ok(s) => s,
                Err(e) => {
                    return McpClientInstallStatus {
                        client: spec.id.to_string(),
                        display_name: spec.display_name.to_string(),
                        config_path: config_path_str,
                        config_exists: true,
                        client_detected: true,
                        status: McpClientInstallState::ParseError,
                        current_command: None,
                        recommended_command: recommended_cmd.to_string(),
                        can_auto_apply: false,
                        warning: Some(e.to_string()),
                    };
                }
            };
            if let Some(conflict_msg) = has_conflicting_flip_definition(&lines, &sections) {
                return McpClientInstallStatus {
                    client: spec.id.to_string(),
                    display_name: spec.display_name.to_string(),
                    config_path: config_path_str,
                    config_exists: true,
                    client_detected: true,
                    status: McpClientInstallState::ParseError,
                    current_command: None,
                    recommended_command: recommended_cmd.to_string(),
                    can_auto_apply: false,
                    warning: Some(conflict_msg.into()),
                };
            }
            let flip_sections: Vec<&TomlSectionSpan> = sections
                .iter()
                .filter(|s| !s.is_array_of_tables && is_codex_flip_header(&s.header))
                .collect();
            if flip_sections.len() > 1 {
                return McpClientInstallStatus {
                    client: spec.id.to_string(),
                    display_name: spec.display_name.to_string(),
                    config_path: config_path_str,
                    config_exists: true,
                    client_detected: true,
                    status: McpClientInstallState::ParseError,
                    current_command: None,
                    recommended_command: recommended_cmd.to_string(),
                    can_auto_apply: false,
                    warning: Some(
                        "Multiple [mcp_servers.flip] sections found in config.toml".into(),
                    ),
                };
            }
            let Some(sec) = flip_sections.first() else {
                return McpClientInstallStatus {
                    client: spec.id.to_string(),
                    display_name: spec.display_name.to_string(),
                    config_path: config_path_str,
                    config_exists: true,
                    client_detected: true,
                    status: McpClientInstallState::NotConfigured,
                    current_command: None,
                    recommended_command: recommended_cmd.to_string(),
                    can_auto_apply: true,
                    warning: None,
                };
            };
            let (current_cmd, current_args) = parse_codex_flip_section(&lines, sec);
            let args_ok = current_args.as_deref().is_some_and(|a| {
                a.len() == MCP_STDIO_ARGS.len() && a.iter().zip(MCP_STDIO_ARGS).all(|(x, y)| x == y)
            });
            let cmd_ok = current_cmd.as_deref() == Some(recommended_cmd);
            let (status, warning) = if cmd_ok && args_ok {
                (McpClientInstallState::Configured, None)
            } else {
                (
                    McpClientInstallState::Outdated,
                    Some(format!(
                        "Existing [mcp_servers.flip] differs from recommended command/args ({recommended_cmd} mcp serve --stdio)"
                    )),
                )
            };
            McpClientInstallStatus {
                client: spec.id.to_string(),
                display_name: spec.display_name.to_string(),
                config_path: config_path_str,
                config_exists: true,
                client_detected: true,
                status,
                current_command: current_cmd,
                recommended_command: recommended_cmd.to_string(),
                can_auto_apply: true,
                warning,
            }
        }
    }
}

/// Produce a readable unified diff between `before` and `after` using LCS on lines.
fn build_unified_diff(before: &str, after: &str, path_label: &str) -> String {
    if before == after {
        return String::new();
    }
    let a: Vec<&str> = before.lines().collect();
    let b: Vec<&str> = after.lines().collect();

    // Guard quadratic DP size for huge config files: fall back to full replace block if > 600 lines
    let mut ops: Vec<(char, &str)> = Vec::new();
    if a.len() * b.len() <= 360_000 {
        let n = a.len();
        let m = b.len();
        let mut dp = vec![vec![0u32; m + 1]; n + 1];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                dp[i][j] = if a[i] == b[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < n && j < m {
            if a[i] == b[j] {
                ops.push((' ', a[i]));
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                ops.push(('-', a[i]));
                i += 1;
            } else {
                ops.push(('+', b[j]));
                j += 1;
            }
        }
        while i < n {
            ops.push(('-', a[i]));
            i += 1;
        }
        while j < m {
            ops.push(('+', b[j]));
            j += 1;
        }
    } else {
        for line in &a {
            ops.push(('-', line));
        }
        for line in &b {
            ops.push(('+', line));
        }
    }

    let mut out = format!("--- a/{path_label}\n+++ b/{path_label}\n");
    // Emit changed lines with 3 lines of surrounding context
    const CTX: usize = 3;
    let changed_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, (k, _))| if *k != ' ' { Some(idx) } else { None })
        .collect();
    if changed_indices.is_empty() {
        return String::new();
    }
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in changed_indices {
        let start = idx.saturating_sub(CTX);
        let end = (idx + CTX + 1).min(ops.len());
        if let Some(last) = ranges.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            ranges.push((start, end));
        }
    }
    for (start, end) in ranges {
        out.push_str("@@\n");
        for (kind, text) in &ops[start..end] {
            out.push(*kind);
            out.push_str(text);
            out.push('\n');
        }
    }
    out
}

fn preview_client_config_with_roots(
    client: &str,
    remove: bool,
    home_dir: &Path,
    config_dir: &Path,
    recommended_cmd: &str,
) -> FlipResult<McpClientConfigPreview> {
    let spec = resolve_client_spec_with_roots(client, home_dir, config_dir)?;
    let before_opt = read_regular_config_file(&spec.config_path)?;
    let file_existed = before_opt.is_some();
    let before = before_opt.unwrap_or_default();

    let after = match spec.format {
        ClientConfigFormat::JsonMcpServers | ClientConfigFormat::JsonVsCodeServers => {
            compute_json_config_update(&before, spec.format, recommended_cmd, remove)?
        }
        ClientConfigFormat::TomlCodex => {
            compute_codex_toml_update(&before, recommended_cmd, remove)?
        }
    };

    let changed = before != after;
    let current_status = inspect_client_spec(&spec, recommended_cmd);
    let action = if !changed {
        "noop"
    } else if remove {
        "remove"
    } else if current_status.status == McpClientInstallState::Outdated {
        "update"
    } else {
        "install"
    };

    let path_str = spec.config_path.display().to_string();
    let unified_diff = build_unified_diff(&before, &after, &path_str);

    Ok(McpClientConfigPreview {
        client: spec.id.to_string(),
        display_name: spec.display_name.to_string(),
        config_path: path_str,
        action: action.to_string(),
        changed,
        file_existed,
        before_content: before,
        after_content: after,
        unified_diff,
        recommended_command: recommended_cmd.to_string(),
    })
}

fn create_timestamped_backup(target_path: &Path, original_bytes: &[u8]) -> FlipResult<PathBuf> {
    let parent = target_path.parent().ok_or_else(|| {
        FlipError::Storage(format!(
            "cannot determine parent directory for '{}'",
            target_path.display()
        ))
    })?;
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("mcp-config");
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);

    for attempt in 0u32..16 {
        let bak_name = if attempt == 0 {
            format!("{file_name}.flip-bak.{ts_ms}")
        } else {
            format!("{file_name}.flip-bak.{ts_ms}.{attempt}")
        };
        let bak_path = parent.join(bak_name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&bak_path)
        {
            Ok(mut f) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
                }
                f.write_all(original_bytes).map_err(|e| {
                    FlipError::Storage(format!(
                        "failed to write backup '{}': {e}",
                        bak_path.display()
                    ))
                })?;
                let _ = f.sync_all();
                return Ok(bak_path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(FlipError::Storage(format!(
                    "failed to create backup '{}': {e}",
                    bak_path.display()
                )));
            }
        }
    }
    Err(FlipError::Storage(
        "failed to allocate unique backup filename after 16 attempts".into(),
    ))
}

fn write_atomic_config_preserving_mode(
    target_path: &Path,
    content: &[u8],
    existing_perms: Option<fs::Permissions>,
) -> FlipResult<()> {
    let parent = target_path.parent().ok_or_else(|| {
        FlipError::Storage(format!(
            "cannot determine parent directory for '{}'",
            target_path.display()
        ))
    })?;
    fs::create_dir_all(parent).map_err(|e| {
        FlipError::Storage(format!(
            "failed to create config directory '{}': {e}",
            parent.display()
        ))
    })?;

    // Re-check symlink right before rename to narrow TOCTOU
    if let Ok(meta) = fs::symlink_metadata(target_path)
        && meta.file_type().is_symlink()
    {
        return Err(FlipError::Constraint(format!(
            "refusing to overwrite symlinked config file '{}'",
            target_path.display()
        )));
    }

    let tmp_path = parent.join(format!(".flip-mcp-cfg-{}.tmp", new_uuid_v7()));
    let write_res = (|| -> FlipResult<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| FlipError::Storage(format!("failed to open temp config file: {e}")))?;
        if let Some(perms) = existing_perms {
            let _ = f.set_permissions(perms);
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
            }
        }
        f.write_all(content)
            .map_err(|e| FlipError::Storage(format!("failed to write temp config file: {e}")))?;
        f.sync_all()
            .map_err(|e| FlipError::Storage(format!("failed to sync temp config file: {e}")))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(FlipError::Storage(format!(
            "failed to atomically replace '{}': {e}",
            target_path.display()
        )));
    }
    Ok(())
}

fn apply_client_config_with_roots(
    client: &str,
    remove: bool,
    home_dir: &Path,
    config_dir: &Path,
    recommended_cmd: &str,
) -> FlipResult<McpClientConfigApplyResult> {
    let spec = resolve_client_spec_with_roots(client, home_dir, config_dir)?;
    let preview =
        preview_client_config_with_roots(client, remove, home_dir, config_dir, recommended_cmd)?;

    if !preview.changed {
        let status = inspect_client_spec(&spec, recommended_cmd);
        return Ok(McpClientConfigApplyResult {
            client: spec.id.to_string(),
            config_path: preview.config_path,
            action: preview.action,
            applied: false,
            changed: false,
            backup_path: None,
            status,
        });
    }

    let existing_perms = fs::symlink_metadata(&spec.config_path)
        .ok()
        .map(|m| m.permissions());

    let backup_path = if preview.file_existed {
        let bak = create_timestamped_backup(&spec.config_path, preview.before_content.as_bytes())?;
        Some(bak.display().to_string())
    } else {
        None
    };

    write_atomic_config_preserving_mode(
        &spec.config_path,
        preview.after_content.as_bytes(),
        existing_perms,
    )?;

    let status = inspect_client_spec(&spec, recommended_cmd);
    Ok(McpClientConfigApplyResult {
        client: spec.id.to_string(),
        config_path: preview.config_path,
        action: preview.action,
        applied: true,
        changed: true,
        backup_path,
        status,
    })
}

/// Inspect all supported MCP clients on the local machine and report install/configuration status.
pub fn inspect_client_configs() -> FlipResult<Vec<McpClientInstallStatus>> {
    let (home, cfg) = default_roots()?;
    let cmd = resolve_mcp_stdio_command(false)?;
    let mut out = Vec::with_capacity(SUPPORTED_MCP_CLIENTS.len());
    for client in SUPPORTED_MCP_CLIENTS {
        let spec = resolve_client_spec_with_roots(client, &home, &cfg)?;
        out.push(inspect_client_spec(&spec, &cmd));
    }
    Ok(out)
}

/// Preview exact before/after changes and unified diff for installing, updating, or removing Flip's MCP entry.
pub fn preview_client_config_apply(
    client: &str,
    remove: bool,
) -> FlipResult<McpClientConfigPreview> {
    let (home, cfg) = default_roots()?;
    let cmd = resolve_mcp_stdio_command(false)?;
    preview_client_config_with_roots(client, remove, &home, &cfg, &cmd)
}

/// Atomically install, update, or remove Flip's MCP entry with timestamped `.flip-bak.*` backup.
pub fn apply_client_config(client: &str, remove: bool) -> FlipResult<McpClientConfigApplyResult> {
    let (home, cfg) = default_roots()?;
    let cmd = resolve_mcp_stdio_command(false)?;
    apply_client_config_with_roots(client, remove, &home, &cfg, &cmd)
}

fn check_command_executable(resolved_cmd: &str) -> (bool, String) {
    let path = if resolved_cmd == "flip" {
        let Some(path_var) = std::env::var_os("PATH") else {
            return (
                false,
                "PATH is not set; install `flip` CLI in Settings -> General -> CLI".into(),
            );
        };
        let candidates: &[&str] = if cfg!(windows) {
            &["flip.exe", "flip"]
        } else {
            &["flip"]
        };
        let found = std::env::split_paths(&path_var)
            .flat_map(|d| candidates.iter().map(move |name| d.join(name)))
            .find(|p| p.is_file());
        match found {
            Some(p) => p,
            None => {
                return (
                    false,
                    "`flip` was not found in PATH; install the CLI symlink in Settings -> General"
                        .into(),
                );
            }
        }
    } else {
        PathBuf::from(resolved_cmd)
    };

    match fs::metadata(&path) {
        Ok(meta) if meta.is_file() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode();
                if (mode & 0o111) == 0 {
                    return (
                        false,
                        format!("binary '{}' exists but is not executable", path.display()),
                    );
                }
            }
            (true, format!("Executable found at {}", path.display()))
        }
        Ok(_) => (
            false,
            format!(
                "resolved command '{}' is not a regular file",
                path.display()
            ),
        ),
        Err(e) => (
            false,
            format!("resolved command '{}' is missing: {e}", path.display()),
        ),
    }
}

/// Run a live MCP handshake self-test verifying server state, `control.json`, authenticated loopback
/// `/v1/health` probe, and resolved CLI executable readiness.
pub async fn run_mcp_handshake_test(
    data_dir: &Path,
    server_enabled: bool,
    runtime_status: &McpServerRuntimeStatus,
) -> McpHandshakeReport {
    let started = Instant::now();
    let resolved_command = resolve_mcp_stdio_command(false).unwrap_or_else(|_| "flip".to_string());
    let (command_executable, cmd_detail) = check_command_executable(&resolved_command);

    let mut checks = Vec::with_capacity(4);

    checks.push(McpHandshakeCheckItem {
        id: "server_enabled".into(),
        label: "MCP Server Setting".into(),
        ok: server_enabled,
        detail: if server_enabled {
            "MCP Server is enabled in Settings -> MCP.".into()
        } else {
            "MCP Server is disabled (OFF by default). Toggle 'Enable Flip MCP Server' on first."
                .into()
        },
    });

    let ctrl_check = ControlFile::read_from(data_dir);
    let ctrl_ok = runtime_status.running && ctrl_check.is_ok();
    checks.push(McpHandshakeCheckItem {
        id: "control_file".into(),
        label: "Control Runtime & control.json".into(),
        ok: ctrl_ok,
        detail: match (&ctrl_check, runtime_status.running) {
            (Ok(c), true) => format!(
                "Listening on 127.0.0.1:{} (pid {}, control.json valid).",
                c.port, c.pid
            ),
            (Ok(_), false) => {
                "control.json exists on disk, but MCP runtime is stopped (stale file).".into()
            }
            (Err(e), true) => format!("Runtime reports running, but control.json unreadable: {e}"),
            (Err(_), false) => "MCP control server is not running.".into(),
        },
    });

    let mut server_version = None;
    let mut server_pid = None;
    let mut control_port = runtime_status.port;
    let handshake_ok = if runtime_status.running {
        match probe_running_control(data_dir).await {
            Ok((ctrl, health)) => {
                control_port = Some(ctrl.port);
                server_version = Some(health.version.clone());
                server_pid = Some(health.pid);
                checks.push(McpHandshakeCheckItem {
                    id: "loopback_handshake".into(),
                    label: "Loopback Bearer Handshake (/v1/health)".into(),
                    ok: true,
                    detail: format!(
                        "Authenticated handshake succeeded (Flip v{}, pid {}, 127.0.0.1:{}).",
                        health.version, health.pid, ctrl.port
                    ),
                });
                true
            }
            Err(e) => {
                checks.push(McpHandshakeCheckItem {
                    id: "loopback_handshake".into(),
                    label: "Loopback Bearer Handshake (/v1/health)".into(),
                    ok: false,
                    detail: format!("Loopback health probe failed: {e}"),
                });
                false
            }
        }
    } else {
        checks.push(McpHandshakeCheckItem {
            id: "loopback_handshake".into(),
            label: "Loopback Bearer Handshake (/v1/health)".into(),
            ok: false,
            detail: "Skipped: enable and start MCP Server to test loopback handshake.".into(),
        });
        false
    };

    checks.push(McpHandshakeCheckItem {
        id: "cli_executable".into(),
        label: "Resolved `flip` Command".into(),
        ok: command_executable,
        detail: cmd_detail,
    });

    let latency_ms = started.elapsed().as_millis() as u64;
    let ok = server_enabled && ctrl_ok && handshake_ok && command_executable;
    let summary = if ok {
        format!(
            "All MCP checks passed in {latency_ms}ms — external clients can connect via `{resolved_command} mcp serve --stdio`."
        )
    } else if !server_enabled {
        "MCP Server is currently OFF. Turn it on to allow external AI clients to connect.".into()
    } else if !handshake_ok {
        "MCP loopback handshake failed. Check control server status and retry.".into()
    } else {
        "MCP server is healthy, but the resolved `flip` CLI binary needs attention.".into()
    };

    McpHandshakeReport {
        ok,
        server_enabled,
        server_running: runtime_status.running,
        control_port,
        control_path: runtime_status.control_path.clone(),
        server_version,
        server_pid,
        resolved_command,
        command_executable,
        latency_ms,
        checks,
        summary,
    }
}

/// Generate zero-secret MCP client configuration snippet for Claude Desktop, Cursor, Codex, or VS Code (§6.16A).
pub fn generate_client_config_snippet(client: &str) -> FlipResult<McpClientConfigSnippet> {
    generate_client_config(client, false)
}

pub(crate) fn generate_client_config(
    client: &str,
    standalone: bool,
) -> FlipResult<McpClientConfigSnippet> {
    let cmd = resolve_mcp_stdio_command(standalone)?;
    let mut args = vec!["mcp", "serve", "--stdio"];
    let (server, notes) = if standalone {
        args.push("--standalone");
        (
            "flip_offline",
            vec![
                "Offline stdio analysis accepts only the output you supply. No desktop or host access.".into(),
                "Review sensitive text locally with flip inspect before sharing it with an AI client.".into(),
            ],
        )
    } else {
        (
            "flip",
            vec![
                "Ensure MCP Server is enabled in flip Settings -> MCP (OFF by default).".into(),
                "No secrets or tokens are embedded in this stdio config snippet.".into(),
                "First connection triggers an interactive client authorization card in flip."
                    .into(),
            ],
        )
    };
    let (client, target) = match client.trim().to_ascii_lowercase().as_str() {
        "claude" | "claude-desktop" => (
            "claude",
            if cfg!(windows) {
                r"%APPDATA%\Claude\claude_desktop_config.json"
            } else {
                "~/Library/Application Support/Claude/claude_desktop_config.json"
            },
        ),
        "cursor" => ("cursor", "~/.cursor/mcp.json"),
        "codex" => ("codex", "~/.codex/config.toml"),
        "vscode" | "vs-code" => ("vscode", ".vscode/mcp.json"),
        "antigravity" | "agy" => ("antigravity", "~/.gemini/config/mcp_config.json"),
        other => {
            return Err(FlipError::InvalidArgument(format!(
                "unsupported MCP client '{other}'; expected one of: claude, cursor, codex, vscode, antigravity"
            )));
        }
    };
    let snippet = match client {
        "codex" => format!(
            "[mcp_servers.{server}]\ncommand = {}\nargs = {args:?}\n",
            toml_basic_string(&cmd)
        ),
        "vscode" => serde_json::to_string_pretty(&serde_json::json!({
            "servers": {(server): {"type": "stdio", "command": cmd, "args": args}}
        }))
        .unwrap_or_default(),
        _ => serde_json::to_string_pretty(&serde_json::json!({
            "mcpServers": {(server): {"command": cmd, "args": args}}
        }))
        .unwrap_or_default(),
    };
    Ok(McpClientConfigSnippet {
        client: client.into(),
        target_file_hint: target.into(),
        command_resolved: cmd,
        snippet,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("flip-mcp-cfg-{label}-{}", new_uuid_v7()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn json_install_preserves_other_servers_creates_backup_and_removes_cleanly() {
        let root = make_temp_dir("json-preserve");
        let home = root.join("home");
        let cfg = root.join("cfg");
        fs::create_dir_all(home.join(".cursor")).unwrap();

        let cursor_file = home.join(".cursor/mcp.json");
        let original = serde_json::to_string_pretty(&serde_json::json!({
            "theme": "dark",
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-github"]
                }
            }
        }))
        .unwrap();
        fs::write(&cursor_file, &original).unwrap();

        // Inspect before install
        let spec = resolve_client_spec_with_roots("cursor", &home, &cfg).unwrap();
        let st_before = inspect_client_spec(&spec, "/usr/local/bin/flip");
        assert_eq!(st_before.status, McpClientInstallState::NotConfigured);
        assert!(st_before.client_detected);

        // Preview install
        let prev =
            preview_client_config_with_roots("cursor", false, &home, &cfg, "/usr/local/bin/flip")
                .unwrap();
        assert!(prev.changed);
        assert_eq!(prev.action, "install");
        assert!(prev.unified_diff.contains("+\"flip\"") || prev.unified_diff.contains("\"flip\""));

        // Apply install
        let applied =
            apply_client_config_with_roots("cursor", false, &home, &cfg, "/usr/local/bin/flip")
                .unwrap();
        assert!(applied.applied);
        assert!(applied.changed);
        assert_eq!(applied.status.status, McpClientInstallState::Configured);
        let bak_path = applied.backup_path.expect("backup must be created");
        assert_eq!(fs::read_to_string(&bak_path).unwrap(), original);

        // Verify sibling server and top-level key preserved
        let parsed: Value =
            serde_json::from_str(&fs::read_to_string(&cursor_file).unwrap()).unwrap();
        assert_eq!(parsed["theme"], "dark");
        assert_eq!(parsed["mcpServers"]["github"]["command"], "npx");
        assert_eq!(
            parsed["mcpServers"]["flip"]["command"],
            "/usr/local/bin/flip"
        );

        // Re-applying is a safe no-op
        let noop =
            apply_client_config_with_roots("cursor", false, &home, &cfg, "/usr/local/bin/flip")
                .unwrap();
        assert!(!noop.applied);
        assert!(!noop.changed);
        assert!(noop.backup_path.is_none());

        // Changing recommended command flags Outdated and updates cleanly
        let st_outdated = inspect_client_spec(&spec, "flip");
        assert_eq!(st_outdated.status, McpClientInstallState::Outdated);
        let updated = apply_client_config_with_roots("cursor", false, &home, &cfg, "flip").unwrap();
        assert_eq!(updated.action, "update");
        assert_eq!(updated.status.status, McpClientInstallState::Configured);

        // Remove only removes flip and keeps github
        let removed = apply_client_config_with_roots("cursor", true, &home, &cfg, "flip").unwrap();
        assert!(removed.applied);
        assert_eq!(removed.action, "remove");
        assert_eq!(removed.status.status, McpClientInstallState::NotConfigured);
        let after_rm: Value =
            serde_json::from_str(&fs::read_to_string(&cursor_file).unwrap()).unwrap();
        assert!(after_rm["mcpServers"].get("flip").is_none());
        assert_eq!(after_rm["mcpServers"]["github"]["command"], "npx");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn json_invalid_file_refuses_to_overwrite() {
        let root = make_temp_dir("json-invalid");
        let home = root.join("home");
        let cfg = root.join("cfg");
        fs::create_dir_all(cfg.join("Claude")).unwrap();
        let path = cfg.join("Claude/claude_desktop_config.json");
        fs::write(&path, "{ invalid json :::").unwrap();

        let spec = resolve_client_spec_with_roots("claude", &home, &cfg).unwrap();
        let st = inspect_client_spec(&spec, "flip");
        assert_eq!(st.status, McpClientInstallState::ParseError);
        assert!(!st.can_auto_apply);

        let err = apply_client_config_with_roots("claude", false, &home, &cfg, "flip").unwrap_err();
        assert!(err.to_string().contains("invalid"));
        // File untouched
        assert_eq!(fs::read_to_string(&path).unwrap(), "{ invalid json :::");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn vscode_uses_servers_stdio_format() {
        let root = make_temp_dir("vscode");
        let home = root.join("home");
        let cfg = root.join("cfg");

        let res = apply_client_config_with_roots("vscode", false, &home, &cfg, "flip").unwrap();
        assert!(res.applied);
        assert_eq!(res.status.status, McpClientInstallState::Configured);
        let written: Value =
            serde_json::from_str(&fs::read_to_string(&res.config_path).unwrap()).unwrap();
        assert_eq!(written["servers"]["flip"]["type"], "stdio");
        assert_eq!(written["servers"]["flip"]["command"], "flip");
        assert_eq!(
            written["servers"]["flip"]["args"],
            serde_json::json!(["mcp", "serve", "--stdio"])
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn codex_toml_preserves_other_tables_comments_and_custom_keys() {
        let root = make_temp_dir("codex-toml");
        let home = root.join("home");
        let cfg = root.join("cfg");
        fs::create_dir_all(home.join(".codex")).unwrap();
        let path = home.join(".codex/config.toml");
        let initial = r#"# Top comment
model = "gpt-5"

[mcp_servers.other]
command = "node"
args = ["server.js"]

# Multiline string containing fake header must NOT be touched
prompt = """
[mcp_servers.flip]
command = "fake"
"""
"#;
        fs::write(&path, initial).unwrap();

        let spec = resolve_client_spec_with_roots("codex", &home, &cfg).unwrap();
        let st0 = inspect_client_spec(&spec, "flip");
        assert_eq!(st0.status, McpClientInstallState::NotConfigured);

        let res = apply_client_config_with_roots("codex", false, &home, &cfg, "flip").unwrap();
        assert!(res.applied);
        assert_eq!(res.status.status, McpClientInstallState::Configured);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("# Top comment"));
        assert!(text.contains("[mcp_servers.other]"));
        assert!(text.contains("command = \"fake\""));

        // Add a custom key inside [mcp_servers.flip] and update command: custom key must survive
        let with_custom = format!("{text}startup_timeout_sec = 20\n");
        fs::write(&path, &with_custom).unwrap();
        let upd =
            apply_client_config_with_roots("codex", false, &home, &cfg, "/opt/flip/flip").unwrap();
        assert!(upd.applied);
        assert_eq!(upd.action, "update");
        assert_eq!(upd.status.status, McpClientInstallState::Configured);
        let updated_text = fs::read_to_string(&path).unwrap();
        assert!(updated_text.contains("startup_timeout_sec = 20"));
        assert!(updated_text.contains("command = \"/opt/flip/flip\""));

        // Remove must strip [mcp_servers.flip] while keeping [mcp_servers.other] and prompt
        let rm =
            apply_client_config_with_roots("codex", true, &home, &cfg, "/opt/flip/flip").unwrap();
        assert!(rm.applied);
        assert_eq!(rm.status.status, McpClientInstallState::NotConfigured);
        let after_rm = fs::read_to_string(&path).unwrap();
        assert!(after_rm.contains("[mcp_servers.other]"));
        assert!(after_rm.contains("command = \"fake\""));
        assert!(!after_rm.contains("startup_timeout_sec = 20"));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_config_file_is_rejected() {
        use std::os::unix::fs::symlink;

        let root = make_temp_dir("symlink");
        let home = root.join("home");
        let cfg = root.join("cfg");
        fs::create_dir_all(home.join(".cursor")).unwrap();
        let real = root.join("secret.json");
        fs::write(&real, "{}").unwrap();
        symlink(&real, home.join(".cursor/mcp.json")).unwrap();

        let spec = resolve_client_spec_with_roots("cursor", &home, &cfg).unwrap();
        let st = inspect_client_spec(&spec, "flip");
        assert_eq!(st.status, McpClientInstallState::ParseError);
        assert!(!st.can_auto_apply);
        assert!(
            apply_client_config_with_roots("cursor", false, &home, &cfg, "flip").is_err(),
            "symlink write must be rejected"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn codex_toml_handles_array_of_tables_and_multiline_nested_arrays() {
        let root = make_temp_dir("codex-aot-nested");
        let home = root.join("home");
        let cfg = root.join("cfg");
        fs::create_dir_all(home.join(".codex")).unwrap();
        let path = home.join(".codex/config.toml");
        let initial = r#"matrix = [
  [1, 2],
  [3, 4],
]

[mcp_servers.flip]
command = "/old/flip"
args = ["mcp", "serve", "--stdio"]

[[rules]]
command = "keep-this-rule"
allow = true
"#;
        fs::write(&path, initial).unwrap();

        // Update must only touch [mcp_servers.flip] and leave [[rules]] untouched
        let upd = apply_client_config_with_roots("codex", false, &home, &cfg, "/new/flip").unwrap();
        assert!(upd.applied);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("command = \"/new/flip\""));
        assert!(text.contains("[[rules]]"));
        assert!(text.contains("command = \"keep-this-rule\""));

        // Remove must delete ONLY [mcp_servers.flip] and preserve [[rules]]
        let rm = apply_client_config_with_roots("codex", true, &home, &cfg, "/new/flip").unwrap();
        assert!(rm.applied);
        let after_rm = fs::read_to_string(&path).unwrap();
        assert!(!after_rm.contains("[mcp_servers.flip]"));
        assert!(after_rm.contains("[[rules]]"));
        assert!(after_rm.contains("command = \"keep-this-rule\""));
        assert!(after_rm.contains("[1, 2]"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn codex_toml_rejects_top_level_dotted_and_inline_subkey_conflicts() {
        let root = make_temp_dir("codex-conflict");
        let home = root.join("home");
        let cfg = root.join("cfg");
        fs::create_dir_all(home.join(".codex")).unwrap();
        let path = home.join(".codex/config.toml");

        // Top-level dotted key collision
        fs::write(&path, "mcp_servers.flip.command = \"flip\"\n").unwrap();
        let spec = resolve_client_spec_with_roots("codex", &home, &cfg).unwrap();
        let st1 = inspect_client_spec(&spec, "flip");
        assert_eq!(st1.status, McpClientInstallState::ParseError);
        assert!(!st1.can_auto_apply);
        assert!(apply_client_config_with_roots("codex", false, &home, &cfg, "flip").is_err());

        // Dotted subkey under [mcp_servers]
        fs::write(&path, "[mcp_servers]\nflip.command = \"flip\"\n").unwrap();
        let st2 = inspect_client_spec(&spec, "flip");
        assert_eq!(st2.status, McpClientInstallState::ParseError);
        assert!(!st2.can_auto_apply);
        assert!(apply_client_config_with_roots("codex", false, &home, &cfg, "flip").is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn json_update_preserves_custom_flip_fields() {
        let root = make_temp_dir("json-custom-fields");
        let home = root.join("home");
        let cfg = root.join("cfg");
        fs::create_dir_all(home.join(".cursor")).unwrap();
        let path = home.join(".cursor/mcp.json");
        fs::write(
            &path,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "flip": {
                        "command": "/old/flip",
                        "args": ["mcp", "serve", "--stdio"],
                        "env": { "FLIP_TRACE": "1" }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let res = apply_client_config_with_roots("cursor", false, &home, &cfg, "flip").unwrap();
        assert!(res.applied);
        assert_eq!(res.status.status, McpClientInstallState::Configured);
        let written: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(written["mcpServers"]["flip"]["command"], "flip");
        assert_eq!(written["mcpServers"]["flip"]["env"]["FLIP_TRACE"], "1");

        // Second apply must remain a no-op even with custom env present
        let noop = apply_client_config_with_roots("cursor", false, &home, &cfg, "flip").unwrap();
        assert!(!noop.changed);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn handshake_future_is_send_for_tauri_async_command() {
        fn assert_send<F: std::future::Future + Send>(_: F) {}
        let data_dir = PathBuf::from("/tmp");
        let status = McpServerRuntimeStatus {
            enabled: false,
            running: false,
            port: None,
            control_path: "/tmp/control.json".into(),
            active_clients: 0,
            token: None,
        };
        assert_send(run_mcp_handshake_test(&data_dir, false, &status));
    }
}
