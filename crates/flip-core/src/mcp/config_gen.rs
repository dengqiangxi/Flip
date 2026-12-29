use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpClientConfigSnippet {
    pub client: String,
    pub target_file_hint: String,
    pub command_resolved: String,
    pub snippet: String,
    pub notes: Vec<String>,
}

/// Resolve whether `flip` is available in `$PATH`, falling back to the current binary's absolute path (§7.8).
pub fn resolve_flip_command() -> String {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("flip");
            if candidate.is_file() {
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

/// Generate zero-secret MCP client configuration snippet for Claude Desktop, Cursor, Codex, or VS Code (§6.16A).
pub fn generate_client_config_snippet(client: &str) -> FlipResult<McpClientConfigSnippet> {
    generate_client_config(client, false)
}

pub(crate) fn generate_client_config(
    client: &str,
    standalone: bool,
) -> FlipResult<McpClientConfigSnippet> {
    let cmd = if standalone || cfg!(windows) {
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
        exe.display().to_string()
    } else {
        resolve_flip_command()
    };
    let mut args = vec!["mcp", "serve", "--stdio"];
    let (server, notes) = if standalone {
        args.push("--standalone");
        ("flip_offline", vec![
            "Offline stdio analysis accepts only the output you supply. No desktop or host access.".into(),
            "Review sensitive text locally with flip inspect before sharing it with an AI client.".into(),
        ])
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
        "codex" => format!("[mcp_servers.{server}]\ncommand = {cmd:?}\nargs = {args:?}\n"),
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
