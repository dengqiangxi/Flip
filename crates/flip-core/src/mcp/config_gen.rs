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
    let cmd = resolve_flip_command();
    let norm = client.trim().to_ascii_lowercase();
    let notes = vec![
        "Ensure MCP Server is enabled in flip Settings -> MCP (OFF by default).".into(),
        "No secrets or tokens are embedded in this stdio config snippet.".into(),
        "First connection triggers an interactive client authorization card in flip.".into(),
    ];

    match norm.as_str() {
        "claude" | "claude-desktop" => {
            let val = serde_json::json!({
                "mcpServers": {
                    "flip": {
                        "command": cmd,
                        "args": ["mcp", "serve", "--stdio"]
                    }
                }
            });
            Ok(McpClientConfigSnippet {
                client: "claude".into(),
                target_file_hint: "~/Library/Application Support/Claude/claude_desktop_config.json"
                    .into(),
                command_resolved: cmd,
                snippet: serde_json::to_string_pretty(&val).unwrap_or_default(),
                notes,
            })
        }
        "cursor" => {
            let val = serde_json::json!({
                "mcpServers": {
                    "flip": {
                        "command": cmd,
                        "args": ["mcp", "serve", "--stdio"]
                    }
                }
            });
            Ok(McpClientConfigSnippet {
                client: "cursor".into(),
                target_file_hint: "~/.cursor/mcp.json".into(),
                command_resolved: cmd,
                snippet: serde_json::to_string_pretty(&val).unwrap_or_default(),
                notes,
            })
        }
        "codex" => {
            let snippet = format!(
                "[mcp_servers.flip]\ncommand = {:?}\nargs = [\"mcp\", \"serve\", \"--stdio\"]\n",
                cmd
            );
            Ok(McpClientConfigSnippet {
                client: "codex".into(),
                target_file_hint: "~/.codex/config.toml".into(),
                command_resolved: cmd,
                snippet,
                notes,
            })
        }
        "vscode" | "vs-code" => {
            let val = serde_json::json!({
                "servers": {
                    "flip": {
                        "type": "stdio",
                        "command": cmd,
                        "args": ["mcp", "serve", "--stdio"]
                    }
                }
            });
            Ok(McpClientConfigSnippet {
                client: "vscode".into(),
                target_file_hint: ".vscode/mcp.json".into(),
                command_resolved: cmd,
                snippet: serde_json::to_string_pretty(&val).unwrap_or_default(),
                notes,
            })
        }
        "antigravity" | "agy" => {
            let val = serde_json::json!({
                "mcpServers": {
                    "flip": {
                        "command": cmd,
                        "args": ["mcp", "serve", "--stdio"]
                    }
                }
            });
            Ok(McpClientConfigSnippet {
                client: "antigravity".into(),
                target_file_hint: "~/.gemini/antigravity/mcp_config.json".into(),
                command_resolved: cmd,
                snippet: serde_json::to_string_pretty(&val).unwrap_or_default(),
                notes,
            })
        }
        other => Err(FlipError::InvalidArgument(format!(
            "unsupported MCP client '{other}'; expected one of: claude, cursor, codex, vscode, antigravity"
        ))),
    }
}
