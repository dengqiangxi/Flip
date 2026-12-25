use serde::{Deserialize, Serialize};

use crate::store::entities::{ProxyConfig, SshKeyRecord};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionStage {
    Idle,
    Resolving,
    TcpConnecting,
    ProxyTunnel,
    Handshaking,
    HostKeyVerify,
    Authenticating,
    OpeningShell,
    Connected,
    Reconnecting,
    Disconnecting,
    Disconnected,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionLogEntry {
    pub ts: String,
    pub stage: ConnectionStage,
    pub level: String, // "info" | "warn" | "error"
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KbdIntPromptItem {
    pub prompt: String,
    pub echo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "step",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum AuthPromptKind {
    Fingerprint {
        host: String,
        port: u16,
        key_type: String,
        fingerprint: String,
        imported_candidate_match: bool,
    },
    FingerprintChanged {
        host: String,
        port: u16,
        key_type: String,
        old_fingerprint: String,
        new_fingerprint: String,
        source: String,
    },
    Identity {
        current_host: String,
        current_port: u16,
        current_user: String,
    },
    ChooseKey {
        keys: Vec<SshKeyRecord>,
        last_error: Option<String>,
    },
    RequestPassphrase {
        key_id: Option<String>,
        key_label: String,
        key_path: Option<String>,
        retry_reason: Option<String>,
    },
    KeyboardInteractive {
        name: String,
        instructions: String,
        prompts: Vec<KbdIntPromptItem>,
    },
    Password {
        host: String,
        username: String,
        retry_reason: Option<String>,
    },
    AuthInteractive {
        host: String,
        username: String,
        methods: Vec<String>,
        last_error: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthPromptRequest {
    pub request_id: String,
    pub session_id: String,
    pub kind: AuthPromptKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "action",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum AuthPromptResponse {
    Cancel,
    HostKeyDecision {
        accept: bool,
        #[serde(default)]
        replace_existing: bool,
    },
    Identity {
        host: String,
        port: u16,
        username: String,
    },
    KeySelected {
        key_id: String,
    },
    Passphrase {
        passphrase: String,
        #[serde(default)]
        save: bool,
    },
    KeyboardInteractive {
        responses: Vec<String>,
    },
    Password {
        password: String,
    },
    AuthMethodSelected {
        method: String, // "publickey" | "password" | "keyboard-interactive"
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshConnectRequest {
    /// Existing saved Host ID, OR None for ad-hoc Quick Connect.
    pub host_id: Option<String>,
    /// Quick-connect string (`user@host:port`, `ssh://user@host:port`, or Host label/address).
    pub quick_connect: Option<String>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub ssh_key_id: Option<String>,
    pub identities_only: Option<bool>,
    pub agent_forwarding: Option<bool>,
    pub strict_host_key_checking: Option<bool>,
    pub host_key_alias: Option<String>,
    pub proxy: Option<ProxyConfig>,
    #[serde(default)]
    pub proxy_command: Option<String>,
    pub proxy_password: Option<String>,
    pub keepalive_interval_secs: Option<u32>,
    pub keepalive_count_max: Option<u32>,
    pub auto_reconnect: Option<bool>,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
    /// Optional overrides used for deterministic testing without touching user's real `~/.ssh`.
    #[serde(default)]
    pub system_known_hosts_override: Option<String>,
    #[serde(default)]
    pub agent_sock_override: Option<String>,
    #[serde(default = "default_shell_int")]
    pub enable_shell_integration: bool,
    /// Ephemeral private session: suppresses command history, FTS5, auto-recording, workspace persistence, and host `last_used_at` updates.
    #[serde(default)]
    pub private_mode: bool,
    /// Optional remote `tmux` attachment config (v0.6.0). When set, opens PTY + `exec tmux ...`,
    /// skips Shell Integration & startup snippets, and enables identity-verified auto-reattach.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmux_attach: Option<flip_primitives::tmux::TmuxAttachConfig>,
}

fn default_shell_int() -> bool {
    true
}

fn default_cols() -> u16 {
    120
}

fn default_rows() -> u16 {
    34
}

impl Default for SshConnectRequest {
    fn default() -> Self {
        Self {
            host_id: None,
            quick_connect: None,
            address: None,
            port: None,
            username: None,
            password: None,
            ssh_key_id: None,
            identities_only: None,
            agent_forwarding: None,
            strict_host_key_checking: None,
            host_key_alias: None,
            proxy: None,
            proxy_command: None,
            proxy_password: None,
            keepalive_interval_secs: None,
            keepalive_count_max: None,
            auto_reconnect: None,
            cols: default_cols(),
            rows: default_rows(),
            system_known_hosts_override: None,
            agent_sock_override: None,
            enable_shell_integration: true,
            private_mode: false,
            tmux_attach: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickConnectTarget {
    pub username: Option<String>,
    pub host: String,
    pub port: u16,
}

/// Parse quick-connect expressions: `ssh://user@host:2222`, `user@host:2222`, `host:2222`, `host`, `[::1]:2222`.
pub fn parse_quick_connect(raw: &str) -> Option<QuickConnectTarget> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix("ssh://") {
        s = rest;
    }
    // Strip trailing path/query if pasted from a URL
    if let Some(idx) = s.find('/') {
        s = &s[..idx];
    }

    let (username, host_port) = if let Some(at) = s.rfind('@') {
        let u = s[..at].trim();
        let hp = s[at + 1..].trim();
        (
            if u.is_empty() {
                None
            } else {
                Some(u.to_string())
            },
            hp,
        )
    } else {
        (None, s)
    };

    if host_port.is_empty() {
        return None;
    }

    // Handle bracketed IPv6 `[::1]:2222` or `[::1]`
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let close = rest.find(']')?;
        let h = &rest[..close];
        let after = &rest[close + 1..];
        let p = if let Some(port_s) = after.strip_prefix(':') {
            port_s.parse::<u16>().ok()?
        } else if after.is_empty() {
            22
        } else {
            return None;
        };
        (h.to_string(), p)
    } else if let Some(colon) = host_port.rfind(':') {
        let h = &host_port[..colon];
        let p_str = &host_port[colon + 1..];
        if let Ok(p) = p_str.parse::<u16>() {
            (h.to_string(), p)
        } else {
            (host_port.to_string(), 22)
        }
    } else {
        (host_port.to_string(), 22)
    };

    if host.is_empty() {
        return None;
    }
    Some(QuickConnectTarget {
        username,
        host,
        port,
    })
}

/// Scrub sensitive tokens/passwords/private-key material before writing connection logs (§6.15).
pub fn redact_sensitive(msg: &str) -> String {
    crate::redact::redact_text(msg, &[]).redacted_text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_connect_parser_handles_ssh_uri_ipv6_and_plain() {
        assert_eq!(
            parse_quick_connect("ssh://ops@10.0.1.5:2222"),
            Some(QuickConnectTarget {
                username: Some("ops".into()),
                host: "10.0.1.5".into(),
                port: 2222,
            })
        );
        assert_eq!(
            parse_quick_connect("root@[::1]:2200"),
            Some(QuickConnectTarget {
                username: Some("root".into()),
                host: "::1".into(),
                port: 2200,
            })
        );
        assert_eq!(
            parse_quick_connect("prod-web"),
            Some(QuickConnectTarget {
                username: None,
                host: "prod-web".into(),
                port: 22,
            })
        );
    }

    #[test]
    fn log_redaction_masks_secrets() {
        let auth = redact_sensitive("Proxy-Authorization: Basic dXNlcjpwYXNz");
        assert!(!auth.contains("dXNlcjpwYXNz"));
        assert!(auth.contains("[REDACTED:AUTH_HEADER]"));
        let pem = redact_sensitive("-----BEGIN OPENSSH PRIVATE KEY-----abc");
        assert!(!pem.contains("abc"));
        assert!(pem.contains("[REDACTED:PRIVATE_KEY"));
    }
}
