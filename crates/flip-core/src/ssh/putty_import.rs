use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};
use crate::store::entities::{
    HostInput, PortForwardRuleRecord, ProxyConfig, ProxyType, SshConfigData,
};
use crate::store::{Store, new_uuid_v7};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PuttyPortForwardDraft {
    pub rule_type: String, // "local" | "remote" | "dynamic"
    pub bind_address: String,
    pub local_port: u16,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PuttySessionDraft {
    pub label: String,
    pub address: String,
    pub port: u16,
    pub username: Option<String>,
    pub proxy: Option<ProxyConfig>,
    pub port_forwards: Vec<PuttyPortForwardDraft>,
    pub ppk_path: Option<String>,
    pub already_exists: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PuttyImportPreview {
    pub source_path: String,
    pub sessions: Vec<PuttySessionDraft>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PuttyImportResult {
    pub imported_hosts: usize,
    pub skipped_hosts: usize,
    pub imported_port_forwards: usize,
    pub warnings: Vec<String>,
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

fn read_reg_file_text(path: &Path) -> FlipResult<String> {
    let raw = fs::read(path)?;
    if raw.starts_with(&[0xFF, 0xFE]) {
        // Windows `regedit /e` UTF-16LE BOM
        let u16s: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&u16s)
            .map_err(|e| FlipError::InvalidArgument(format!("invalid UTF-16LE .reg file: {e}")))
    } else if raw.starts_with(&[0xFE, 0xFF]) {
        let u16s: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&u16s)
            .map_err(|e| FlipError::InvalidArgument(format!("invalid UTF-16BE .reg file: {e}")))
    } else {
        let slice = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
        String::from_utf8(slice.to_vec())
            .map_err(|e| FlipError::InvalidArgument(format!("invalid UTF-8 .reg file: {e}")))
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn unescape_reg_string(s: &str) -> String {
    let inner = s
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(s);
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_putty_port_forwardings(raw: &str) -> Vec<PuttyPortForwardDraft> {
    // PuTTY syntax: comma-separated `L8080=127.0.0.1:80`, `R9000=localhost:9000`, `D1080`, `4L127.0.0.1:8080=target:80`
    let mut out = Vec::new();
    for token in raw.split(',') {
        let tok = token.trim();
        if tok.is_empty() {
            continue;
        }
        let cleaned = tok.trim_start_matches('4').trim_start_matches('6');
        let Some(first) = cleaned.chars().next() else {
            continue;
        };
        let rest = &cleaned[1..];
        let rule_type = match first {
            'L' => "local",
            'R' => "remote",
            'D' => "dynamic",
            _ => continue,
        };
        let (lhs, rhs_opt) = match rest.split_once('=') {
            Some((l, r)) => (l, Some(r)),
            None => (rest, None),
        };
        let (bind_addr, local_port) = if let Some((b, p)) = lhs.rsplit_once(':') {
            let Ok(port) = p.parse::<u16>() else {
                continue;
            };
            (b.trim_matches(['[', ']']).to_string(), port)
        } else {
            let Ok(port) = lhs.parse::<u16>() else {
                continue;
            };
            ("127.0.0.1".to_string(), port)
        };
        let (target_host, target_port) = if rule_type == "dynamic" {
            (None, None)
        } else if let Some(rhs) = rhs_opt {
            if let Some((th, tp)) = rhs.rsplit_once(':') {
                let Ok(port) = tp.parse::<u16>() else {
                    continue;
                };
                (Some(th.trim_matches(['[', ']']).to_string()), Some(port))
            } else {
                continue;
            }
        } else {
            continue;
        };
        out.push(PuttyPortForwardDraft {
            rule_type: rule_type.into(),
            bind_address: bind_addr,
            local_port,
            target_host,
            target_port,
        });
    }
    out
}

pub fn preview_putty_reg_import(store: &Store, reg_path: &str) -> FlipResult<PuttyImportPreview> {
    let expanded = expand_tilde(reg_path.trim());
    if !expanded.exists() {
        return Err(FlipError::NotFound(format!(
            "PuTTY .reg file not found: {}",
            expanded.display()
        )));
    }
    let text = read_reg_file_text(&expanded)?;
    let existing_hosts = store.list_hosts()?;
    let existing_keys: HashSet<(String, u16, String)> = existing_hosts
        .iter()
        .map(|h| {
            (
                h.address.clone(),
                h.port,
                h.ssh_config.username.clone().unwrap_or_default(),
            )
        })
        .collect();

    #[derive(Default)]
    struct RawSession {
        label: String,
        host_name: String,
        port: u16,
        user_name: Option<String>,
        proxy_method: u32,
        proxy_host: String,
        proxy_port: u16,
        proxy_user: Option<String>,
        ppk_file: Option<String>,
        port_forwardings: String,
        protocol: String,
    }

    let mut sessions_raw: Vec<RawSession> = Vec::new();
    let mut current: Option<RawSession> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(prev) = current.take() {
                sessions_raw.push(prev);
            }
            let section = &line[1..line.len() - 1];
            let lower = section.to_ascii_lowercase();
            if let Some(idx) = lower.find("\\putty\\sessions\\") {
                let encoded = &section[idx + "\\putty\\sessions\\".len()..];
                if !encoded.is_empty() && !encoded.contains('\\') {
                    let decoded = percent_decode(encoded);
                    if decoded != "Default Settings" {
                        current = Some(RawSession {
                            label: decoded,
                            port: 22,
                            ..Default::default()
                        });
                    }
                }
            }
            continue;
        }
        if let Some(ref mut cur) = current
            && let Some((k_raw, v_raw)) = line.split_once('=')
        {
            let key = unescape_reg_string(k_raw.trim());
            let val_trim = v_raw.trim();
            match key.as_str() {
                "HostName" => {
                    let v = unescape_reg_string(val_trim);
                    if let Some((u, h)) = v.split_once('@') {
                        if cur.user_name.is_none() && !u.trim().is_empty() {
                            cur.user_name = Some(u.trim().to_string());
                        }
                        cur.host_name = h.trim().to_string();
                    } else {
                        cur.host_name = v.trim().to_string();
                    }
                }
                "PortNumber" => {
                    if let Some(hex) = val_trim.strip_prefix("dword:")
                        && let Ok(p) = u32::from_str_radix(hex.trim(), 16)
                        && (1..=65535).contains(&p)
                    {
                        cur.port = p as u16;
                    }
                }
                "UserName" => {
                    let v = unescape_reg_string(val_trim);
                    if !v.trim().is_empty() {
                        cur.user_name = Some(v.trim().to_string());
                    }
                }
                "Protocol" => {
                    cur.protocol = unescape_reg_string(val_trim).to_ascii_lowercase();
                }
                "ProxyMethod" => {
                    if let Some(hex) = val_trim.strip_prefix("dword:")
                        && let Ok(m) = u32::from_str_radix(hex.trim(), 16)
                    {
                        cur.proxy_method = m;
                    }
                }
                "ProxyHost" => {
                    cur.proxy_host = unescape_reg_string(val_trim).trim().to_string();
                }
                "ProxyPort" => {
                    if let Some(hex) = val_trim.strip_prefix("dword:")
                        && let Ok(p) = u32::from_str_radix(hex.trim(), 16)
                        && (1..=65535).contains(&p)
                    {
                        cur.proxy_port = p as u16;
                    }
                }
                "ProxyUsername" => {
                    let v = unescape_reg_string(val_trim);
                    if !v.trim().is_empty() {
                        cur.proxy_user = Some(v.trim().to_string());
                    }
                }
                "PublicKeyFile" => {
                    let v = unescape_reg_string(val_trim);
                    if !v.trim().is_empty() {
                        cur.ppk_file = Some(v.trim().to_string());
                    }
                }
                "PortForwardings" => {
                    cur.port_forwardings = unescape_reg_string(val_trim);
                }
                _ => {}
            }
        }
    }
    if let Some(prev) = current.take() {
        sessions_raw.push(prev);
    }

    let mut top_warnings = Vec::new();
    let mut drafts = Vec::new();
    for s in sessions_raw {
        if s.host_name.is_empty() {
            continue;
        }
        if !s.protocol.is_empty() && s.protocol != "ssh" {
            top_warnings.push(format!(
                "Skipped non-SSH PuTTY session '{}' (protocol={})",
                s.label, s.protocol
            ));
            continue;
        }
        let mut sw = Vec::new();
        let proxy = if !s.proxy_host.is_empty() && s.proxy_port > 0 {
            let ptype = match s.proxy_method {
                1 => Some(ProxyType::Socks4),
                2 => Some(ProxyType::Socks5),
                3 => Some(ProxyType::Http),
                0 => None,
                other => {
                    sw.push(format!(
                        "Unsupported PuTTY ProxyMethod={other}; proxy skipped"
                    ));
                    None
                }
            };
            ptype.map(|proxy_type| ProxyConfig {
                proxy_type,
                host: s.proxy_host.clone(),
                port: s.proxy_port,
                username: s.proxy_user.clone(),
            })
        } else {
            None
        };
        if let Some(ref ppk) = s.ppk_file {
            sw.push(format!(
                "PuTTY .ppk key '{ppk}' cannot be read directly; convert with `puttygen -O private-openssh` and import in Keychain."
            ));
        }
        let pfs = parse_putty_port_forwardings(&s.port_forwardings);
        let already_exists = existing_keys.contains(&(
            s.host_name.clone(),
            s.port,
            s.user_name.clone().unwrap_or_default(),
        ));
        drafts.push(PuttySessionDraft {
            label: s.label,
            address: s.host_name,
            port: s.port,
            username: s.user_name,
            proxy,
            port_forwards: pfs,
            ppk_path: s.ppk_file,
            already_exists,
            warnings: sw,
        });
    }

    Ok(PuttyImportPreview {
        source_path: expanded.display().to_string(),
        sessions: drafts,
        warnings: top_warnings,
    })
}

pub fn apply_putty_reg_import(store: &Store, reg_path: &str) -> FlipResult<PuttyImportResult> {
    let preview = preview_putty_reg_import(store, reg_path)?;
    let mut imported_hosts = 0usize;
    let mut skipped_hosts = 0usize;
    let mut imported_port_forwards = 0usize;
    let mut warnings = preview.warnings;

    for s in preview.sessions {
        warnings.extend(s.warnings);
        if s.already_exists {
            skipped_hosts += 1;
            continue;
        }
        let saved = store.save_host(&HostInput {
            id: None,
            label: s.label,
            address: s.address,
            port: s.port,
            group_id: None,
            ip_version: None,
            os_name: None,
            ssh_config: SshConfigData {
                username: s.username,
                proxy: s.proxy,
                ..Default::default()
            },
            proxy_password: None,
            clear_proxy_password: false,
            tags: vec!["putty-import".into()],
            ..Default::default()
        })?;
        imported_hosts += 1;
        for pf in s.port_forwards {
            let rule = PortForwardRuleRecord {
                id: new_uuid_v7(),
                host_id: saved.id.clone(),
                rule_type: pf.rule_type,
                bind_address: pf.bind_address,
                local_port: pf.local_port,
                target_host: pf.target_host,
                target_port: pf.target_port,
                enabled: true,
                auto_start: false,
            };
            store.save_port_forward_rule(&rule)?;
            imported_port_forwards += 1;
        }
    }

    Ok(PuttyImportResult {
        imported_hosts,
        skipped_hosts,
        imported_port_forwards,
        warnings,
    })
}
