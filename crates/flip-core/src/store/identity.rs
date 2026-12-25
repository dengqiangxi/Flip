use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{FlipError, FlipResult};
use crate::store::Store;
use crate::store::entities::{HostProtectionMode, ProxyConfig};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HopIdentity {
    pub host_id: String,
    pub address: String,
    pub port: u16,
}

/// Immutable snapshot of a target's effective connection identity captured when a cluster task or
/// approval is frozen (Rev.2.1 P1-3). Prevents silent target hijacking if a host's address, port,
/// proxy, jump chain, or session binding is edited while a long-running task or approval is pending.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionIdentitySnapshot {
    pub host_id: Option<String>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub identity_id: Option<String>,
    pub ssh_key_id: Option<String>,
    pub host_key_alias: Option<String>,
    pub strict_host_key_checking: bool,
    pub host_chain_id: Option<String>,
    pub chain_hops: Vec<HopIdentity>,
    pub proxy_type: Option<String>,
    pub proxy_host: Option<String>,
    pub proxy_port: Option<u16>,
    pub proxy_username: Option<String>,
    pub proxy_command: Option<String>,
    pub session_id: Option<String>,
    pub ssh_generation: Option<u64>,
    pub identity_hash: String,
}

impl ConnectionIdentitySnapshot {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn compute_hash(
        host_id: Option<&str>,
        address: Option<&str>,
        port: Option<u16>,
        username: Option<&str>,
        identity_id: Option<&str>,
        ssh_key_id: Option<&str>,
        host_key_alias: Option<&str>,
        strict_host_key_checking: bool,
        host_chain_id: Option<&str>,
        chain_hops: &[HopIdentity],
        proxy: Option<&ProxyConfig>,
        proxy_command: Option<&str>,
        session_id: Option<&str>,
        ssh_generation: Option<u64>,
    ) -> String {
        let mut h = Sha256::new();
        let mut feed = |k: &str, v: &str| {
            h.update(k.as_bytes());
            h.update(b"=");
            h.update(v.len().to_be_bytes());
            h.update(b":");
            h.update(v.as_bytes());
            h.update(b"\n");
        };
        feed("host_id", host_id.unwrap_or(""));
        feed("address", address.unwrap_or(""));
        feed("port", &port.map(|p| p.to_string()).unwrap_or_default());
        feed("username", username.unwrap_or(""));
        feed("identity_id", identity_id.unwrap_or(""));
        feed("ssh_key_id", ssh_key_id.unwrap_or(""));
        feed("host_key_alias", host_key_alias.unwrap_or(""));
        feed(
            "strict_host_key_checking",
            if strict_host_key_checking { "1" } else { "0" },
        );
        feed("host_chain_id", host_chain_id.unwrap_or(""));
        for hop in chain_hops {
            feed(
                "hop",
                &format!("{}|{}:{}", hop.host_id, hop.address, hop.port),
            );
        }
        if let Some(p) = proxy {
            let ptype = serde_json::to_string(&p.proxy_type).unwrap_or_default();
            feed(
                "proxy",
                &format!(
                    "{ptype}|{}:{}|{}",
                    p.host,
                    p.port,
                    p.username.as_deref().unwrap_or("")
                ),
            );
        } else {
            feed("proxy", "");
        }
        feed("proxy_command", proxy_command.unwrap_or(""));
        feed("session_id", session_id.unwrap_or(""));
        feed(
            "ssh_generation",
            &ssh_generation.map(|g| g.to_string()).unwrap_or_default(),
        );
        HEXLOWER.encode(&h.finalize())
    }

    pub fn for_host(store: &Store, host_id: &str) -> FlipResult<Self> {
        let merged = store.resolve_merged_host_config(host_id)?;
        let mut chain_hops = Vec::new();
        if let Some(ref chain_id) = merged.host_chain_id
            && let Ok(chain) = store.get_host_chain(chain_id)
        {
            for hop_id in &chain.hop_host_ids {
                if let Ok(hop_host) = store.get_host(hop_id) {
                    chain_hops.push(HopIdentity {
                        host_id: hop_host.id,
                        address: hop_host.address,
                        port: hop_host.port,
                    });
                } else {
                    chain_hops.push(HopIdentity {
                        host_id: hop_id.clone(),
                        address: "<missing>".into(),
                        port: 0,
                    });
                }
            }
        }
        let identity_hash = Self::compute_hash(
            Some(&merged.host_id),
            Some(&merged.address),
            Some(merged.port),
            merged.username.as_deref(),
            merged.identity_id.as_deref(),
            merged.ssh_key_id.as_deref(),
            merged.host_key_alias.as_deref(),
            merged.strict_host_key_checking,
            merged.host_chain_id.as_deref(),
            &chain_hops,
            merged.proxy.as_ref(),
            merged.proxy_command.as_deref(),
            None,
            None,
        );
        let (proxy_type, proxy_host, proxy_port, proxy_username) = match merged.proxy {
            Some(p) => (
                Some(
                    serde_json::to_string(&p.proxy_type)
                        .unwrap_or_default()
                        .trim_matches('"')
                        .to_string(),
                ),
                Some(p.host),
                Some(p.port),
                p.username,
            ),
            None => (None, None, None, None),
        };
        Ok(Self {
            host_id: Some(merged.host_id),
            address: Some(merged.address),
            port: Some(merged.port),
            username: merged.username,
            identity_id: merged.identity_id,
            ssh_key_id: merged.ssh_key_id,
            host_key_alias: merged.host_key_alias,
            strict_host_key_checking: merged.strict_host_key_checking,
            host_chain_id: merged.host_chain_id,
            chain_hops,
            proxy_type,
            proxy_host,
            proxy_port,
            proxy_username,
            proxy_command: merged.proxy_command,
            session_id: None,
            ssh_generation: None,
            identity_hash,
        })
    }
}

/// Enforce D1=B: `StrictReadonly` hosts forbid ANY `tmux attach` (including `-r`).
pub fn ensure_host_allows_tmux_attach(store: &Store, host_id: &str) -> FlipResult<()> {
    let gov = store.resolve_host_governance(host_id)?;
    if gov.protection_mode == HostProtectionMode::StrictReadonly {
        return Err(FlipError::PolicyDenied {
            code: "HOST_STRICT_READONLY_DENIED".into(),
            stage: "tmux".into(),
            message: "Host is in Strict Read-Only mode: attaching to remote tmux sessions (including read-only -r) is blocked in v0.6.0.".into(),
        });
    }
    Ok(())
}
