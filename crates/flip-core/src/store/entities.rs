use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use ssh_key::{HashAlg, PrivateKey, PublicKey};
use zeroize::Zeroizing;

use crate::crypto::{decrypt_db_field, encrypt_db_field};
use crate::error::{FlipError, FlipResult};
use crate::paths::set_mode_0700;
use crate::store::cache::IndexedCache;
use crate::store::{Store, new_uuid_v7, now_iso_utc};

pub const MAX_GROUP_DEPTH: usize = 16;
pub const MAX_CHAIN_HOPS: usize = 8;

/// Formal deployment environment classification ordered by ascending risk (`Dev < Staging < Unknown < Prod`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostEnvironment {
    Dev,
    Staging,
    #[default]
    Unknown,
    Prod,
}

impl HostEnvironment {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Staging => "staging",
            Self::Unknown => "unknown",
            Self::Prod => "prod",
        }
    }

    pub fn from_db_str(raw: Option<&str>) -> Option<Self> {
        match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("dev") => Some(Self::Dev),
            Some("staging") => Some(Self::Staging),
            Some("unknown") => Some(Self::Unknown),
            Some("prod") => Some(Self::Prod),
            _ => None,
        }
    }

    pub fn is_prod(self) -> bool {
        self == Self::Prod
    }
}

/// Dual-tier host protection mode ordered by ascending strictness (`Standard < Guarded < StrictReadonly`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostProtectionMode {
    #[default]
    Standard,
    /// Blocks automated inputs, batch/broadcast/snippet/rerun, startup snippets, SFTP writes,
    /// and MCP write/exec tools while still allowing single-pane interactive human typing.
    Guarded,
    /// Strictly blocks ALL terminal input (including interactive human keyboard/paste),
    /// automated inputs, startup snippets, SFTP writes, and MCP write/exec tools in Rust.
    StrictReadonly,
}

impl HostProtectionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Guarded => "guarded",
            Self::StrictReadonly => "strict_readonly",
        }
    }

    pub fn from_db_str(raw: Option<&str>) -> Option<Self> {
        match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("standard") => Some(Self::Standard),
            Some("guarded") => Some(Self::Guarded),
            Some("strict_readonly") => Some(Self::StrictReadonly),
            _ => None,
        }
    }

    pub fn is_protected(self) -> bool {
        self != Self::Standard
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedHostGovernance {
    pub environment: HostEnvironment,
    pub protection_mode: HostProtectionMode,
    /// `"host"` | `"group:<label>"` | `"default"`
    pub environment_source: String,
    /// `"host"` | `"group:<label>"` | `"default"`
    pub protection_source: String,
    /// True when neither the host nor any ancestor group has an explicit `environment` set.
    pub is_unclassified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostEnvSuggestion {
    pub host_id: String,
    pub label: String,
    pub address: String,
    pub group_id: Option<String>,
    pub group_path: Option<String>,
    pub tags: Vec<String>,
    pub suggested_environment: HostEnvironment,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostGovernanceUpdateItem {
    pub host_id: String,
    #[serde(default)]
    pub environment: Option<HostEnvironment>,
    #[serde(default)]
    pub protection_mode: Option<HostProtectionMode>,
}

/// Active subject-scoped temporary protection unlock (`subject` is ALWAYS `"human_gui"` and
/// NEVER expands privileges for external MCP clients).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TempProtectionUnlockStatus {
    pub target_id: String,
    pub subject: String,
    pub expires_at_epoch_ms: u64,
    pub remaining_secs: u64,
}

/// Word-boundary heuristic suggestion for QuickConnect / container risk hints and the one-time
/// legacy host migration wizard. Never falsely classifies `product-test` as `Prod`, and recognizes
/// Chinese production labels such as `生产` and `正式`.
pub fn suggest_environment_from_text(text: &str) -> Option<HostEnvironment> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let ascii_tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .collect();

    if ascii_tokens
        .iter()
        .any(|t| matches!(*t, "prod" | "prd" | "production" | "online"))
        || trimmed.contains("生产")
        || trimmed.contains("正式")
    {
        return Some(HostEnvironment::Prod);
    }

    if ascii_tokens
        .iter()
        .any(|t| matches!(*t, "staging" | "stage" | "stg" | "pre" | "preprod" | "uat"))
        || trimmed.contains("预发")
        || trimmed.contains("灰度")
    {
        return Some(HostEnvironment::Staging);
    }

    if ascii_tokens.iter().any(|t| {
        matches!(
            *t,
            "dev" | "devel" | "development" | "test" | "testing" | "qa" | "sandbox" | "local"
        )
    }) || trimmed.contains("开发")
        || trimmed.contains("测试")
    {
        return Some(HostEnvironment::Dev);
    }

    None
}

pub(crate) fn resolve_governance_from_groups(
    explicit_env: Option<HostEnvironment>,
    explicit_prot: Option<HostProtectionMode>,
    start_group_id: Option<&str>,
    groups_by_id: &BTreeMap<String, GroupRecord>,
) -> ResolvedHostGovernance {
    let mut env = explicit_env;
    let mut env_source = if explicit_env.is_some() {
        "host".to_string()
    } else {
        "default".to_string()
    };
    let mut prot = explicit_prot;
    let mut prot_source = if explicit_prot.is_some() {
        "host".to_string()
    } else {
        "default".to_string()
    };

    let mut cur = start_group_id.map(str::to_string);
    let mut seen = HashSet::new();
    while let Some(gid) = cur {
        if !seen.insert(gid.clone()) || seen.len() > MAX_GROUP_DEPTH {
            break;
        }
        if let Some(g) = groups_by_id.get(&gid) {
            if env.is_none() && g.environment.is_some() {
                env = g.environment;
                env_source = format!("group:{}", g.label);
            }
            if prot.is_none() && g.protection_mode.is_some() {
                prot = g.protection_mode;
                prot_source = format!("group:{}", g.label);
            }
            if env.is_some() && prot.is_some() {
                break;
            }
            cur = g.parent_group_id.clone();
        } else {
            break;
        }
    }

    ResolvedHostGovernance {
        environment: env.unwrap_or(HostEnvironment::Unknown),
        protection_mode: prot.unwrap_or(HostProtectionMode::Standard),
        environment_source: env_source,
        protection_source: prot_source,
        is_unclassified: env.is_none(),
    }
}

pub(crate) fn resolve_governance_from_chain(
    explicit_env: Option<HostEnvironment>,
    explicit_prot: Option<HostProtectionMode>,
    chain: &[GroupRecord],
) -> ResolvedHostGovernance {
    let mut env = explicit_env;
    let mut env_source = if explicit_env.is_some() {
        "host".to_string()
    } else {
        "default".to_string()
    };
    let mut prot = explicit_prot;
    let mut prot_source = if explicit_prot.is_some() {
        "host".to_string()
    } else {
        "default".to_string()
    };

    for g in chain {
        if env.is_none() && g.environment.is_some() {
            env = g.environment;
            env_source = format!("group:{}", g.label);
        }
        if prot.is_none() && g.protection_mode.is_some() {
            prot = g.protection_mode;
            prot_source = format!("group:{}", g.label);
        }
        if env.is_some() && prot.is_some() {
            break;
        }
    }

    ResolvedHostGovernance {
        environment: env.unwrap_or(HostEnvironment::Unknown),
        protection_mode: prot.unwrap_or(HostProtectionMode::Standard),
        environment_source: env_source,
        protection_source: prot_source,
        is_unclassified: env.is_none(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProxyType {
    Http,
    Socks5,
    Socks4,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyConfig {
    pub proxy_type: ProxyType,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MoshConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mosh_binary: Option<String>,
    #[serde(default)]
    pub server_binary: Option<String>,
    /// Optional UDP port or range, e.g. "60000:61000".
    #[serde(default)]
    pub port_range: Option<String>,
    /// "adaptive" | "always" | "never"
    #[serde(default)]
    pub predict_mode: Option<String>,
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

/// Non-sensitive SSH config stored in `hosts.ssh_config_json` / `groups.ssh_config_json` (§7.5).
/// Proxy password is NEVER placed here — it lives in `proxy_password_enc`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshConfigData {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub identity_id: Option<String>,
    #[serde(default)]
    pub ssh_key_id: Option<String>,
    #[serde(default)]
    pub identities_only: Option<bool>,
    #[serde(default)]
    pub agent_forwarding: Option<bool>,
    #[serde(default)]
    pub strict_host_key_checking: Option<bool>,
    #[serde(default)]
    pub host_key_alias: Option<String>,
    #[serde(default)]
    pub host_chain_id: Option<String>,
    #[serde(default)]
    pub proxy: Option<ProxyConfig>,
    /// Optional OpenSSH `ProxyCommand` template supporting `%h`, `%p`, `%r`, `%%` (or `"none"` to cancel inherited command).
    #[serde(default)]
    pub proxy_command: Option<String>,
    #[serde(default)]
    pub keepalive_interval_secs: Option<u32>,
    #[serde(default)]
    pub keepalive_count_max: Option<u32>,
    #[serde(default)]
    pub auto_reconnect: Option<bool>,
    #[serde(default)]
    pub env_variables: Vec<(String, String)>,
    #[serde(default)]
    pub charset: Option<String>,
    #[serde(default)]
    pub startup_snippet_id: Option<String>,
    /// Per-host SSH agent override: "auto" | "none" | "1password" | "macos" | "secretive" | custom socket path.
    #[serde(default)]
    pub identity_agent: Option<String>,
    /// Optional Mosh UDP roaming shell configuration.
    #[serde(default)]
    pub mosh: Option<MoshConfig>,
    /// Optional remote `tmux` session preference (v0.6.0).
    #[serde(default)]
    pub tmux: Option<TmuxHostConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupRecord {
    pub id: String,
    pub label: String,
    pub parent_group_id: Option<String>,
    #[serde(default)]
    pub environment: Option<HostEnvironment>,
    #[serde(default)]
    pub protection_mode: Option<HostProtectionMode>,
    #[serde(default)]
    pub effective_environment: HostEnvironment,
    #[serde(default)]
    pub effective_protection_mode: HostProtectionMode,
    pub ssh_config: SshConfigData,
    #[serde(default)]
    pub has_password: bool,
    pub has_proxy_password: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupInput {
    pub id: Option<String>,
    pub label: String,
    pub parent_group_id: Option<String>,
    #[serde(default)]
    pub environment: Option<HostEnvironment>,
    #[serde(default)]
    pub protection_mode: Option<HostProtectionMode>,
    #[serde(default)]
    pub ssh_config: SshConfigData,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub clear_password: bool,
    #[serde(default)]
    pub proxy_password: Option<String>,
    #[serde(default)]
    pub clear_proxy_password: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRecord {
    pub id: String,
    pub label: String,
    pub address: String,
    pub port: u16,
    pub group_id: Option<String>,
    #[serde(default)]
    pub environment: Option<HostEnvironment>,
    #[serde(default)]
    pub protection_mode: Option<HostProtectionMode>,
    #[serde(default)]
    pub effective_environment: HostEnvironment,
    #[serde(default)]
    pub effective_protection_mode: HostProtectionMode,
    pub ip_version: Option<String>,
    pub os_name: Option<String>,
    #[serde(default)]
    pub is_favorite: bool,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub purpose: Option<String>,
    pub ssh_config: SshConfigData,
    #[serde(default)]
    pub has_password: bool,
    pub has_proxy_password: bool,
    pub tags: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostInput {
    pub id: Option<String>,
    pub label: String,
    pub address: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub group_id: Option<String>,
    #[serde(default)]
    pub environment: Option<HostEnvironment>,
    #[serde(default)]
    pub protection_mode: Option<HostProtectionMode>,
    #[serde(default)]
    pub ip_version: Option<String>,
    #[serde(default)]
    pub os_name: Option<String>,
    #[serde(default)]
    pub is_favorite: bool,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub purpose: Option<String>,
    #[serde(default)]
    pub ssh_config: SshConfigData,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub clear_password: bool,
    #[serde(default)]
    pub proxy_password: Option<String>,
    #[serde(default)]
    pub clear_proxy_password: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_ssh_port() -> u16 {
    22
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MergedHostConfig {
    pub host_id: String,
    pub label: String,
    pub address: String,
    pub port: u16,
    pub username: Option<String>,
    pub identity_id: Option<String>,
    pub ssh_key_id: Option<String>,
    #[serde(default)]
    pub has_password: bool,
    #[serde(skip)]
    pub password_source_table: Option<(String, String)>, // ("hosts"|"groups"|"identities", row_id)
    pub identities_only: bool,
    pub agent_forwarding: bool,
    pub strict_host_key_checking: bool,
    pub host_key_alias: Option<String>,
    pub host_chain_id: Option<String>,
    pub proxy: Option<ProxyConfig>,
    #[serde(default)]
    pub proxy_command: Option<String>,
    pub has_proxy_password: bool,
    pub proxy_password_source_table: Option<(String, String)>, // (table, row_id)
    pub keepalive_interval_secs: u32,
    pub keepalive_count_max: u32,
    pub auto_reconnect: bool,
    pub env_variables: Vec<(String, String)>,
    pub charset: Option<String>,
    pub startup_snippet_id: Option<String>,
    pub identity_agent: Option<String>,
    pub mosh: Option<MoshConfig>,
    #[serde(default)]
    pub tmux: Option<TmuxHostConfig>,
    #[serde(default)]
    pub environment: HostEnvironment,
    #[serde(default)]
    pub protection_mode: HostProtectionMode,
    /// Maps field name -> provenance ("host", "group:<label>", "default").
    pub field_sources: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityRecord {
    pub id: String,
    pub label: String,
    pub username: String,
    pub has_password: bool,
    pub ssh_key_id: Option<String>,
    pub hardware_key_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityInput {
    pub id: Option<String>,
    pub label: String,
    pub username: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub clear_password: bool,
    #[serde(default)]
    pub ssh_key_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStorageMode {
    Embedded,
    FileRef,
}

impl KeyStorageMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            KeyStorageMode::Embedded => "embedded",
            KeyStorageMode::FileRef => "file_ref",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "file_ref" => KeyStorageMode::FileRef,
            _ => KeyStorageMode::Embedded,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshKeyRecord {
    pub id: String,
    pub label: String,
    pub key_type: String,
    pub storage_mode: KeyStorageMode,
    pub public_key: String,
    pub fingerprint: String,
    pub private_key_path: Option<String>,
    pub has_private_key: bool,
    pub has_passphrase: bool,
    pub is_encrypted: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshKeyImportInput {
    pub label: String,
    pub storage_mode: KeyStorageMode,
    pub private_key_path: Option<String>,
    pub private_key_pem: Option<String>,
    pub passphrase: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshKeyGenerateInput {
    pub label: String,
    /// `"ed25519"` | `"ecdsa256"` | `"rsa4096"`
    pub key_type: String,
    pub passphrase: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshCertificateRecord {
    pub id: String,
    pub ssh_key_id: String,
    pub certificate: String,
    pub label: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HardwareKeyRecord {
    pub id: String,
    pub label: String,
    pub public_key: String,
    pub storage: String,
    pub credential_id: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownHostRecord {
    pub id: String,
    pub hostnames: String,
    pub marker: String,
    pub key_type: String,
    pub public_key: String,
    pub fingerprint: String,
    pub added_at: String,
    pub source: String, // "app" | "system" | "import"
    #[serde(default)]
    pub overrides_system: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostChainRecord {
    pub id: String,
    pub label: String,
    pub hop_host_ids: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnippetRecord {
    pub id: String,
    pub label: String,
    pub script: String,
    #[serde(default)]
    pub folder: Option<String>,
    #[serde(default)]
    pub confirm_before_run: bool,
    pub tags: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnippetInput {
    pub id: Option<String>,
    pub label: String,
    pub script: String,
    #[serde(default)]
    pub folder: Option<String>,
    #[serde(default)]
    pub confirm_before_run: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortForwardRuleRecord {
    pub id: String,
    pub host_id: String,
    pub rule_type: String, // "local" | "remote" | "dynamic"
    pub bind_address: String,
    pub local_port: u16,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
    pub enabled: bool,
    pub auto_start: bool,
}

pub fn compute_pubkey_fingerprint(pubkey_str: &str) -> String {
    pubkey_str
        .trim()
        .parse::<PublicKey>()
        .map(|pk| pk.fingerprint(HashAlg::Sha256).to_string())
        .unwrap_or_else(|_| "invalid-key".to_string())
}

fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest).display().to_string();
    }
    path.to_string()
}

/// Detect whether a private key file (OpenSSH, PKCS#1 PEM, PKCS#8 PEM, EC PEM, or PuTTY PPK) is encrypted.
pub fn is_private_key_encrypted(raw: &str) -> bool {
    let trimmed = raw.trim();
    if let Ok(pk) = PrivateKey::from_openssh(trimmed) {
        return pk.is_encrypted();
    }
    if trimmed.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
        return true;
    }
    if trimmed.contains("Proc-Type: 4,ENCRYPTED") || trimmed.contains("DEK-Info:") {
        return true;
    }
    if trimmed.starts_with("PuTTY-User-Key-File-") {
        return trimmed
            .lines()
            .find_map(|l| l.strip_prefix("Encryption:"))
            .is_some_and(|enc| !enc.trim().eq_ignore_ascii_case("none"));
    }
    false
}

/// Decode an SSH private key in ANY standard format:
/// - OpenSSH (`-----BEGIN OPENSSH PRIVATE KEY-----`)
/// - Traditional PEM PKCS#1 RSA (`-----BEGIN RSA PRIVATE KEY-----`)
/// - PKCS#8 (`-----BEGIN PRIVATE KEY-----` / `-----BEGIN ENCRYPTED PRIVATE KEY-----`)
/// - SEC1 EC (`-----BEGIN EC PRIVATE KEY-----`)
/// - PuTTY PPK (`PuTTY-User-Key-File-*`)
pub fn decode_any_private_key(raw: &str, passphrase: Option<&str>) -> FlipResult<PrivateKey> {
    let trimmed = raw.trim();
    let pw = passphrase.filter(|s| !s.is_empty());
    russh::keys::decode_secret_key(trimmed, pw).map_err(|e| {
        if is_private_key_encrypted(trimmed) && pw.is_some() {
            FlipError::InvalidArgument(format!("wrong key passphrase: {e}"))
        } else {
            FlipError::InvalidArgument(format!("failed to parse SSH private key: {e}"))
        }
    })
}

fn parse_key_metadata(
    pem_bytes: &[u8],
    path_hint: Option<&Path>,
    passphrase: Option<&str>,
) -> FlipResult<(String, String, bool)> {
    let raw_str = std::str::from_utf8(pem_bytes)
        .map_err(|_| FlipError::InvalidArgument("private key file is not valid UTF-8 PEM".into()))?;
    let is_encrypted = is_private_key_encrypted(raw_str);
    let pw = passphrase.filter(|s| !s.is_empty());

    let pub_key = if !is_encrypted || pw.is_some() {
        let dec = decode_any_private_key(raw_str, pw)?;
        dec.public_key().clone()
    } else if let Ok(openssh_enc) = PrivateKey::from_openssh(raw_str.trim()) {
        // OpenSSH encrypted keys still carry their unencrypted public key header.
        openssh_enc.public_key().clone()
    } else if let Some(p) = path_hint
        && let Ok(pub_str) = fs::read_to_string(format!("{}.pub", p.display()))
        && let Ok(pk) = pub_str.trim().parse::<PublicKey>()
    {
        pk
    } else {
        return Err(FlipError::InvalidArgument(
            "encrypted private key requires a passphrase (or adjacent .pub file)".into(),
        ));
    };

    let key_type = pub_key.algorithm().as_str().to_string();
    let pub_openssh = pub_key
        .to_openssh()
        .map_err(|e| FlipError::Crypto(format!("failed to format public key: {e}")))?;
    Ok((key_type, pub_openssh, is_encrypted))
}

fn cmp_host_records(a: &HostRecord, b: &HostRecord) -> Ordering {
    b.is_favorite
        .cmp(&a.is_favorite)
        .then_with(|| {
            b.last_used_at
                .as_deref()
                .unwrap_or("")
                .cmp(a.last_used_at.as_deref().unwrap_or(""))
        })
        .then_with(|| a.label.cmp(&b.label))
}

fn cmp_identity_records(a: &IdentityRecord, b: &IdentityRecord) -> Ordering {
    a.label.cmp(&b.label)
}

fn cmp_host_chain_records(a: &HostChainRecord, b: &HostChainRecord) -> Ordering {
    a.label.cmp(&b.label)
}

fn cmp_snippet_records(a: &SnippetRecord, b: &SnippetRecord) -> Ordering {
    a.folder
        .as_deref()
        .unwrap_or("")
        .cmp(b.folder.as_deref().unwrap_or(""))
        .then_with(|| a.label.cmp(&b.label))
}

fn group_from_row(r: &Row<'_>) -> rusqlite::Result<GroupRecord> {
    let env_raw: Option<String> = r.get(3)?;
    let prot_raw: Option<String> = r.get(4)?;
    let cfg_str: String = r.get(5)?;
    let ssh_config: SshConfigData = serde_json::from_str(&cfg_str).unwrap_or_default();
    let environment = HostEnvironment::from_db_str(env_raw.as_deref());
    let protection_mode = HostProtectionMode::from_db_str(prot_raw.as_deref());
    Ok(GroupRecord {
        id: r.get(0)?,
        label: r.get(1)?,
        parent_group_id: r.get(2)?,
        environment,
        protection_mode,
        effective_environment: environment.unwrap_or(HostEnvironment::Unknown),
        effective_protection_mode: protection_mode.unwrap_or(HostProtectionMode::Standard),
        ssh_config,
        has_password: r.get::<_, i64>(6)? != 0,
        has_proxy_password: r.get::<_, i64>(7)? != 0,
        created_at: r.get(8)?,
        updated_at: r.get(9)?,
    })
}

fn load_group_row_by_id(conn: &Connection, group_id: &str) -> FlipResult<Option<GroupRecord>> {
    conn.query_row(
        "SELECT id, label, parent_group_id, environment, protection_mode, ssh_config_json,
                password_enc IS NOT NULL, proxy_password_enc IS NOT NULL, created_at, updated_at
         FROM groups WHERE id = ?1",
        params![group_id],
        group_from_row,
    )
    .optional()
    .map_err(|e| FlipError::Storage(e.to_string()))
}

fn load_group_ancestors(
    conn: &Connection,
    start_group_id: Option<&str>,
    initial_seen: Option<&str>,
) -> FlipResult<Vec<GroupRecord>> {
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    if let Some(id) = initial_seen {
        seen.insert(id.to_string());
    }
    let mut cur_gid = start_group_id.map(str::to_string);
    while let Some(gid) = cur_gid {
        if !seen.insert(gid.clone()) || chain.len() >= MAX_GROUP_DEPTH {
            break;
        }
        if let Some(g) = load_group_row_by_id(conn, &gid)? {
            cur_gid = g.parent_group_id.clone();
            chain.push(g);
        } else {
            break;
        }
    }
    Ok(chain)
}

fn resolve_governance_by_walking_ancestors(
    conn: &Connection,
    explicit_env: Option<HostEnvironment>,
    explicit_prot: Option<HostProtectionMode>,
    start_group_id: Option<&str>,
    initial_seen: Option<&str>,
) -> FlipResult<ResolvedHostGovernance> {
    let mut env = explicit_env;
    let mut env_source = if explicit_env.is_some() {
        "host".to_string()
    } else {
        "default".to_string()
    };
    let mut prot = explicit_prot;
    let mut prot_source = if explicit_prot.is_some() {
        "host".to_string()
    } else {
        "default".to_string()
    };

    if env.is_none() || prot.is_none() {
        let mut seen = HashSet::new();
        if let Some(id) = initial_seen {
            seen.insert(id.to_string());
        }
        let mut steps = 0usize;
        let mut cur = start_group_id.map(str::to_string);
        while let Some(gid) = cur {
            if !seen.insert(gid.clone()) || steps >= MAX_GROUP_DEPTH {
                break;
            }
            steps += 1;
            let row: Option<(String, Option<String>, Option<String>, Option<String>)> = conn
                .query_row(
                    "SELECT label, parent_group_id, environment, protection_mode FROM groups WHERE id = ?1",
                    params![gid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            let Some((label, next_parent, env_raw, prot_raw)) = row else {
                break;
            };
            let g_env = HostEnvironment::from_db_str(env_raw.as_deref());
            let g_prot = HostProtectionMode::from_db_str(prot_raw.as_deref());
            if env.is_none() && g_env.is_some() {
                env = g_env;
                env_source = format!("group:{label}");
            }
            if prot.is_none() && g_prot.is_some() {
                prot = g_prot;
                prot_source = format!("group:{label}");
            }
            if env.is_some() && prot.is_some() {
                break;
            }
            cur = next_parent;
        }
    }

    Ok(ResolvedHostGovernance {
        environment: env.unwrap_or(HostEnvironment::Unknown),
        protection_mode: prot.unwrap_or(HostProtectionMode::Standard),
        environment_source: env_source,
        protection_source: prot_source,
        is_unclassified: env.is_none(),
    })
}

fn map_host_row(r: &Row<'_>) -> rusqlite::Result<HostRecord> {
    let env_raw: Option<String> = r.get(5)?;
    let prot_raw: Option<String> = r.get(6)?;
    let cfg_str: String = r.get(9)?;
    let ssh_config: SshConfigData = serde_json::from_str(&cfg_str).unwrap_or_default();
    let environment = HostEnvironment::from_db_str(env_raw.as_deref());
    let protection_mode = HostProtectionMode::from_db_str(prot_raw.as_deref());
    Ok(HostRecord {
        id: r.get(0)?,
        label: r.get(1)?,
        address: r.get(2)?,
        port: r.get::<_, i64>(3)? as u16,
        group_id: r.get(4)?,
        environment,
        protection_mode,
        effective_environment: environment.unwrap_or(HostEnvironment::Unknown),
        effective_protection_mode: protection_mode.unwrap_or(HostProtectionMode::Standard),
        ip_version: r.get(7)?,
        os_name: r.get(8)?,
        is_favorite: r.get::<_, i64>(15).unwrap_or(0) != 0,
        notes: r.get(16)?,
        owner: r.get(17)?,
        purpose: r.get(18)?,
        ssh_config,
        has_password: r.get::<_, i64>(10)? != 0,
        has_proxy_password: r.get::<_, i64>(11)? != 0,
        tags: Vec::new(),
        created_at: r.get(12)?,
        updated_at: r.get(13)?,
        last_used_at: r.get(14)?,
    })
}

fn load_groups_with_conn(conn: &Connection) -> FlipResult<Vec<GroupRecord>> {
    let mut stmt = conn
        .prepare(
            "SELECT id, label, parent_group_id, environment, protection_mode, ssh_config_json,
                    password_enc IS NOT NULL, proxy_password_enc IS NOT NULL, created_at, updated_at
             FROM groups ORDER BY label ASC",
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| {
            let env_raw: Option<String> = r.get(3)?;
            let prot_raw: Option<String> = r.get(4)?;
            let cfg_str: String = r.get(5)?;
            let ssh_config: SshConfigData = serde_json::from_str(&cfg_str).unwrap_or_default();
            let environment = HostEnvironment::from_db_str(env_raw.as_deref());
            let protection_mode = HostProtectionMode::from_db_str(prot_raw.as_deref());
            Ok(GroupRecord {
                id: r.get(0)?,
                label: r.get(1)?,
                parent_group_id: r.get(2)?,
                environment,
                protection_mode,
                effective_environment: environment.unwrap_or(HostEnvironment::Unknown),
                effective_protection_mode: protection_mode
                    .unwrap_or(HostProtectionMode::Standard),
                ssh_config,
                has_password: r.get::<_, i64>(6)? != 0,
                has_proxy_password: r.get::<_, i64>(7)? != 0,
                created_at: r.get(8)?,
                updated_at: r.get(9)?,
            })
        })
        .map_err(|e| FlipError::Storage(e.to_string()))?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
    }

    // Compute inherited effective_environment & effective_protection_mode for each group
    let by_id: BTreeMap<
        String,
        (
            Option<String>,
            Option<HostEnvironment>,
            Option<HostProtectionMode>,
        ),
    > = out
        .iter()
        .map(|g| {
            (
                g.id.clone(),
                (g.parent_group_id.clone(), g.environment, g.protection_mode),
            )
        })
        .collect();
    for g in &mut out {
        let mut env = g.environment;
        let mut prot = g.protection_mode;
        let mut cur = g.parent_group_id.clone();
        let mut seen = HashSet::new();
        seen.insert(g.id.clone());
        while let Some(pid) = cur {
            if !seen.insert(pid.clone()) || seen.len() > MAX_GROUP_DEPTH + 1 {
                break;
            }
            if let Some((next_p, p_env, p_prot)) = by_id.get(&pid) {
                if env.is_none() && p_env.is_some() {
                    env = *p_env;
                }
                if prot.is_none() && p_prot.is_some() {
                    prot = *p_prot;
                }
                if env.is_some() && prot.is_some() {
                    break;
                }
                cur = next_p.clone();
            } else {
                break;
            }
        }
        g.effective_environment = env.unwrap_or(HostEnvironment::Unknown);
        g.effective_protection_mode = prot.unwrap_or(HostProtectionMode::Standard);
    }
    Ok(out)
}

fn load_hosts_with_conn(conn: &Connection, groups: &[GroupRecord]) -> FlipResult<Vec<HostRecord>> {
    let groups_by_id: BTreeMap<String, GroupRecord> =
        groups.iter().map(|g| (g.id.clone(), g.clone())).collect();

    let mut stmt = conn
        .prepare(
            "SELECT id, label, address, port, group_id, environment, protection_mode, ip_version, os_name, ssh_config_json,
                    password_enc IS NOT NULL, proxy_password_enc IS NOT NULL, created_at, updated_at, last_used_at,
                    is_favorite, notes, owner, purpose
             FROM hosts ORDER BY is_favorite DESC, COALESCE(last_used_at, '') DESC, label ASC",
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;

    let mut hosts = Vec::new();
    let rows = stmt
        .query_map([], map_host_row)
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    for row in rows {
        hosts.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
    }

    // Single batched query for all host tags (eliminates N+1 tag queries)
    let mut tags_by_host: HashMap<String, Vec<String>> = HashMap::new();
    let mut tag_stmt = conn
        .prepare(
            "SELECT ht.host_id, t.name FROM host_tags ht
             INNER JOIN tags t ON t.id = ht.tag_id
             ORDER BY ht.host_id ASC, t.name ASC",
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    let trows = tag_stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    for tr in trows {
        let (hid, tname) = tr.map_err(|e| FlipError::Storage(e.to_string()))?;
        tags_by_host.entry(hid).or_default().push(tname);
    }

    for host in &mut hosts {
        if let Some(tags) = tags_by_host.remove(&host.id) {
            host.tags = tags;
        }
        let resolved = resolve_governance_from_groups(
            host.environment,
            host.protection_mode,
            host.group_id.as_deref(),
            &groups_by_id,
        );
        host.effective_environment = resolved.environment;
        host.effective_protection_mode = resolved.protection_mode;
    }
    Ok(hosts)
}

fn load_single_host_with_conn(
    conn: &Connection,
    host_id: &str,
    cached_groups: Option<&[GroupRecord]>,
) -> FlipResult<HostRecord> {
    let mut host = conn
        .query_row(
            "SELECT id, label, address, port, group_id, environment, protection_mode, ip_version, os_name, ssh_config_json,
                    password_enc IS NOT NULL, proxy_password_enc IS NOT NULL, created_at, updated_at, last_used_at,
                    is_favorite, notes, owner, purpose
             FROM hosts WHERE id = ?1",
            params![host_id],
            map_host_row,
        )
        .optional()
        .map_err(|e| FlipError::Storage(e.to_string()))?
        .ok_or_else(|| FlipError::NotFound(format!("host not found: {host_id}")))?;

    let mut tag_stmt = conn
        .prepare(
            "SELECT t.name FROM tags t
             INNER JOIN host_tags ht ON ht.tag_id = t.id
             WHERE ht.host_id = ?1 ORDER BY t.name ASC",
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    let trows = tag_stmt
        .query_map(params![host_id], |r| r.get::<_, String>(0))
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    for tr in trows {
        host.tags
            .push(tr.map_err(|e| FlipError::Storage(e.to_string()))?);
    }

    if host.group_id.is_some() {
        let loaded_groups;
        let group_slice: &[GroupRecord] = match cached_groups {
            Some(g) => g,
            None => {
                loaded_groups = load_groups_with_conn(conn)?;
                &loaded_groups
            }
        };
        let groups_by_id: BTreeMap<String, GroupRecord> = group_slice
            .iter()
            .map(|g| (g.id.clone(), g.clone()))
            .collect();
        let resolved = resolve_governance_from_groups(
            host.environment,
            host.protection_mode,
            host.group_id.as_deref(),
            &groups_by_id,
        );
        host.effective_environment = resolved.environment;
        host.effective_protection_mode = resolved.protection_mode;
    }

    Ok(host)
}

fn load_identities_with_conn(conn: &Connection) -> FlipResult<Vec<IdentityRecord>> {
    let mut stmt = conn
        .prepare(
            "SELECT id, label, username, password_enc IS NOT NULL, ssh_key_id, hardware_key_id, created_at, updated_at
             FROM identities ORDER BY label ASC",
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| {
            Ok(IdentityRecord {
                id: r.get(0)?,
                label: r.get(1)?,
                username: r.get(2)?,
                has_password: r.get::<_, i64>(3)? != 0,
                ssh_key_id: r.get(4)?,
                hardware_key_id: r.get(5)?,
                created_at: r.get(6)?,
                updated_at: r.get(7)?,
            })
        })
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
    }
    Ok(out)
}

fn load_single_identity_with_conn(conn: &Connection, id: &str) -> FlipResult<IdentityRecord> {
    conn.query_row(
        "SELECT id, label, username, password_enc IS NOT NULL, ssh_key_id, hardware_key_id, created_at, updated_at
         FROM identities WHERE id = ?1",
        params![id],
        |r| {
            Ok(IdentityRecord {
                id: r.get(0)?,
                label: r.get(1)?,
                username: r.get(2)?,
                has_password: r.get::<_, i64>(3)? != 0,
                ssh_key_id: r.get(4)?,
                hardware_key_id: r.get(5)?,
                created_at: r.get(6)?,
                updated_at: r.get(7)?,
            })
        },
    )
    .optional()
    .map_err(|e| FlipError::Storage(e.to_string()))?
    .ok_or_else(|| FlipError::NotFound(format!("identity not found: {id}")))
}

fn load_host_chains_with_conn(conn: &Connection) -> FlipResult<Vec<HostChainRecord>> {
    let mut stmt = conn
        .prepare("SELECT id, label, created_at, updated_at FROM host_chains ORDER BY label ASC")
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    let mut chains: Vec<HostChainRecord> = stmt
        .query_map([], |r| {
            Ok(HostChainRecord {
                id: r.get(0)?,
                label: r.get(1)?,
                hop_host_ids: Vec::new(),
                created_at: r.get(2)?,
                updated_at: r.get(3)?,
            })
        })
        .map_err(|e| FlipError::Storage(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| FlipError::Storage(e.to_string()))?;

    // Single batched query for all chain hops (eliminates N+1 hop queries)
    let mut hops_by_chain: HashMap<String, Vec<String>> = HashMap::new();
    let mut hop_stmt = conn
        .prepare("SELECT chain_id, host_id FROM host_chain_hops ORDER BY chain_id ASC, seq ASC")
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    let hrows = hop_stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    for hr in hrows {
        let (cid, hid) = hr.map_err(|e| FlipError::Storage(e.to_string()))?;
        hops_by_chain.entry(cid).or_default().push(hid);
    }

    for c in &mut chains {
        if let Some(hops) = hops_by_chain.remove(&c.id) {
            c.hop_host_ids = hops;
        }
    }
    Ok(chains)
}

fn load_single_host_chain_with_conn(conn: &Connection, id: &str) -> FlipResult<HostChainRecord> {
    let mut chain = conn
        .query_row(
            "SELECT id, label, created_at, updated_at FROM host_chains WHERE id = ?1",
            params![id],
            |r| {
                Ok(HostChainRecord {
                    id: r.get(0)?,
                    label: r.get(1)?,
                    hop_host_ids: Vec::new(),
                    created_at: r.get(2)?,
                    updated_at: r.get(3)?,
                })
            },
        )
        .optional()
        .map_err(|e| FlipError::Storage(e.to_string()))?
        .ok_or_else(|| FlipError::NotFound(format!("host chain not found: {id}")))?;

    let mut hop_stmt = conn
        .prepare("SELECT host_id FROM host_chain_hops WHERE chain_id = ?1 ORDER BY seq ASC")
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    chain.hop_host_ids = hop_stmt
        .query_map(params![id], |r| r.get(0))
        .map_err(|e| FlipError::Storage(e.to_string()))?
        .collect::<Result<Vec<String>, _>>()
        .map_err(|e| FlipError::Storage(e.to_string()))?;

    Ok(chain)
}

fn load_snippets_with_conn(conn: &Connection) -> FlipResult<Vec<SnippetRecord>> {
    let mut stmt = conn
        .prepare(
            "SELECT id, label, script, folder, confirm_before_run, created_at, updated_at
             FROM snippets ORDER BY COALESCE(folder, '') ASC, label ASC",
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    let mut out: Vec<SnippetRecord> = stmt
        .query_map([], |r| {
            Ok(SnippetRecord {
                id: r.get(0)?,
                label: r.get(1)?,
                script: r.get(2)?,
                folder: r.get(3)?,
                confirm_before_run: r.get::<_, i64>(4).unwrap_or(0) != 0,
                tags: Vec::new(),
                created_at: r.get(5)?,
                updated_at: r.get(6)?,
            })
        })
        .map_err(|e| FlipError::Storage(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| FlipError::Storage(e.to_string()))?;

    // Single batched query for all snippet tags (eliminates N+1 tag queries)
    let mut tags_by_snippet: HashMap<String, Vec<String>> = HashMap::new();
    let mut tag_stmt = conn
        .prepare(
            "SELECT st.snippet_id, t.name FROM snippet_tags st
             INNER JOIN tags t ON t.id = st.tag_id
             ORDER BY st.snippet_id ASC, t.name ASC",
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    let trows = tag_stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    for tr in trows {
        let (sid, tname) = tr.map_err(|e| FlipError::Storage(e.to_string()))?;
        tags_by_snippet.entry(sid).or_default().push(tname);
    }

    for snip in &mut out {
        if let Some(tags) = tags_by_snippet.remove(&snip.id) {
            snip.tags = tags;
        }
    }
    Ok(out)
}

fn load_single_snippet_with_conn(conn: &Connection, id: &str) -> FlipResult<SnippetRecord> {
    let mut snip = conn
        .query_row(
            "SELECT id, label, script, folder, confirm_before_run, created_at, updated_at
             FROM snippets WHERE id = ?1",
            params![id],
            |r| {
                Ok(SnippetRecord {
                    id: r.get(0)?,
                    label: r.get(1)?,
                    script: r.get(2)?,
                    folder: r.get(3)?,
                    confirm_before_run: r.get::<_, i64>(4).unwrap_or(0) != 0,
                    tags: Vec::new(),
                    created_at: r.get(5)?,
                    updated_at: r.get(6)?,
                })
            },
        )
        .optional()
        .map_err(|e| FlipError::Storage(e.to_string()))?
        .ok_or_else(|| FlipError::NotFound(format!("snippet not found: {id}")))?;

    let mut tag_stmt = conn
        .prepare(
            "SELECT t.name FROM tags t
             INNER JOIN snippet_tags st ON st.tag_id = t.id
             WHERE st.snippet_id = ?1 ORDER BY t.name ASC",
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    snip.tags = tag_stmt
        .query_map(params![id], |r| r.get(0))
        .map_err(|e| FlipError::Storage(e.to_string()))?
        .collect::<Result<Vec<String>, _>>()
        .map_err(|e| FlipError::Storage(e.to_string()))?;

    Ok(snip)
}

impl Store {
    // =========================================================================
    // Groups (with cycle detection & depth <= 16, §7.5)
    // =========================================================================

    pub fn list_groups(&self) -> FlipResult<Vec<GroupRecord>> {
        if let Some(ref cached) = self.entity_cache.read().unwrap().groups {
            return Ok(cached.list().to_vec());
        }
        let conn = self.conn.lock().unwrap();
        if let Some(ref cached) = self.entity_cache.read().unwrap().groups {
            return Ok(cached.list().to_vec());
        }
        let out = load_groups_with_conn(&conn)?;
        let indexed = IndexedCache::from_ordered(out.clone(), |g| g.id.as_str());
        self.entity_cache.write().unwrap().groups = Some(indexed);
        Ok(out)
    }

    pub fn save_group(&self, input: &GroupInput) -> FlipResult<GroupRecord> {
        let label = input.label.trim();
        if label.is_empty() {
            return Err(FlipError::InvalidArgument("group label cannot be empty".into()));
        }
        if let Some(ref tmux_cfg) = input.ssh_config.tmux {
            crate::tmux::validate_tmux_host_config(tmux_cfg)?;
        }
        let id = input.id.clone().unwrap_or_else(new_uuid_v7);
        let parent_id = input
            .parent_group_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        // Enforce cycle detection & max hierarchy depth <= 16 (§7.5)
        if let Some(ref pid) = parent_id {
            if pid == &id {
                return Err(FlipError::Constraint("group cannot be its own parent".into()));
            }
            let conn = self.conn.lock().unwrap();
            let mut cursor = Some(pid.clone());
            let mut visited = HashSet::new();
            visited.insert(id.clone());
            let mut depth = 1usize;

            while let Some(cur) = cursor {
                if !visited.insert(cur.clone()) {
                    return Err(FlipError::Constraint(
                        "group hierarchy cycle detected".into(),
                    ));
                }
                if depth > MAX_GROUP_DEPTH {
                    return Err(FlipError::Constraint(format!(
                        "group hierarchy exceeds maximum depth of {MAX_GROUP_DEPTH}"
                    )));
                }
                let next_parent: Option<Option<String>> = conn
                    .query_row(
                        "SELECT parent_group_id FROM groups WHERE id = ?1",
                        params![cur],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                match next_parent {
                    Some(p) => {
                        cursor = p;
                        depth += 1;
                    }
                    None => {
                        return Err(FlipError::NotFound(format!("parent group not found: {cur}")));
                    }
                }
            }
        }

        let cfg_json = serde_json::to_string(&input.ssh_config)
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let now = now_iso_utc();

        let new_login_pw_enc: Option<Option<Vec<u8>>> = if input.clear_password {
            Some(None)
        } else if let Some(ref pw) = input.password {
            let dek = self.require_dek()?;
            Some(Some(encrypt_db_field(
                &dek,
                "groups",
                &id,
                "password_enc",
                pw.as_bytes(),
            )?))
        } else {
            None
        };

        let new_pw_enc: Option<Option<Vec<u8>>> = if input.clear_proxy_password {
            Some(None)
        } else if let Some(ref pw) = input.proxy_password {
            let dek = self.require_dek()?;
            Some(Some(encrypt_db_field(
                &dek,
                "groups",
                &id,
                "proxy_password_enc",
                pw.as_bytes(),
            )?))
        } else {
            None
        };

        let env_str = input.environment.map(|e| e.as_str());
        let prot_str = input.protection_mode.map(|p| p.as_str());

        {
            let conn = self.conn.lock().unwrap();
            let exists: bool = conn
                .query_row("SELECT 1 FROM groups WHERE id = ?1", params![id], |_| Ok(true))
                .optional()
                .map_err(|e| FlipError::Storage(e.to_string()))?
                .unwrap_or(false);

            if exists {
                match new_pw_enc {
                    Some(pw_opt) => {
                        conn.execute(
                            "UPDATE groups SET label = ?1, parent_group_id = ?2, environment = ?3, protection_mode = ?4, ssh_config_json = ?5, proxy_password_enc = ?6, updated_at = ?7 WHERE id = ?8",
                            params![label, parent_id, env_str, prot_str, cfg_json, pw_opt, now, id],
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    }
                    None => {
                        conn.execute(
                            "UPDATE groups SET label = ?1, parent_group_id = ?2, environment = ?3, protection_mode = ?4, ssh_config_json = ?5, updated_at = ?6 WHERE id = ?7",
                            params![label, parent_id, env_str, prot_str, cfg_json, now, id],
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    }
                }
                if let Some(login_pw_opt) = new_login_pw_enc {
                    conn.execute(
                        "UPDATE groups SET password_enc = ?1, updated_at = ?2 WHERE id = ?3",
                        params![login_pw_opt, now, id],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
            } else {
                let pw_opt = new_pw_enc.flatten();
                let login_pw_opt = new_login_pw_enc.flatten();
                conn.execute(
                    "INSERT INTO groups (id, label, parent_group_id, environment, protection_mode, ssh_config_json, password_enc, proxy_password_enc, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                    params![id, label, parent_id, env_str, prot_str, cfg_json, login_pw_opt, pw_opt, now],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            }
            // Atomically invalidate groups & hosts (inherited governance may have changed)
            // and reload groups while still holding `conn`.
            let groups = load_groups_with_conn(&conn)?;
            let indexed = IndexedCache::from_ordered(groups, |g| g.id.as_str());
            let saved = indexed
                .get(&id)
                .cloned()
                .ok_or_else(|| FlipError::Storage("failed to reload saved group".into()))?;
            let mut cache = self.entity_cache.write().unwrap();
            cache.invalidate_groups_and_hosts();
            cache.groups = Some(indexed);
            return Ok(saved);
        }
    }

    pub fn delete_group(&self, group_id: &str) -> FlipResult<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.execute(
            "DELETE FROM ops_knowledge WHERE scope_type = 'group' AND scope_id = ?1",
            params![group_id],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.execute("DELETE FROM groups WHERE id = ?1", params![group_id])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.commit()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        self.entity_cache.write().unwrap().invalidate_groups_and_hosts();
        Ok(())
    }

    /// Clear selected host-level credential overrides for all member hosts of `group_id`
    /// (and optionally descendant subgroups) so they uniformly inherit group-level settings.
    pub fn apply_group_defaults_to_members(
        &self,
        group_id: &str,
        include_subgroups: bool,
        clear_username: bool,
        clear_ssh_key: bool,
        clear_identity: bool,
        clear_password: bool,
    ) -> FlipResult<usize> {
        if !clear_username && !clear_ssh_key && !clear_identity && !clear_password {
            return Ok(0);
        }
        let all_groups = self.list_groups()?;
        let mut target_gids = HashSet::new();
        target_gids.insert(group_id.to_string());
        if include_subgroups {
            let mut changed = true;
            while changed {
                changed = false;
                for g in &all_groups {
                    if let Some(ref pid) = g.parent_group_id
                        && target_gids.contains(pid)
                        && target_gids.insert(g.id.clone())
                    {
                        changed = true;
                    }
                }
            }
        }

        let all_hosts = self.list_hosts()?;
        let now = now_iso_utc();
        let mut updated = 0usize;
        let conn = self.conn.lock().unwrap();
        for h in all_hosts {
            let Some(ref gid) = h.group_id else {
                continue;
            };
            if !target_gids.contains(gid) {
                continue;
            }
            let mut cfg = h.ssh_config.clone();
            let mut dirty = false;
            if clear_username && cfg.username.is_some() {
                cfg.username = None;
                dirty = true;
            }
            if clear_ssh_key && cfg.ssh_key_id.is_some() {
                cfg.ssh_key_id = None;
                dirty = true;
            }
            if clear_identity && cfg.identity_id.is_some() {
                cfg.identity_id = None;
                dirty = true;
            }
            let wipe_pw = clear_password && h.has_password;
            if dirty || wipe_pw {
                let cfg_json =
                    serde_json::to_string(&cfg).map_err(|e| FlipError::Storage(e.to_string()))?;
                if wipe_pw {
                    conn.execute(
                        "UPDATE hosts SET ssh_config_json = ?1, password_enc = NULL, updated_at = ?2 WHERE id = ?3",
                        params![cfg_json, now, h.id],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                } else {
                    conn.execute(
                        "UPDATE hosts SET ssh_config_json = ?1, updated_at = ?2 WHERE id = ?3",
                        params![cfg_json, now, h.id],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
                updated += 1;
            }
        }
        if updated > 0 {
            self.entity_cache.write().unwrap().invalidate_hosts();
        }
        Ok(updated)
    }

    // =========================================================================
    // Hosts + Tags + Inheritance Merge (Host -> Group -> Global Defaults)
    // =========================================================================

    fn ensure_hosts_loaded_with_conn(&self, conn: &Connection) -> FlipResult<()> {
        if self.entity_cache.read().unwrap().hosts.is_some() {
            return Ok(());
        }
        let cached_groups = self
            .entity_cache
            .read()
            .unwrap()
            .groups
            .as_ref()
            .map(|g| g.list().to_vec());
        let (groups_vec, loaded_groups_fresh) = match cached_groups {
            Some(g) => (g, false),
            None => (load_groups_with_conn(conn)?, true),
        };
        let hosts = load_hosts_with_conn(conn, &groups_vec)?;
        let indexed_hosts = IndexedCache::from_ordered(hosts, |h| h.id.as_str());
        let mut cache = self.entity_cache.write().unwrap();
        if loaded_groups_fresh && cache.groups.is_none() {
            cache.groups = Some(IndexedCache::from_ordered(groups_vec, |g| g.id.as_str()));
        }
        cache.hosts = Some(indexed_hosts);
        Ok(())
    }

    pub fn list_hosts(&self) -> FlipResult<Vec<HostRecord>> {
        if let Some(ref cached) = self.entity_cache.read().unwrap().hosts {
            return Ok(cached.list().to_vec());
        }
        let conn = self.conn.lock().unwrap();
        self.ensure_hosts_loaded_with_conn(&conn)?;
        Ok(self
            .entity_cache
            .read()
            .unwrap()
            .hosts
            .as_ref()
            .map(|c| c.list().to_vec())
            .unwrap_or_default())
    }

    pub fn list_favorite_host_labels(&self) -> FlipResult<Vec<(String, String)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, label FROM hosts
                 WHERE is_favorite = 1
                 ORDER BY COALESCE(last_used_at, '') DESC, label ASC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut favorites = Vec::new();
        for row in rows {
            favorites.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        favorites.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));
        Ok(favorites)
    }

    pub fn get_host(&self, host_id: &str) -> FlipResult<HostRecord> {
        if let Some(ref cached) = self.entity_cache.read().unwrap().hosts {
            return cached
                .get(host_id)
                .cloned()
                .ok_or_else(|| FlipError::NotFound(format!("host not found: {host_id}")));
        }
        let conn = self.conn.lock().unwrap();
        self.ensure_hosts_loaded_with_conn(&conn)?;
        self.entity_cache
            .read()
            .unwrap()
            .hosts
            .as_ref()
            .and_then(|c| c.get(host_id).cloned())
            .ok_or_else(|| FlipError::NotFound(format!("host not found: {host_id}")))
    }

    pub fn save_host(&self, input: &HostInput) -> FlipResult<HostRecord> {
        let label = input.label.trim();
        let address = input.address.trim();
        if label.is_empty() || address.is_empty() {
            return Err(FlipError::InvalidArgument(
                "host label and address cannot be empty".into(),
            ));
        }
        if input.address.chars().any(char::is_control)
            || address.chars().any(char::is_whitespace)
        {
            return Err(FlipError::InvalidArgument(
                "host address cannot contain whitespace or control characters".into(),
            ));
        }
        if let Some(ref tmux_cfg) = input.ssh_config.tmux {
            crate::tmux::validate_tmux_host_config(tmux_cfg)?;
        }
        let port = if input.port == 0 { 22 } else { input.port };
        let id = input.id.clone().unwrap_or_else(new_uuid_v7);
        let group_id = input
            .group_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let cfg_json = serde_json::to_string(&input.ssh_config)
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let now = now_iso_utc();

        let new_login_pw_enc: Option<Option<Vec<u8>>> = if input.clear_password {
            Some(None)
        } else if let Some(ref pw) = input.password {
            let dek = self.require_dek()?;
            Some(Some(encrypt_db_field(
                &dek,
                "hosts",
                &id,
                "password_enc",
                pw.as_bytes(),
            )?))
        } else {
            None
        };

        let new_pw_enc: Option<Option<Vec<u8>>> = if input.clear_proxy_password {
            Some(None)
        } else if let Some(ref pw) = input.proxy_password {
            let dek = self.require_dek()?;
            Some(Some(encrypt_db_field(
                &dek,
                "hosts",
                &id,
                "proxy_password_enc",
                pw.as_bytes(),
            )?))
        } else {
            None
        };

        let env_str = input.environment.map(|e| e.as_str());
        let prot_str = input.protection_mode.map(|p| p.as_str());
        let is_fav: i64 = if input.is_favorite { 1 } else { 0 };
        let clean_opt = |v: Option<&str>, max_chars: usize| -> Option<String> {
            v.map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.chars().take(max_chars).collect())
        };
        let notes = clean_opt(input.notes.as_deref(), 4096);
        let owner = clean_opt(input.owner.as_deref(), 128);
        let purpose = clean_opt(input.purpose.as_deref(), 256);

        {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn
                .transaction()
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            let exists: bool = tx
                .query_row("SELECT 1 FROM hosts WHERE id = ?1", params![id], |_| Ok(true))
                .optional()
                .map_err(|e| FlipError::Storage(e.to_string()))?
                .unwrap_or(false);

            if exists {
                match new_pw_enc {
                    Some(pw_opt) => {
                        tx.execute(
                            "UPDATE hosts SET label = ?1, address = ?2, port = ?3, group_id = ?4, environment = ?5, protection_mode = ?6, ip_version = ?7,
                                    os_name = ?8, ssh_config_json = ?9, proxy_password_enc = ?10, updated_at = ?11,
                                    is_favorite = ?12, notes = ?13, owner = ?14, purpose = ?15
                             WHERE id = ?16",
                            params![
                                label,
                                address,
                                port as i64,
                                group_id,
                                env_str,
                                prot_str,
                                input.ip_version,
                                input.os_name,
                                cfg_json,
                                pw_opt,
                                now,
                                is_fav,
                                notes,
                                owner,
                                purpose,
                                id
                            ],
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    }
                    None => {
                        tx.execute(
                            "UPDATE hosts SET label = ?1, address = ?2, port = ?3, group_id = ?4, environment = ?5, protection_mode = ?6, ip_version = ?7,
                                    os_name = ?8, ssh_config_json = ?9, updated_at = ?10,
                                    is_favorite = ?11, notes = ?12, owner = ?13, purpose = ?14
                             WHERE id = ?15",
                            params![
                                label,
                                address,
                                port as i64,
                                group_id,
                                env_str,
                                prot_str,
                                input.ip_version,
                                input.os_name,
                                cfg_json,
                                now,
                                is_fav,
                                notes,
                                owner,
                                purpose,
                                id
                            ],
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    }
                }
                if let Some(login_pw_opt) = new_login_pw_enc {
                    tx.execute(
                        "UPDATE hosts SET password_enc = ?1, updated_at = ?2 WHERE id = ?3",
                        params![login_pw_opt, now, id],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
            } else {
                let pw_opt = new_pw_enc.flatten();
                let login_pw_opt = new_login_pw_enc.flatten();
                tx.execute(
                    "INSERT INTO hosts (id, label, address, port, group_id, environment, protection_mode, ip_version, os_name, ssh_config_json, password_enc, proxy_password_enc, created_at, updated_at, is_favorite, notes, owner, purpose)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13, ?14, ?15, ?16, ?17)",
                    params![
                        id,
                        label,
                        address,
                        port as i64,
                        group_id,
                        env_str,
                        prot_str,
                        input.ip_version,
                        input.os_name,
                        cfg_json,
                        login_pw_opt,
                        pw_opt,
                        now,
                        is_fav,
                        notes,
                        owner,
                        purpose
                    ],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            }

            // Replace host tags cleanly
            tx.execute("DELETE FROM host_tags WHERE host_id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            for raw_tag in &input.tags {
                let tag_name = raw_tag.trim();
                if tag_name.is_empty() {
                    continue;
                }
                let tag_id: String = match tx
                    .query_row(
                        "SELECT id FROM tags WHERE name = ?1",
                        params![tag_name],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| FlipError::Storage(e.to_string()))?
                {
                    Some(tid) => tid,
                    None => {
                        let tid = new_uuid_v7();
                        tx.execute(
                            "INSERT INTO tags (id, name) VALUES (?1, ?2)",
                            params![tid, tag_name],
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                        tid
                    }
                };
                tx.execute(
                    "INSERT OR IGNORE INTO host_tags (host_id, tag_id) VALUES (?1, ?2)",
                    params![id, tag_id],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            }
            tx.commit()
                .map_err(|e| FlipError::Storage(e.to_string()))?;

            let cached_groups = self
                .entity_cache
                .read()
                .unwrap()
                .groups
                .as_ref()
                .map(|g| g.list().to_vec());
            let saved = load_single_host_with_conn(&conn, &id, cached_groups.as_deref())?;
            let mut cache = self.entity_cache.write().unwrap();
            if let Some(ref mut hosts_cache) = cache.hosts {
                hosts_cache.upsert(
                    saved.id.clone(),
                    saved.clone(),
                    |h| h.id.as_str(),
                    cmp_host_records,
                );
            }
            return Ok(saved);
        }
    }

    pub fn touch_host_last_used(&self, host_id: &str) -> FlipResult<()> {
        let now = now_iso_utc();
        let conn = self.conn.lock().unwrap();
        let changed = conn
            .execute(
                "UPDATE hosts SET last_used_at = ?1 WHERE id = ?2",
                params![now, host_id],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if changed > 0 {
            let mut cache = self.entity_cache.write().unwrap();
            if let Some(ref mut hosts_cache) = cache.hosts
                && let Some(mut host) = hosts_cache.get(host_id).cloned()
            {
                host.last_used_at = Some(now);
                hosts_cache.upsert(
                    host.id.clone(),
                    host,
                    |h| h.id.as_str(),
                    cmp_host_records,
                );
            }
        }
        Ok(())
    }

    pub fn delete_host(&self, host_id: &str) -> FlipResult<()> {
        let mut conn = self.conn.lock().unwrap();
        let chains: Vec<String> = {
            let mut stmt = conn
                .prepare(
                    "SELECT hc.label FROM host_chains hc
                     INNER JOIN host_chain_hops hch ON hch.chain_id = hc.id
                     WHERE hch.host_id = ?1",
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            stmt.query_map(params![host_id], |r| r.get(0))
                .map_err(|e| FlipError::Storage(e.to_string()))?
                .filter_map(Result::ok)
                .collect()
        };
        if !chains.is_empty() {
            return Err(FlipError::Constraint(format!(
                "cannot delete host while referenced by jump chain(s): {}",
                chains.join(", ")
            )));
        }
        let tx = conn
            .transaction()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.execute(
            "DELETE FROM ops_knowledge WHERE scope_type = 'host' AND scope_id = ?1",
            params![host_id],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.execute("DELETE FROM hosts WHERE id = ?1", params![host_id])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.commit()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if let Some(ref mut hosts_cache) = self.entity_cache.write().unwrap().hosts {
            hosts_cache.remove(host_id);
        }
        Ok(())
    }

    /// Resolve Host -> Group -> Parent Group ... -> Global Defaults with per-field provenance (§6.2/§7.5).
    pub fn resolve_merged_host_config(&self, host_id: &str) -> FlipResult<MergedHostConfig> {
        let host = self.get_host(host_id)?;
        let global = self.get_settings()?.ssh;

        // Build ancestor chain: nearest group first (indexed PK lookups, bounded by MAX_GROUP_DEPTH)
        let chain: Vec<GroupRecord> = {
            let conn = self.conn.lock().unwrap();
            load_group_ancestors(&conn, host.group_id.as_deref(), None)?
        };

        let mut sources = BTreeMap::new();

        macro_rules! merge_opt {
            ($field:ident, $name:expr) => {{
                if host.ssh_config.$field.is_some() {
                    sources.insert($name.to_string(), "host".to_string());
                    host.ssh_config.$field.clone()
                } else {
                    let mut found = None;
                    for g in &chain {
                        if g.ssh_config.$field.is_some() {
                            sources.insert($name.to_string(), format!("group:{}", g.label));
                            found = g.ssh_config.$field.clone();
                            break;
                        }
                    }
                    if found.is_none() {
                        sources.insert($name.to_string(), "default".to_string());
                    }
                    found
                }
            }};
        }

        let mut username = merge_opt!(username, "username");
        let identity_id = merge_opt!(identity_id, "identityId");
        let mut ssh_key_id = merge_opt!(ssh_key_id, "sshKeyId");
        let host_key_alias = merge_opt!(host_key_alias, "hostKeyAlias");
        let host_chain_id = merge_opt!(host_chain_id, "hostChainId");
        let proxy = merge_opt!(proxy, "proxy");
        let proxy_command = merge_opt!(proxy_command, "proxyCommand").and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(trimmed.to_string())
            }
        });
        let charset = merge_opt!(charset, "charset");
        let startup_snippet_id = merge_opt!(startup_snippet_id, "startupSnippetId");
        let identity_agent = merge_opt!(identity_agent, "identityAgent");
        let mosh = merge_opt!(mosh, "mosh");
        let tmux = merge_opt!(tmux, "tmux");

        // Resolve direct login password inheritance: Host -> Host Identity -> Group -> Group Identity -> Ancestors
        let mut referenced_identity_ids = HashSet::new();
        if let Some(ref iid) = identity_id {
            referenced_identity_ids.insert(iid.clone());
        }
        if let Some(ref iid) = host.ssh_config.identity_id {
            referenced_identity_ids.insert(iid.clone());
        }
        for g in &chain {
            if let Some(ref iid) = g.ssh_config.identity_id {
                referenced_identity_ids.insert(iid.clone());
            }
        }
        let mut identities_by_id: BTreeMap<String, IdentityRecord> = BTreeMap::new();
        for iid in referenced_identity_ids {
            if let Ok(ident) = self.get_identity(&iid) {
                identities_by_id.insert(ident.id.clone(), ident);
            }
        }

        if let Some(ref iid) = identity_id
            && let Some(ident) = identities_by_id.get(iid)
        {
            if username.is_none() && !ident.username.is_empty() {
                username = Some(ident.username.clone());
                let origin = sources
                    .get("identityId")
                    .cloned()
                    .unwrap_or_else(|| "identity".to_string());
                sources.insert("username".into(), format!("{origin}:identity"));
            }
            if ssh_key_id.is_none() && ident.ssh_key_id.is_some() {
                ssh_key_id = ident.ssh_key_id.clone();
                let origin = sources
                    .get("identityId")
                    .cloned()
                    .unwrap_or_else(|| "identity".to_string());
                sources.insert("sshKeyId".into(), format!("{origin}:identity"));
            }
        }

        let (has_password, password_source_table) = if host.has_password {
            sources.insert("password".into(), "host".into());
            (true, Some(("hosts".to_string(), host.id.clone())))
        } else if let Some(ref iid) = host.ssh_config.identity_id
            && identities_by_id.get(iid).is_some_and(|i| i.has_password)
        {
            sources.insert("password".into(), "host:identity".into());
            (true, Some(("identities".to_string(), iid.clone())))
        } else {
            let mut found = (false, None);
            for g in &chain {
                if g.has_password {
                    sources.insert("password".into(), format!("group:{}", g.label));
                    found = (true, Some(("groups".to_string(), g.id.clone())));
                    break;
                }
                if let Some(ref iid) = g.ssh_config.identity_id
                    && identities_by_id.get(iid).is_some_and(|i| i.has_password)
                {
                    sources.insert("password".into(), format!("group:{}:identity", g.label));
                    found = (true, Some(("identities".to_string(), iid.clone())));
                    break;
                }
            }
            found
        };

        // IdentitiesOnly defaults to true when an explicit key/identity is configured (§6.2)
        let has_explicit_key = ssh_key_id.is_some() || identity_id.is_some();
        let identities_only = merge_opt!(identities_only, "identitiesOnly").unwrap_or(has_explicit_key);
        let agent_forwarding = merge_opt!(agent_forwarding, "agentForwarding").unwrap_or(false);
        let strict_host_key_checking = merge_opt!(strict_host_key_checking, "strictHostKeyChecking")
            .unwrap_or(global.strict_host_key_checking);
        let keepalive_interval_secs = merge_opt!(keepalive_interval_secs, "keepaliveIntervalSecs")
            .unwrap_or(global.keepalive_interval_secs);
        let keepalive_count_max = merge_opt!(keepalive_count_max, "keepaliveCountMax")
            .unwrap_or(global.keepalive_count_max);
        let auto_reconnect = merge_opt!(auto_reconnect, "autoReconnect").unwrap_or(global.auto_reconnect);

        let (has_proxy_password, proxy_password_source_table) = if host.has_proxy_password {
            sources.insert("proxyPassword".into(), "host".into());
            (true, Some(("hosts".to_string(), host.id.clone())))
        } else {
            let mut found = (false, None);
            for g in &chain {
                if g.has_proxy_password {
                    sources.insert("proxyPassword".into(), format!("group:{}", g.label));
                    found = (true, Some(("groups".to_string(), g.id.clone())));
                    break;
                }
            }
            found
        };

        // Merge env_variables: ancestor group first, host overrides duplicate keys
        let mut env_map = BTreeMap::new();
        for g in chain.iter().rev() {
            for (k, v) in &g.ssh_config.env_variables {
                env_map.insert(k.clone(), v.clone());
            }
        }
        for (k, v) in &host.ssh_config.env_variables {
            env_map.insert(k.clone(), v.clone());
        }

        let governance =
            resolve_governance_from_chain(host.environment, host.protection_mode, &chain);
        sources.insert("environment".into(), governance.environment_source);
        sources.insert("protectionMode".into(), governance.protection_source);

        Ok(MergedHostConfig {
            host_id: host.id,
            label: host.label,
            address: host.address,
            port: host.port,
            username,
            identity_id,
            ssh_key_id,
            has_password,
            password_source_table,
            identities_only,
            agent_forwarding,
            strict_host_key_checking,
            host_key_alias,
            host_chain_id,
            proxy,
            proxy_command,
            has_proxy_password,
            proxy_password_source_table,
            keepalive_interval_secs,
            keepalive_count_max,
            auto_reconnect,
            env_variables: env_map.into_iter().collect(),
            charset,
            startup_snippet_id,
            identity_agent,
            mosh,
            tmux,
            environment: governance.environment,
            protection_mode: governance.protection_mode,
            field_sources: sources,
        })
    }

    /// Resolve effective `(environment, protection_mode)` for a saved host by walking
    /// `Host -> nearest ancestor Group -> ... -> Unknown / Standard`.
    pub fn resolve_host_governance(&self, host_id: &str) -> FlipResult<ResolvedHostGovernance> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(Option<String>, Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT group_id, environment, protection_mode FROM hosts WHERE id = ?1",
                params![host_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let Some((group_id, env_raw, prot_raw)) = row else {
            return Err(FlipError::NotFound(format!("host not found: {host_id}")));
        };
        let host_env = HostEnvironment::from_db_str(env_raw.as_deref());
        let host_prot = HostProtectionMode::from_db_str(prot_raw.as_deref());
        resolve_governance_by_walking_ancestors(&conn, host_env, host_prot, group_id.as_deref(), None)
    }

    /// Resolve effective `(environment, protection_mode)` for a group (walking ancestor groups).
    pub fn resolve_group_governance(&self, group_id: &str) -> FlipResult<ResolvedHostGovernance> {
        let conn = self.conn.lock().unwrap();
        let Some(g) = load_group_row_by_id(&conn, group_id)? else {
            return Err(FlipError::NotFound(format!("group not found: {group_id}")));
        };
        resolve_governance_by_walking_ancestors(
            &conn,
            g.environment,
            g.protection_mode,
            g.parent_group_id.as_deref(),
            Some(&g.id),
        )
    }

    /// Return all hosts whose `environment` is `NULL` and whose ancestor group chain also has no
    /// explicit `environment`, along with word-boundary environment suggestions for the one-time
    /// migration wizard.
    pub fn list_unclassified_hosts_with_suggestions(&self) -> FlipResult<Vec<HostEnvSuggestion>> {
        let groups = self.list_groups()?;
        let groups_by_id: BTreeMap<String, GroupRecord> = groups
            .iter()
            .cloned()
            .map(|g| (g.id.clone(), g))
            .collect();

        // Build readable group path map (`parent/child`)
        let mut group_paths: BTreeMap<String, String> = BTreeMap::new();
        for g in &groups {
            let mut parts = vec![g.label.clone()];
            let mut cur = g.parent_group_id.as_deref();
            let mut seen = HashSet::new();
            seen.insert(g.id.as_str());
            while let Some(pid) = cur {
                if !seen.insert(pid) || seen.len() > MAX_GROUP_DEPTH + 1 {
                    break;
                }
                if let Some(p) = groups_by_id.get(pid) {
                    parts.push(p.label.clone());
                    cur = p.parent_group_id.as_deref();
                } else {
                    break;
                }
            }
            parts.reverse();
            group_paths.insert(g.id.clone(), parts.join("/"));
        }

        let hosts = self.list_hosts()?;
        let mut out = Vec::new();
        for h in hosts {
            let gov = resolve_governance_from_groups(
                h.environment,
                h.protection_mode,
                h.group_id.as_deref(),
                &groups_by_id,
            );
            if !gov.is_unclassified {
                continue;
            }
            let gpath = h
                .group_id
                .as_deref()
                .and_then(|gid| group_paths.get(gid))
                .cloned();
            let hay = format!(
                "{} {} {}",
                h.label,
                gpath.as_deref().unwrap_or(""),
                h.tags.join(" ")
            );
            let suggested = suggest_environment_from_text(&hay);
            let (suggested_environment, reason) = match suggested {
                Some(env) => (
                    env,
                    format!("matched word-boundary hint -> {}", env.as_str()),
                ),
                None => (
                    HostEnvironment::Unknown,
                    "no explicit environment hint (kept conservative as unknown)".into(),
                ),
            };
            out.push(HostEnvSuggestion {
                host_id: h.id,
                label: h.label,
                address: h.address,
                group_id: h.group_id,
                group_path: gpath,
                tags: h.tags,
                suggested_environment,
                reason,
            });
        }
        Ok(out)
    }

    /// Batch-confirm explicit `environment` (and optionally `protection_mode`) for multiple hosts
    /// inside a single SQLite transaction.
    pub fn batch_update_host_governance(
        &self,
        items: &[HostGovernanceUpdateItem],
    ) -> FlipResult<usize> {
        if items.is_empty() {
            return Ok(0);
        }
        let now = now_iso_utc();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut updated = 0usize;
        for item in items {
            let hid = item.host_id.trim();
            if hid.is_empty() {
                continue;
            }
            let env_str = item.environment.map(|e| e.as_str());
            let changed = if let Some(prot) = item.protection_mode {
                tx.execute(
                    "UPDATE hosts SET environment = ?1, protection_mode = ?2, updated_at = ?3 WHERE id = ?4",
                    params![env_str, prot.as_str(), now, hid],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?
            } else {
                tx.execute(
                    "UPDATE hosts SET environment = ?1, updated_at = ?2 WHERE id = ?3",
                    params![env_str, now, hid],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?
            };
            updated += changed;
        }
        tx.commit()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if updated > 0 {
            self.entity_cache.write().unwrap().invalidate_hosts();
        }
        Ok(updated)
    }

    pub fn toggle_host_favorite(&self, host_id: &str, is_favorite: bool) -> FlipResult<HostRecord> {
        let now = now_iso_utc();
        let fav_val: i64 = if is_favorite { 1 } else { 0 };
        let conn = self.conn.lock().unwrap();
        let changed = conn
            .execute(
                "UPDATE hosts SET is_favorite = ?1, updated_at = ?2 WHERE id = ?3",
                params![fav_val, now, host_id],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if changed == 0 {
            return Err(FlipError::NotFound(format!("host not found: {host_id}")));
        }
        {
            let mut cache = self.entity_cache.write().unwrap();
            if let Some(ref mut hosts_cache) = cache.hosts
                && let Some(mut host) = hosts_cache.get(host_id).cloned()
            {
                host.is_favorite = is_favorite;
                host.updated_at = now;
                hosts_cache.upsert(
                    host.id.clone(),
                    host.clone(),
                    |h| h.id.as_str(),
                    cmp_host_records,
                );
                return Ok(host);
            }
        }
        let cached_groups = self
            .entity_cache
            .read()
            .unwrap()
            .groups
            .as_ref()
            .map(|g| g.list().to_vec());
        load_single_host_with_conn(&conn, host_id, cached_groups.as_deref())
    }

    pub fn batch_update_host_tags(
        &self,
        host_ids: &[String],
        add_tags: &[String],
        remove_tags: &[String],
    ) -> FlipResult<usize> {
        if host_ids.is_empty() || (add_tags.is_empty() && remove_tags.is_empty()) {
            return Ok(0);
        }
        let clean_add: Vec<String> = add_tags
            .iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        let clean_remove: Vec<String> = remove_tags
            .iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        if clean_add.is_empty() && clean_remove.is_empty() {
            return Ok(0);
        }

        let now = now_iso_utc();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| FlipError::Storage(e.to_string()))?;

        // Resolve/create tag IDs for additions
        let mut add_tag_ids = Vec::with_capacity(clean_add.len());
        for tag_name in &clean_add {
            let tid: String = match tx
                .query_row(
                    "SELECT id FROM tags WHERE name = ?1",
                    params![tag_name],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| FlipError::Storage(e.to_string()))?
            {
                Some(id) => id,
                None => {
                    let id = new_uuid_v7();
                    tx.execute(
                        "INSERT INTO tags (id, name) VALUES (?1, ?2)",
                        params![id, tag_name],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                    id
                }
            };
            add_tag_ids.push(tid);
        }

        let mut remove_tag_ids = Vec::new();
        for tag_name in &clean_remove {
            if let Some(id) = tx
                .query_row(
                    "SELECT id FROM tags WHERE name = ?1",
                    params![tag_name],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| FlipError::Storage(e.to_string()))?
            {
                remove_tag_ids.push(id);
            }
        }

        let mut touched_hosts = 0usize;
        for raw_hid in host_ids {
            let hid = raw_hid.trim();
            if hid.is_empty() {
                continue;
            }
            let exists: bool = tx
                .query_row("SELECT 1 FROM hosts WHERE id = ?1", params![hid], |_| Ok(true))
                .optional()
                .map_err(|e| FlipError::Storage(e.to_string()))?
                .unwrap_or(false);
            if !exists {
                continue;
            }
            for tid in &remove_tag_ids {
                tx.execute(
                    "DELETE FROM host_tags WHERE host_id = ?1 AND tag_id = ?2",
                    params![hid, tid],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            }
            for tid in &add_tag_ids {
                tx.execute(
                    "INSERT OR IGNORE INTO host_tags (host_id, tag_id) VALUES (?1, ?2)",
                    params![hid, tid],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            }
            tx.execute(
                "UPDATE hosts SET updated_at = ?1 WHERE id = ?2",
                params![now, hid],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            touched_hosts += 1;
        }

        tx.commit()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if touched_hosts > 0 {
            self.entity_cache.write().unwrap().invalidate_hosts();
        }
        Ok(touched_hosts)
    }

    pub fn decrypt_entity_password(
        &self,
        table: &str,
        row_id: &str,
    ) -> FlipResult<Option<Zeroizing<String>>> {
        if table != "hosts" && table != "groups" {
            return Err(FlipError::InvalidArgument("invalid login password table".into()));
        }
        let dek = self.require_dek()?;
        let sql = format!("SELECT password_enc FROM {table} WHERE id = ?1");
        let conn = self.conn.lock().unwrap();
        let blob: Option<Option<Vec<u8>>> = conn
            .query_row(&sql, params![row_id], |r| r.get(0))
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        match blob.flatten() {
            Some(ct) => {
                let pt = decrypt_db_field(&dek, table, row_id, "password_enc", &ct)?;
                let s = String::from_utf8(pt.to_vec())
                    .map_err(|_| FlipError::Crypto("invalid UTF-8 login password".into()))?;
                Ok(Some(Zeroizing::new(s)))
            }
            None => Ok(None),
        }
    }

    pub fn decrypt_proxy_password(
        &self,
        table: &str,
        row_id: &str,
    ) -> FlipResult<Option<Zeroizing<String>>> {
        if table != "hosts" && table != "groups" {
            return Err(FlipError::InvalidArgument("invalid proxy password table".into()));
        }
        let dek = self.require_dek()?;
        let sql = format!("SELECT proxy_password_enc FROM {table} WHERE id = ?1");
        let conn = self.conn.lock().unwrap();
        let blob: Option<Option<Vec<u8>>> = conn
            .query_row(&sql, params![row_id], |r| r.get(0))
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        match blob.flatten() {
            Some(ct) => {
                let pt = decrypt_db_field(&dek, table, row_id, "proxy_password_enc", &ct)?;
                let s = String::from_utf8(pt.to_vec())
                    .map_err(|_| FlipError::Crypto("invalid UTF-8 proxy password".into()))?;
                Ok(Some(Zeroizing::new(s)))
            }
            None => Ok(None),
        }
    }

    // =========================================================================
    // Identities
    // =========================================================================

    pub fn list_identities(&self) -> FlipResult<Vec<IdentityRecord>> {
        if let Some(ref cached) = self.entity_cache.read().unwrap().identities {
            return Ok(cached.list().to_vec());
        }
        let conn = self.conn.lock().unwrap();
        if let Some(ref cached) = self.entity_cache.read().unwrap().identities {
            return Ok(cached.list().to_vec());
        }
        let out = load_identities_with_conn(&conn)?;
        let indexed = IndexedCache::from_ordered(out.clone(), |i| i.id.as_str());
        self.entity_cache.write().unwrap().identities = Some(indexed);
        Ok(out)
    }

    pub fn get_identity(&self, id: &str) -> FlipResult<IdentityRecord> {
        if let Some(ref cached) = self.entity_cache.read().unwrap().identities {
            return cached
                .get(id)
                .cloned()
                .ok_or_else(|| FlipError::NotFound(format!("identity not found: {id}")));
        }
        let conn = self.conn.lock().unwrap();
        if self.entity_cache.read().unwrap().identities.is_none() {
            let out = load_identities_with_conn(&conn)?;
            let indexed = IndexedCache::from_ordered(out, |i| i.id.as_str());
            self.entity_cache.write().unwrap().identities = Some(indexed);
        }
        self.entity_cache
            .read()
            .unwrap()
            .identities
            .as_ref()
            .and_then(|c| c.get(id).cloned())
            .ok_or_else(|| FlipError::NotFound(format!("identity not found: {id}")))
    }

    pub fn save_identity(&self, input: &IdentityInput) -> FlipResult<IdentityRecord> {
        let label = input.label.trim();
        let username = input.username.trim();
        if label.is_empty() || username.is_empty() {
            return Err(FlipError::InvalidArgument(
                "identity label and username cannot be empty".into(),
            ));
        }
        let id = input.id.clone().unwrap_or_else(new_uuid_v7);
        let ssh_key_id = input
            .ssh_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let now = now_iso_utc();

        let new_pw_enc: Option<Option<Vec<u8>>> = if input.clear_password {
            Some(None)
        } else if let Some(ref pw) = input.password {
            let dek = self.require_dek()?;
            Some(Some(encrypt_db_field(
                &dek,
                "identities",
                &id,
                "password_enc",
                pw.as_bytes(),
            )?))
        } else {
            None
        };

        {
            let conn = self.conn.lock().unwrap();
            let exists: bool = conn
                .query_row("SELECT 1 FROM identities WHERE id = ?1", params![id], |_| Ok(true))
                .optional()
                .map_err(|e| FlipError::Storage(e.to_string()))?
                .unwrap_or(false);
            if exists {
                match new_pw_enc {
                    Some(pw_opt) => {
                        conn.execute(
                            "UPDATE identities SET label = ?1, username = ?2, password_enc = ?3, ssh_key_id = ?4, updated_at = ?5 WHERE id = ?6",
                            params![label, username, pw_opt, ssh_key_id, now, id],
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    }
                    None => {
                        conn.execute(
                            "UPDATE identities SET label = ?1, username = ?2, ssh_key_id = ?3, updated_at = ?4 WHERE id = ?5",
                            params![label, username, ssh_key_id, now, id],
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    }
                }
            } else {
                let pw_opt = new_pw_enc.flatten();
                conn.execute(
                    "INSERT INTO identities (id, label, username, password_enc, ssh_key_id, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                    params![id, label, username, pw_opt, ssh_key_id, now],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            }
            let saved = load_single_identity_with_conn(&conn, &id)?;
            if let Some(ref mut ids_cache) = self.entity_cache.write().unwrap().identities {
                ids_cache.upsert(
                    saved.id.clone(),
                    saved.clone(),
                    |i| i.id.as_str(),
                    cmp_identity_records,
                );
            }
            return Ok(saved);
        }
    }

    pub fn delete_identity(&self, id: &str) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM identities WHERE id = ?1", params![id])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if let Some(ref mut ids_cache) = self.entity_cache.write().unwrap().identities {
            ids_cache.remove(id);
        }
        Ok(())
    }

    pub fn decrypt_identity_password(&self, id: &str) -> FlipResult<Option<Zeroizing<String>>> {
        let dek = self.require_dek()?;
        let conn = self.conn.lock().unwrap();
        let blob: Option<Option<Vec<u8>>> = conn
            .query_row(
                "SELECT password_enc FROM identities WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        match blob.flatten() {
            Some(ct) => {
                let pt = decrypt_db_field(&dek, "identities", id, "password_enc", &ct)?;
                let s = String::from_utf8(pt.to_vec())
                    .map_err(|_| FlipError::Crypto("invalid UTF-8 identity password".into()))?;
                Ok(Some(Zeroizing::new(s)))
            }
            None => Ok(None),
        }
    }

    // =========================================================================
    // SSH Keys (embedded vs file_ref) & Key Generation + Certificates
    // =========================================================================

    pub fn list_ssh_keys(&self) -> FlipResult<Vec<SshKeyRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, label, key_type, storage_mode, public_key, private_key_path,
                        private_key_enc IS NOT NULL, passphrase_enc IS NOT NULL, is_encrypted,
                        created_at, updated_at
                 FROM ssh_keys ORDER BY label ASC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                let pub_key: String = r.get(4)?;
                let mode_str: String = r.get(3)?;
                Ok(SshKeyRecord {
                    id: r.get(0)?,
                    label: r.get(1)?,
                    key_type: r.get(2)?,
                    storage_mode: KeyStorageMode::from_db(&mode_str),
                    fingerprint: compute_pubkey_fingerprint(&pub_key),
                    public_key: pub_key,
                    private_key_path: r.get(5)?,
                    has_private_key: r.get::<_, i64>(6)? != 0,
                    has_passphrase: r.get::<_, i64>(7)? != 0,
                    is_encrypted: r.get::<_, i64>(8)? != 0,
                    created_at: r.get(9)?,
                    updated_at: r.get(10)?,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn get_ssh_key(&self, id: &str) -> FlipResult<SshKeyRecord> {
        self.list_ssh_keys()?
            .into_iter()
            .find(|k| k.id == id)
            .ok_or_else(|| FlipError::NotFound(format!("ssh key not found: {id}")))
    }

    pub fn import_ssh_key(&self, input: &SshKeyImportInput) -> FlipResult<SshKeyRecord> {
        let label = input.label.trim();
        if label.is_empty() {
            return Err(FlipError::InvalidArgument("key label cannot be empty".into()));
        }
        let id = new_uuid_v7();
        let now = now_iso_utc();

        let (pem_bytes, stored_path) = match input.storage_mode {
            KeyStorageMode::FileRef => {
                let raw_path = input
                    .private_key_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        FlipError::InvalidArgument("privateKeyPath is required for file_ref mode".into())
                    })?;
                let expanded = expand_tilde(raw_path);
                let bytes = Zeroizing::new(fs::read(&expanded).map_err(|e| {
                    FlipError::Io(std::io::Error::new(
                        e.kind(),
                        format!("cannot read key file {expanded}: {e}"),
                    ))
                })?);
                (bytes, Some(expanded))
            }
            KeyStorageMode::Embedded => {
                if let Some(ref pem) = input.private_key_pem
                    && !pem.trim().is_empty()
                {
                    (Zeroizing::new(pem.as_bytes().to_vec()), None)
                } else if let Some(ref raw_path) = input.private_key_path
                    && !raw_path.trim().is_empty()
                {
                    let expanded = expand_tilde(raw_path.trim());
                    let bytes = Zeroizing::new(fs::read(&expanded)?);
                    (bytes, None)
                } else {
                    return Err(FlipError::InvalidArgument(
                        "privateKeyPem or privateKeyPath is required for embedded mode".into(),
                    ));
                }
            }
        };

        let path_hint = stored_path.as_deref().map(Path::new);
        let (key_type, public_key, is_encrypted) =
            parse_key_metadata(&pem_bytes, path_hint, input.passphrase.as_deref())?;

        let private_key_enc = if input.storage_mode == KeyStorageMode::Embedded {
            let dek = self.require_dek()?;
            Some(encrypt_db_field(
                &dek,
                "ssh_keys",
                &id,
                "private_key_enc",
                &pem_bytes,
            )?)
        } else {
            None
        };

        let passphrase_enc = if let Some(ref pw) = input.passphrase
            && !pw.is_empty()
        {
            let dek = self.require_dek()?;
            Some(encrypt_db_field(
                &dek,
                "ssh_keys",
                &id,
                "passphrase_enc",
                pw.as_bytes(),
            )?)
        } else {
            None
        };

        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO ssh_keys (id, label, key_type, storage_mode, public_key, private_key_enc, private_key_path, passphrase_enc, is_encrypted, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
                params![
                    id,
                    label,
                    key_type,
                    input.storage_mode.as_str(),
                    public_key,
                    private_key_enc,
                    stored_path,
                    passphrase_enc,
                    if is_encrypted { 1i64 } else { 0i64 },
                    now
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        self.get_ssh_key(&id)
    }

    /// Generate a fresh OpenSSH keypair in an isolated 0700 temp dir, immediately store encrypted
    /// in SQLite (`embedded`), and scrub the temp directory (§6.1/M2).
    pub fn generate_ssh_key(&self, input: &SshKeyGenerateInput) -> FlipResult<SshKeyRecord> {
        let label = input.label.trim();
        if label.is_empty() {
            return Err(FlipError::InvalidArgument("key label cannot be empty".into()));
        }
        let (alg_arg, bits_arg): (&str, Option<&str>) = match input.key_type.as_str() {
            "ed25519" => ("ed25519", None),
            "ecdsa256" => ("ecdsa", Some("256")),
            "rsa4096" => ("rsa", Some("4096")),
            other => {
                return Err(FlipError::InvalidArgument(format!(
                    "unsupported key type: {other} (expected ed25519, ecdsa256, or rsa4096)"
                )));
            }
        };

        let tmp_dir = std::env::temp_dir().join(format!("flip-keygen-{}", new_uuid_v7()));
        fs::create_dir_all(&tmp_dir)?;
        set_mode_0700(&tmp_dir)?;
        let key_file = tmp_dir.join("id_flip");

        let passphrase = input.passphrase.as_deref().unwrap_or("");
        let mut cmd = Command::new("/usr/bin/ssh-keygen");
        cmd.args(["-q", "-t", alg_arg]);
        if let Some(b) = bits_arg {
            cmd.args(["-b", b]);
        }
        cmd.args(["-C", label, "-N", passphrase, "-f"])
            .arg(&key_file);

        let output = cmd.output().map_err(FlipError::Io);
        let result = match output {
            Ok(out) if out.status.success() => {
                let pem = Zeroizing::new(fs::read_to_string(&key_file)?);
                self.import_ssh_key(&SshKeyImportInput {
                    label: label.to_string(),
                    storage_mode: KeyStorageMode::Embedded,
                    private_key_path: None,
                    private_key_pem: Some(pem.to_string()),
                    passphrase: if passphrase.is_empty() {
                        None
                    } else {
                        Some(passphrase.to_string())
                    },
                })
            }
            Ok(out) => Err(FlipError::Crypto(format!(
                "ssh-keygen failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))),
            Err(e) => Err(e),
        };

        let _ = fs::remove_dir_all(&tmp_dir);
        result
    }

    pub fn save_ssh_key_passphrase(&self, key_id: &str, passphrase: &str) -> FlipResult<()> {
        let dek = self.require_dek()?;
        let ct = encrypt_db_field(
            &dek,
            "ssh_keys",
            key_id,
            "passphrase_enc",
            passphrase.as_bytes(),
        )?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE ssh_keys SET passphrase_enc = ?1, updated_at = ?2 WHERE id = ?3",
            params![ct, now_iso_utc(), key_id],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn delete_ssh_key(&self, id: &str) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM ssh_keys WHERE id = ?1", params![id])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        // identities.ssh_key_id has ON DELETE SET NULL
        self.entity_cache.write().unwrap().invalidate_identities();
        Ok(())
    }

    /// Load private key PEM bytes (from encrypted DB blob OR `file_ref` disk path) + optional stored passphrase.
    /// Returns sensitive buffers wrapped in `Zeroizing` — core memory ONLY!
    pub fn load_ssh_key_material(
        &self,
        key_id: &str,
    ) -> FlipResult<(SshKeyRecord, Zeroizing<String>, Option<Zeroizing<String>>)> {
        let rec = self.get_ssh_key(key_id)?;
        let (priv_blob, pass_blob): (Option<Vec<u8>>, Option<Vec<u8>>) = {
            let conn = self.conn.lock().unwrap();
            conn.query_row(
                "SELECT private_key_enc, passphrase_enc FROM ssh_keys WHERE id = ?1",
                params![key_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?
        };

        let pem = match rec.storage_mode {
            KeyStorageMode::Embedded => {
                let dek = self.require_dek()?;
                let ct = priv_blob.ok_or_else(|| {
                    FlipError::Storage(format!("embedded key {key_id} missing encrypted blob"))
                })?;
                let pt = decrypt_db_field(&dek, "ssh_keys", key_id, "private_key_enc", &ct)?;
                let s = String::from_utf8(pt.to_vec())
                    .map_err(|_| FlipError::Crypto("invalid UTF-8 private key".into()))?;
                Zeroizing::new(s)
            }
            KeyStorageMode::FileRef => {
                let p = rec.private_key_path.as_deref().ok_or_else(|| {
                    FlipError::Storage(format!("file_ref key {key_id} missing private_key_path"))
                })?;
                let expanded = expand_tilde(p);
                let s = fs::read_to_string(&expanded).map_err(|e| {
                    FlipError::Io(std::io::Error::new(
                        e.kind(),
                        format!("cannot read key file {expanded}: {e}"),
                    ))
                })?;
                Zeroizing::new(s)
            }
        };

        let passphrase = match pass_blob {
            Some(ct) => {
                let dek = self.require_dek()?;
                let pt = decrypt_db_field(&dek, "ssh_keys", key_id, "passphrase_enc", &ct)?;
                let s = String::from_utf8(pt.to_vec())
                    .map_err(|_| FlipError::Crypto("invalid UTF-8 key passphrase".into()))?;
                Some(Zeroizing::new(s))
            }
            None => None,
        };

        Ok((rec, pem, passphrase))
    }

    /// Explicitly export an `embedded` Vault private key directly to disk with `0600` permissions (§7.6).
    /// Plaintext private key material stays inside Rust core memory (zeroized on drop) and is never sent to UI.
    pub fn export_ssh_private_key(&self, key_id: &str, dest_path: &str) -> FlipResult<String> {
        let trimmed = dest_path.trim();
        if trimmed.is_empty() {
            return Err(FlipError::InvalidArgument("destination path cannot be empty".into()));
        }
        let rec = self.get_ssh_key(key_id)?;
        if rec.storage_mode != KeyStorageMode::Embedded {
            return Err(FlipError::InvalidArgument(format!(
                "key '{}' is a file reference (already on disk at {})",
                rec.label,
                rec.private_key_path.as_deref().unwrap_or("<unknown>")
            )));
        }
        let (_, pem, _) = self.load_ssh_key_material(key_id)?;
        let expanded = expand_tilde(trimmed);
        let dest = Path::new(&expanded);
        if let Ok(meta) = fs::symlink_metadata(dest) {
            if meta.file_type().is_symlink() {
                return Err(FlipError::InvalidArgument(format!(
                    "refusing to write private key through symlink: {expanded}"
                )));
            }
            if meta.is_dir() {
                return Err(FlipError::InvalidArgument(format!(
                    "destination path is a directory: {expanded}"
                )));
            }
        }
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            fs::create_dir_all(parent)?;
            let _ = set_mode_0700(parent);
        }
        crate::bundle::write_atomic_0600(dest, pem.as_bytes())?;
        Ok(expanded)
    }

    /// Atomically move a batch of hosts into `group_id` (or `None` for Ungrouped).
    pub fn batch_move_hosts_to_group(
        &self,
        host_ids: &[String],
        group_id: Option<&str>,
    ) -> FlipResult<usize> {
        if host_ids.is_empty() {
            return Ok(0);
        }
        if let Some(gid) = group_id {
            let exists = self.list_groups()?.iter().any(|g| g.id == gid);
            if !exists {
                return Err(FlipError::NotFound(format!("group not found: {gid}")));
            }
        }
        let now = now_iso_utc();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut moved = 0usize;
        for hid in host_ids {
            let n = tx
                .execute(
                    "UPDATE hosts SET group_id = ?1, updated_at = ?2 WHERE id = ?3",
                    params![group_id, now, hid],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            moved += n;
        }
        tx.commit().map_err(|e| FlipError::Storage(e.to_string()))?;
        if moved > 0 {
            self.entity_cache.write().unwrap().invalidate_hosts();
        }
        Ok(moved)
    }

    /// Atomically delete a batch of hosts.
    pub fn batch_delete_hosts(&self, host_ids: &[String]) -> FlipResult<usize> {
        if host_ids.is_empty() {
            return Ok(0);
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut deleted = 0usize;
        for hid in host_ids {
            let n = tx
                .execute("DELETE FROM hosts WHERE id = ?1", params![hid])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            deleted += n;
        }
        tx.commit().map_err(|e| FlipError::Storage(e.to_string()))?;
        if deleted > 0 {
            self.entity_cache.write().unwrap().invalidate_hosts();
        }
        Ok(deleted)
    }

    pub fn list_certificates_for_key(&self, ssh_key_id: &str) -> FlipResult<Vec<SshCertificateRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, ssh_key_id, certificate, label, created_at, updated_at
                 FROM ssh_certificates WHERE ssh_key_id = ?1 ORDER BY created_at DESC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![ssh_key_id], |r| {
                Ok(SshCertificateRecord {
                    id: r.get(0)?,
                    ssh_key_id: r.get(1)?,
                    certificate: r.get(2)?,
                    label: r.get(3)?,
                    created_at: r.get(4)?,
                    updated_at: r.get(5)?,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn save_ssh_certificate(
        &self,
        ssh_key_id: &str,
        label: &str,
        certificate: &str,
    ) -> FlipResult<SshCertificateRecord> {
        let id = new_uuid_v7();
        let now = now_iso_utc();
        let trimmed = certificate.trim();
        let _: ssh_key::Certificate = trimmed
            .parse()
            .map_err(|e| FlipError::InvalidArgument(format!("invalid OpenSSH certificate: {e}")))?;
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO ssh_certificates (id, ssh_key_id, certificate, label, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                params![id, ssh_key_id, trimmed, label.trim(), now],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        Ok(SshCertificateRecord {
            id,
            ssh_key_id: ssh_key_id.to_string(),
            certificate: trimmed.to_string(),
            label: label.trim().to_string(),
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub fn list_all_ssh_certificates(&self) -> FlipResult<Vec<SshCertificateRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, ssh_key_id, certificate, label, created_at, updated_at
                 FROM ssh_certificates ORDER BY created_at DESC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(SshCertificateRecord {
                    id: r.get(0)?,
                    ssh_key_id: r.get(1)?,
                    certificate: r.get(2)?,
                    label: r.get(3)?,
                    created_at: r.get(4)?,
                    updated_at: r.get(5)?,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn delete_ssh_certificate(&self, id: &str) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM ssh_certificates WHERE id = ?1", params![id])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_hardware_keys(&self) -> FlipResult<Vec<HardwareKeyRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, label, public_key, storage, credential_id, created_at, updated_at
                 FROM hardware_keys ORDER BY label ASC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(HardwareKeyRecord {
                    id: r.get(0)?,
                    label: r.get(1)?,
                    public_key: r.get(2)?,
                    storage: r.get(3)?,
                    credential_id: r.get(4)?,
                    created_at: r.get(5)?,
                    updated_at: r.get(6)?,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    /// Decrypt ONLY DB-stored key secrets (`private_key_enc` for `embedded` keys and `passphrase_enc`).
    /// Never reads external `file_ref` paths on disk (§6.17 bundle export).
    pub fn decrypt_ssh_key_db_secrets(
        &self,
        key_id: &str,
    ) -> FlipResult<(Option<Zeroizing<String>>, Option<Zeroizing<String>>)> {
        let (storage_mode, priv_blob, pass_blob): (String, Option<Vec<u8>>, Option<Vec<u8>>) = {
            let conn = self.conn.lock().unwrap();
            conn.query_row(
                "SELECT storage_mode, private_key_enc, passphrase_enc FROM ssh_keys WHERE id = ?1",
                params![key_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?
        };
        let priv_pem = if storage_mode == "embedded"
            && let Some(ct) = priv_blob
        {
            let dek = self.require_dek()?;
            let pt = decrypt_db_field(&dek, "ssh_keys", key_id, "private_key_enc", &ct)?;
            let s = String::from_utf8(pt.to_vec())
                .map_err(|_| FlipError::Crypto("invalid UTF-8 embedded private key".into()))?;
            Some(Zeroizing::new(s))
        } else {
            None
        };
        let passphrase = if let Some(ct) = pass_blob {
            let dek = self.require_dek()?;
            let pt = decrypt_db_field(&dek, "ssh_keys", key_id, "passphrase_enc", &ct)?;
            let s = String::from_utf8(pt.to_vec())
                .map_err(|_| FlipError::Crypto("invalid UTF-8 key passphrase".into()))?;
            Some(Zeroizing::new(s))
        } else {
            None
        };
        Ok((priv_pem, passphrase))
    }

    // =========================================================================
    // Known Hosts (SQLite app/import records)
    // =========================================================================

    pub fn list_app_known_hosts(&self) -> FlipResult<Vec<KnownHostRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, hostnames, marker, key_type, public_key, added_at, source
                 FROM known_hosts ORDER BY added_at DESC, hostnames ASC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                let pub_key: String = r.get(4)?;
                Ok(KnownHostRecord {
                    id: r.get(0)?,
                    hostnames: r.get(1)?,
                    marker: r.get(2)?,
                    key_type: r.get(3)?,
                    fingerprint: compute_pubkey_fingerprint(&pub_key),
                    public_key: pub_key,
                    added_at: r.get(5)?,
                    source: r.get(6)?,
                    overrides_system: false,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn upsert_app_known_host(
        &self,
        hostnames: &str,
        marker: &str,
        key_type: &str,
        public_key: &str,
        source: &str,
        replace_same_host_type: bool,
    ) -> FlipResult<KnownHostRecord> {
        let id = new_uuid_v7();
        let now = now_iso_utc();
        let hostnames = hostnames.trim();
        let public_key = public_key.trim();
        let conn = self.conn.lock().unwrap();
        if replace_same_host_type {
            conn.execute(
                "DELETE FROM known_hosts WHERE hostnames = ?1 AND key_type = ?2 AND marker = ?3 AND source = ?4",
                params![hostnames, key_type, marker, source],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        conn.execute(
            "INSERT INTO known_hosts (id, hostnames, marker, key_type, public_key, added_at, source)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, hostnames, marker, key_type, public_key, now, source],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;

        Ok(KnownHostRecord {
            id,
            hostnames: hostnames.to_string(),
            marker: marker.to_string(),
            key_type: key_type.to_string(),
            fingerprint: compute_pubkey_fingerprint(public_key),
            public_key: public_key.to_string(),
            added_at: now,
            source: source.to_string(),
            overrides_system: false,
        })
    }

    pub fn delete_known_host(&self, id: &str) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM known_hosts WHERE id = ?1", params![id])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    // =========================================================================
    // Host Chains (with duplicate/max-8-hop validation)
    // =========================================================================

    pub fn list_host_chains(&self) -> FlipResult<Vec<HostChainRecord>> {
        if let Some(ref cached) = self.entity_cache.read().unwrap().host_chains {
            return Ok(cached.list().to_vec());
        }
        let conn = self.conn.lock().unwrap();
        if let Some(ref cached) = self.entity_cache.read().unwrap().host_chains {
            return Ok(cached.list().to_vec());
        }
        let chains = load_host_chains_with_conn(&conn)?;
        let indexed = IndexedCache::from_ordered(chains.clone(), |c| c.id.as_str());
        self.entity_cache.write().unwrap().host_chains = Some(indexed);
        Ok(chains)
    }

    pub fn save_host_chain(
        &self,
        id: Option<String>,
        label: &str,
        hop_host_ids: &[String],
    ) -> FlipResult<HostChainRecord> {
        let label = label.trim();
        if label.is_empty() || hop_host_ids.is_empty() {
            return Err(FlipError::InvalidArgument(
                "host chain requires label and at least one hop".into(),
            ));
        }
        if hop_host_ids.len() > MAX_CHAIN_HOPS {
            return Err(FlipError::Constraint(format!(
                "jump chain exceeds maximum of {MAX_CHAIN_HOPS} hops"
            )));
        }
        let mut unique = HashSet::new();
        for hid in hop_host_ids {
            if !unique.insert(hid) {
                return Err(FlipError::Constraint(
                    "jump chain contains duplicate hop host".into(),
                ));
            }
        }

        let chain_id = id.unwrap_or_else(new_uuid_v7);
        let now = now_iso_utc();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO host_chains (id, label, created_at, updated_at) VALUES (?1, ?2, ?3, ?3)
             ON CONFLICT(id) DO UPDATE SET label = excluded.label, updated_at = excluded.updated_at",
            params![chain_id, label, now],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.execute(
            "DELETE FROM host_chain_hops WHERE chain_id = ?1",
            params![chain_id],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        for (idx, hid) in hop_host_ids.iter().enumerate() {
            tx.execute(
                "INSERT INTO host_chain_hops (chain_id, seq, host_id) VALUES (?1, ?2, ?3)",
                params![chain_id, idx as i64, hid],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let saved = load_single_host_chain_with_conn(&conn, &chain_id)?;
        if let Some(ref mut chains_cache) = self.entity_cache.write().unwrap().host_chains {
            chains_cache.upsert(
                saved.id.clone(),
                saved.clone(),
                |c| c.id.as_str(),
                cmp_host_chain_records,
            );
        }
        Ok(saved)
    }

    pub fn get_host_chain(&self, id: &str) -> FlipResult<HostChainRecord> {
        if let Some(ref cached) = self.entity_cache.read().unwrap().host_chains {
            return cached
                .get(id)
                .cloned()
                .ok_or_else(|| FlipError::NotFound(format!("host chain not found: {id}")));
        }
        let conn = self.conn.lock().unwrap();
        if self.entity_cache.read().unwrap().host_chains.is_none() {
            let chains = load_host_chains_with_conn(&conn)?;
            let indexed = IndexedCache::from_ordered(chains, |c| c.id.as_str());
            self.entity_cache.write().unwrap().host_chains = Some(indexed);
        }
        self.entity_cache
            .read()
            .unwrap()
            .host_chains
            .as_ref()
            .and_then(|c| c.get(id).cloned())
            .ok_or_else(|| FlipError::NotFound(format!("host chain not found: {id}")))
    }

    pub fn delete_host_chain(&self, id: &str) -> FlipResult<()> {
        let mut refs: Vec<String> = Vec::new();
        for h in self.list_hosts()? {
            if h.ssh_config.host_chain_id.as_deref() == Some(id) {
                refs.push(format!("host:{}", h.label));
            }
        }
        for g in self.list_groups()? {
            if g.ssh_config.host_chain_id.as_deref() == Some(id) {
                refs.push(format!("group:{}", g.label));
            }
        }
        if !refs.is_empty() {
            return Err(FlipError::Constraint(format!(
                "cannot delete jump chain while referenced by {}",
                refs.join(", ")
            )));
        }
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM host_chains WHERE id = ?1", params![id])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if let Some(ref mut chains_cache) = self.entity_cache.write().unwrap().host_chains {
            chains_cache.remove(id);
        }
        Ok(())
    }

    // =========================================================================
    // Port Forward Rules (written by ssh_config import in M2; executed in M3)
    // =========================================================================

    pub fn save_port_forward_rule(&self, rule: &PortForwardRuleRecord) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO port_forward_rules (id, host_id, type, bind_address, local_port, target_host, target_port, enabled, auto_start)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
               type = excluded.type,
               bind_address = excluded.bind_address,
               local_port = excluded.local_port,
               target_host = excluded.target_host,
               target_port = excluded.target_port,
               enabled = excluded.enabled,
               auto_start = excluded.auto_start",
            params![
                rule.id,
                rule.host_id,
                rule.rule_type,
                rule.bind_address,
                rule.local_port as i64,
                rule.target_host,
                rule.target_port.map(|p| p as i64),
                if rule.enabled { 1i64 } else { 0i64 },
                if rule.auto_start { 1i64 } else { 0i64 }
            ],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_port_forward_rules(&self) -> FlipResult<Vec<PortForwardRuleRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, host_id, type, bind_address, local_port, target_host, target_port, enabled, auto_start
                 FROM port_forward_rules ORDER BY id ASC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PortForwardRuleRecord {
                    id: r.get(0)?,
                    host_id: r.get(1)?,
                    rule_type: r.get(2)?,
                    bind_address: r.get(3)?,
                    local_port: r.get::<_, i64>(4)? as u16,
                    target_host: r.get(5)?,
                    target_port: r.get::<_, Option<i64>>(6)?.map(|p| p as u16),
                    enabled: r.get::<_, i64>(7)? != 0,
                    auto_start: r.get::<_, i64>(8)? != 0,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn delete_port_forward_rule(&self, id: &str) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM port_forward_rules WHERE id = ?1", params![id])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    // =========================================================================
    // Snippets (CRUD + Tags, M2 scope)
    // =========================================================================

    pub fn get_snippet(&self, id: &str) -> FlipResult<Option<SnippetRecord>> {
        if let Some(ref cached) = self.entity_cache.read().unwrap().snippets {
            return Ok(cached.get(id).cloned());
        }
        let conn = self.conn.lock().unwrap();
        if self.entity_cache.read().unwrap().snippets.is_none() {
            let out = load_snippets_with_conn(&conn)?;
            let indexed = IndexedCache::from_ordered(out, |s| s.id.as_str());
            self.entity_cache.write().unwrap().snippets = Some(indexed);
        }
        Ok(self
            .entity_cache
            .read()
            .unwrap()
            .snippets
            .as_ref()
            .and_then(|c| c.get(id).cloned()))
    }

    pub fn list_snippets(&self) -> FlipResult<Vec<SnippetRecord>> {
        if let Some(ref cached) = self.entity_cache.read().unwrap().snippets {
            return Ok(cached.list().to_vec());
        }
        let conn = self.conn.lock().unwrap();
        if let Some(ref cached) = self.entity_cache.read().unwrap().snippets {
            return Ok(cached.list().to_vec());
        }
        let out = load_snippets_with_conn(&conn)?;
        let indexed = IndexedCache::from_ordered(out.clone(), |s| s.id.as_str());
        self.entity_cache.write().unwrap().snippets = Some(indexed);
        Ok(out)
    }

    pub fn save_snippet(&self, input: &SnippetInput) -> FlipResult<SnippetRecord> {
        let label = input.label.trim();
        if label.is_empty() || input.script.trim().is_empty() {
            return Err(FlipError::InvalidArgument(
                "snippet label and script cannot be empty".into(),
            ));
        }
        let folder = input
            .folder
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let id = input.id.clone().unwrap_or_else(new_uuid_v7);
        let now = now_iso_utc();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO snippets (id, label, script, folder, confirm_before_run, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
             ON CONFLICT(id) DO UPDATE SET
               label = excluded.label,
               script = excluded.script,
               folder = excluded.folder,
               confirm_before_run = excluded.confirm_before_run,
               updated_at = excluded.updated_at",
            params![id, label, input.script, folder, if input.confirm_before_run { 1i64 } else { 0i64 }, now],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.execute("DELETE FROM snippet_tags WHERE snippet_id = ?1", params![id])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        for raw_tag in &input.tags {
            let tag_name = raw_tag.trim();
            if tag_name.is_empty() {
                continue;
            }
            let tag_id: String = match tx
                .query_row("SELECT id FROM tags WHERE name = ?1", params![tag_name], |r| r.get(0))
                .optional()
                .map_err(|e| FlipError::Storage(e.to_string()))?
            {
                Some(tid) => tid,
                None => {
                    let tid = new_uuid_v7();
                    tx.execute(
                        "INSERT INTO tags (id, name) VALUES (?1, ?2)",
                        params![tid, tag_name],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                    tid
                }
            };
            tx.execute(
                "INSERT OR IGNORE INTO snippet_tags (snippet_id, tag_id) VALUES (?1, ?2)",
                params![id, tag_id],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let saved = load_single_snippet_with_conn(&conn, &id)?;
        if let Some(ref mut snips_cache) = self.entity_cache.write().unwrap().snippets {
            snips_cache.upsert(
                saved.id.clone(),
                saved.clone(),
                |s| s.id.as_str(),
                cmp_snippet_records,
            );
        }
        Ok(saved)
    }

    pub fn delete_snippet(&self, id: &str) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM snippets WHERE id = ?1", params![id])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if let Some(ref mut snips_cache) = self.entity_cache.write().unwrap().snippets {
            snips_cache.remove(id);
        }
        Ok(())
    }

    // =========================================================================
    // v0.3 M5: SFTP Large-File Resumable Transfer Checkpoints (local-only)
    // =========================================================================

    pub fn upsert_sftp_resume_checkpoint(
        &self,
        rec: &SftpResumeCheckpointRecord,
    ) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO sftp_resume_checkpoints (
                id, host_id, direction, local_path, remote_path, temp_path,
                source_size, source_mtime, source_head_sha256,
                transferred_bytes, tail_window_offset, tail_window_sha256,
                conflict_policy, created_at, updated_at, expires_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9,
                ?10, ?11, ?12,
                ?13, ?14, ?15, ?16
             )
             ON CONFLICT(id) DO UPDATE SET
                temp_path = excluded.temp_path,
                source_size = excluded.source_size,
                source_mtime = excluded.source_mtime,
                source_head_sha256 = excluded.source_head_sha256,
                transferred_bytes = excluded.transferred_bytes,
                tail_window_offset = excluded.tail_window_offset,
                tail_window_sha256 = excluded.tail_window_sha256,
                conflict_policy = excluded.conflict_policy,
                updated_at = excluded.updated_at,
                expires_at = excluded.expires_at",
            params![
                rec.id,
                rec.host_id,
                rec.direction,
                rec.local_path,
                rec.remote_path,
                rec.temp_path,
                rec.source_size as i64,
                rec.source_mtime.map(|m| m as i64),
                rec.source_head_sha256,
                rec.transferred_bytes as i64,
                rec.tail_window_offset as i64,
                rec.tail_window_sha256,
                rec.conflict_policy,
                rec.created_at,
                rec.updated_at,
                rec.expires_at,
            ],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn find_sftp_resume_checkpoint(
        &self,
        host_id: Option<&str>,
        direction: &str,
        local_path: &str,
        remote_path: &str,
    ) -> FlipResult<Option<SftpResumeCheckpointRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, host_id, direction, local_path, remote_path, temp_path,
                    source_size, source_mtime, source_head_sha256,
                    transferred_bytes, tail_window_offset, tail_window_sha256,
                    conflict_policy, created_at, updated_at, expires_at
             FROM sftp_resume_checkpoints
             WHERE host_id IS ?1 AND direction = ?2 AND local_path = ?3 AND remote_path = ?4
             ORDER BY CAST(updated_at AS INTEGER) DESC
             LIMIT 1",
            params![host_id, direction, local_path, remote_path],
            map_resume_checkpoint_row,
        )
        .optional()
        .map_err(|e| FlipError::Storage(e.to_string()))
    }

    pub fn get_sftp_resume_checkpoint(
        &self,
        id: &str,
    ) -> FlipResult<Option<SftpResumeCheckpointRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, host_id, direction, local_path, remote_path, temp_path,
                    source_size, source_mtime, source_head_sha256,
                    transferred_bytes, tail_window_offset, tail_window_sha256,
                    conflict_policy, created_at, updated_at, expires_at
             FROM sftp_resume_checkpoints
             WHERE id = ?1",
            params![id],
            map_resume_checkpoint_row,
        )
        .optional()
        .map_err(|e| FlipError::Storage(e.to_string()))
    }

    pub fn list_sftp_resume_checkpoints(
        &self,
        host_id: Option<&str>,
    ) -> FlipResult<Vec<SftpResumeCheckpointRecord>> {
        let now_str = now_iso_utc();
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        if let Some(hid) = host_id {
            let mut stmt = conn
                .prepare(
                    "SELECT id, host_id, direction, local_path, remote_path, temp_path,
                            source_size, source_mtime, source_head_sha256,
                            transferred_bytes, tail_window_offset, tail_window_sha256,
                            conflict_policy, created_at, updated_at, expires_at
                     FROM sftp_resume_checkpoints
                     WHERE host_id = ?1 AND CAST(expires_at AS INTEGER) > CAST(?2 AS INTEGER)
                     ORDER BY CAST(updated_at AS INTEGER) DESC",
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map(params![hid, now_str], map_resume_checkpoint_row)
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            for r in rows {
                out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, host_id, direction, local_path, remote_path, temp_path,
                            source_size, source_mtime, source_head_sha256,
                            transferred_bytes, tail_window_offset, tail_window_sha256,
                            conflict_policy, created_at, updated_at, expires_at
                     FROM sftp_resume_checkpoints
                     WHERE CAST(expires_at AS INTEGER) > CAST(?1 AS INTEGER)
                     ORDER BY CAST(updated_at AS INTEGER) DESC",
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map(params![now_str], map_resume_checkpoint_row)
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            for r in rows {
                out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
            }
        }
        Ok(out)
    }

    pub fn list_expired_sftp_resume_checkpoints(
        &self,
        now_unix_secs: u64,
    ) -> FlipResult<Vec<SftpResumeCheckpointRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, host_id, direction, local_path, remote_path, temp_path,
                        source_size, source_mtime, source_head_sha256,
                        transferred_bytes, tail_window_offset, tail_window_sha256,
                        conflict_policy, created_at, updated_at, expires_at
                 FROM sftp_resume_checkpoints
                 WHERE CAST(expires_at AS INTEGER) <= ?1",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![now_unix_secs as i64], map_resume_checkpoint_row)
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn delete_sftp_resume_checkpoint(
        &self,
        id: &str,
    ) -> FlipResult<Option<SftpResumeCheckpointRecord>> {
        let existing = self.get_sftp_resume_checkpoint(id)?;
        if existing.is_some() {
            let conn = self.conn.lock().unwrap();
            conn.execute("DELETE FROM sftp_resume_checkpoints WHERE id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        Ok(existing)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpResumeCheckpointRecord {
    pub id: String,
    pub host_id: Option<String>,
    pub direction: String,
    pub local_path: String,
    pub remote_path: String,
    pub temp_path: String,
    pub source_size: u64,
    pub source_mtime: Option<u64>,
    pub source_head_sha256: String,
    pub transferred_bytes: u64,
    pub tail_window_offset: u64,
    pub tail_window_sha256: String,
    pub conflict_policy: String,
    pub created_at: String,
    pub updated_at: String,
    pub expires_at: String,
}

fn map_resume_checkpoint_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SftpResumeCheckpointRecord> {
    Ok(SftpResumeCheckpointRecord {
        id: r.get(0)?,
        host_id: r.get(1)?,
        direction: r.get(2)?,
        local_path: r.get(3)?,
        remote_path: r.get(4)?,
        temp_path: r.get(5)?,
        source_size: r.get::<_, i64>(6)?.max(0) as u64,
        source_mtime: r.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as u64),
        source_head_sha256: r.get(8)?,
        transferred_bytes: r.get::<_, i64>(9)?.max(0) as u64,
        tail_window_offset: r.get::<_, i64>(10)?.max(0) as u64,
        tail_window_sha256: r.get(11)?,
        conflict_policy: r.get(12)?,
        created_at: r.get(13)?,
        updated_at: r.get(14)?,
        expires_at: r.get(15)?,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;

    fn temp_store() -> (Store, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("flip-entities-test-{}", new_uuid_v7()));
        let paths = FlipPaths::from_data_dir(dir.clone());
        let store = Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap();
        (store, dir)
    }

    #[test]
    fn group_cycle_host_inheritance_encrypted_credentials_and_chain_restrict() {
        let (store, dir) = temp_store();

        let g_root = store
            .save_group(&GroupInput {
                id: None,
                label: "Prod".into(),
                parent_group_id: None,
                ssh_config: SshConfigData {
                    username: Some("deploy".into()),
                    proxy: Some(ProxyConfig {
                        proxy_type: ProxyType::Socks5,
                        host: "127.0.0.1".into(),
                        port: 1080,
                        username: Some("pxuser".into()),
                    }),
                    keepalive_interval_secs: Some(15),
                    ..Default::default()
                },
                proxy_password: Some("GROUP_PROXY_SECRET_42".into()),
                clear_proxy_password: false,
                ..Default::default()
            })
            .unwrap();

        let g_child = store
            .save_group(&GroupInput {
                id: None,
                label: "Prod-US".into(),
                parent_group_id: Some(g_root.id.clone()),
                ssh_config: SshConfigData {
                    keepalive_interval_secs: Some(20),
                    ..Default::default()
                },
                proxy_password: None,
                clear_proxy_password: false,
                ..Default::default()
            })
            .unwrap();

        // Cycle attempt: g_root -> g_child MUST fail!
        let cycle_err = store.save_group(&GroupInput {
            id: Some(g_root.id.clone()),
            label: "Prod".into(),
            parent_group_id: Some(g_child.id.clone()),
            ssh_config: g_root.ssh_config.clone(),
            proxy_password: None,
            clear_proxy_password: false,
            ..Default::default()
        });
        assert!(matches!(cycle_err, Err(FlipError::Constraint(_))));

        // Key generation & Identity with encrypted password
        let key = store
            .generate_ssh_key(&SshKeyGenerateInput {
                label: "prod-ed25519".into(),
                key_type: "ed25519".into(),
                passphrase: Some("KEY_PASS_99".into()),
            })
            .unwrap();
        assert_eq!(key.storage_mode, KeyStorageMode::Embedded);
        assert!(key.is_encrypted);
        assert!(key.has_private_key);
        assert!(key.has_passphrase);
        assert!(key.fingerprint.starts_with("SHA256:"));

        let ident = store
            .save_identity(&IdentityInput {
                id: None,
                label: "Deploy Identity".into(),
                username: "ops".into(),
                password: Some("IDENT_PASS_88".into()),
                clear_password: false,
                ssh_key_id: Some(key.id.clone()),
            })
            .unwrap();
        assert!(ident.has_password);
        assert_eq!(
            store.decrypt_identity_password(&ident.id).unwrap().unwrap().as_str(),
            "IDENT_PASS_88"
        );

        let host = store
            .save_host(&HostInput {
                id: None,
                label: "web-01".into(),
                address: "10.0.1.10".into(),
                port: 2222,
                group_id: Some(g_child.id.clone()),
                ip_version: None,
                os_name: Some("linux".into()),
                ssh_config: SshConfigData {
                    identity_id: Some(ident.id.clone()),
                    ..Default::default()
                },
                proxy_password: None,
                clear_proxy_password: false,
                tags: vec!["web".into(), "us".into()],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(host.tags, vec!["us", "web"]);

        // Verify inheritance merge & provenance
        let merged = store.resolve_merged_host_config(&host.id).unwrap();
        assert_eq!(merged.username.as_deref(), Some("deploy"));
        assert_eq!(merged.field_sources.get("username").map(String::as_str), Some("group:Prod"));
        assert_eq!(merged.keepalive_interval_secs, 20);
        assert_eq!(
            merged.field_sources.get("keepaliveIntervalSecs").map(String::as_str),
            Some("group:Prod-US")
        );
        assert!(merged.has_proxy_password);
        let (tbl, rid) = merged.proxy_password_source_table.unwrap();
        assert_eq!(
            store.decrypt_proxy_password(&tbl, &rid).unwrap().unwrap().as_str(),
            "GROUP_PROXY_SECRET_42"
        );

        // Verify host chain ON DELETE RESTRICT (both hop->host and host/group->chain)
        let chain = store
            .save_host_chain(None, "Prod Bastion", &[host.id.clone()])
            .unwrap();
        assert!(matches!(store.delete_host(&host.id), Err(FlipError::Constraint(_))));
        let bound_target = store
            .save_host(&HostInput {
                id: None,
                label: "app-behind-bastion".into(),
                address: "10.0.2.20".into(),
                port: 22,
                group_id: None,
                ip_version: None,
                os_name: None,
                ssh_config: SshConfigData {
                    host_chain_id: Some(chain.id.clone()),
                    ..Default::default()
                },
                proxy_password: None,
                clear_proxy_password: false,
                tags: vec![],
                ..Default::default()
            })
            .unwrap();
        assert!(matches!(
            store.delete_host_chain(&chain.id),
            Err(FlipError::Constraint(_))
        ));
        store.delete_host(&bound_target.id).unwrap();
        store.delete_host_chain(&chain.id).unwrap();
        store.delete_host(&host.id).unwrap();

        // Security check: zero plaintext secrets anywhere in SQLite DB
        let db_bytes = fs::read(dir.join("flip.db")).unwrap();
        for secret in ["GROUP_PROXY_SECRET_42", "KEY_PASS_99", "IDENT_PASS_88"] {
            assert!(
                !db_bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                "plaintext secret {secret} leaked in SQLite!"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn group_unified_password_key_inheritance_and_member_override_reset() {
        let (store, dir) = temp_store();
        let key = store
            .generate_ssh_key(&SshKeyGenerateInput {
                label: "ts-shared-key".into(),
                key_type: "ed25519".into(),
                passphrase: None,
            })
            .unwrap();

        let g_ts = store
            .save_group(&GroupInput {
                label: "ts".into(),
                ssh_config: SshConfigData {
                    username: Some("ops-unified".into()),
                    ssh_key_id: Some(key.id.clone()),
                    ..Default::default()
                },
                password: Some("GROUP_UNIFIED_PASS_777".into()),
                ..Default::default()
            })
            .unwrap();
        assert!(g_ts.has_password);

        let g_es = store
            .save_group(&GroupInput {
                label: "es".into(),
                parent_group_id: Some(g_ts.id.clone()),
                ..Default::default()
            })
            .unwrap();

        let h_es = store
            .save_host(&HostInput {
                label: "elasticsearch001".into(),
                address: "47.115.138.30".into(),
                port: 22,
                group_id: Some(g_es.id.clone()),
                ssh_config: SshConfigData {
                    username: Some("root".into()),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();

        // Initially host overrides username=root, while inheriting key & password from ancestor group `ts`
        let merged = store.resolve_merged_host_config(&h_es.id).unwrap();
        assert_eq!(merged.username.as_deref(), Some("root"));
        assert_eq!(merged.ssh_key_id.as_deref(), Some(key.id.as_str()));
        assert!(merged.has_password);
        assert_eq!(
            merged.field_sources.get("password").map(String::as_str),
            Some("group:ts")
        );
        let (tbl, rid) = merged.password_source_table.unwrap();
        assert_eq!(tbl, "groups");
        assert_eq!(
            store.decrypt_entity_password(&tbl, &rid).unwrap().unwrap().as_str(),
            "GROUP_UNIFIED_PASS_777"
        );

        // Apply group defaults to members (including subgroups): clears host-level username override
        let affected = store
            .apply_group_defaults_to_members(&g_ts.id, true, true, false, false, false)
            .unwrap();
        assert_eq!(affected, 1);

        let merged_after = store.resolve_merged_host_config(&h_es.id).unwrap();
        assert_eq!(merged_after.username.as_deref(), Some("ops-unified"));
        assert_eq!(
            merged_after.field_sources.get("username").map(String::as_str),
            Some("group:ts")
        );

        // Verify zero plaintext secret in SQLite file
        let db_bytes = fs::read(dir.join("flip.db")).unwrap();
        assert!(!db_bytes
            .windows(b"GROUP_UNIFIED_PASS_777".len())
            .any(|w| w == b"GROUP_UNIFIED_PASS_777"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_legacy_pkcs1_rsa_pem_key_succeeds() {
        let (store, dir) = temp_store();
        let pem_path = dir.join("legacy_id_rsa");
        let status = Command::new("ssh-keygen")
            .args([
                "-m",
                "PEM",
                "-t",
                "rsa",
                "-b",
                "2048",
                "-N",
                "",
                "-f",
                pem_path.to_str().unwrap(),
                "-q",
            ])
            .status()
            .expect("ssh-keygen should run");
        assert!(status.success());

        let raw = fs::read_to_string(&pem_path).unwrap();
        assert!(raw.starts_with("-----BEGIN RSA PRIVATE KEY-----"));

        let imported = store
            .import_ssh_key(&SshKeyImportInput {
                label: "legacy-rsa".into(),
                storage_mode: KeyStorageMode::Embedded,
                private_key_path: Some(pem_path.display().to_string()),
                private_key_pem: None,
                passphrase: None,
            })
            .unwrap();
        assert_eq!(imported.key_type, "ssh-rsa");
        assert!(imported.has_private_key);
        assert!(!imported.is_encrypted);
        assert!(imported.fingerprint.starts_with("SHA256:"));

        let (_rec, loaded_pem, _pass) = store.load_ssh_key_material(&imported.id).unwrap();
        let decoded = decode_any_private_key(loaded_pem.as_str(), None).unwrap();
        assert!(decoded.algorithm().is_rsa());

        // Export embedded private key to 0600 file directly from core
        let exported_path = dir.join("exported_legacy_id_rsa");
        store
            .export_ssh_private_key(&imported.id, &exported_path.display().to_string())
            .unwrap();
        let exported_raw = fs::read_to_string(&exported_path).unwrap();
        assert_eq!(exported_raw, raw);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&exported_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Batch move & delete hosts
        let g = store
            .save_group(&GroupInput {
                label: "ops".into(),
                ..Default::default()
            })
            .unwrap();
        let h1 = store
            .save_host(&HostInput {
                label: "h1".into(),
                address: "10.1.0.1".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();
        let h2 = store
            .save_host(&HostInput {
                label: "h2".into(),
                address: "10.1.0.2".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();
        let moved = store
            .batch_move_hosts_to_group(&[h1.id.clone(), h2.id.clone()], Some(&g.id))
            .unwrap();
        assert_eq!(moved, 2);
        assert_eq!(store.get_host(&h1.id).unwrap().group_id.as_deref(), Some(g.id.as_str()));
        let deleted = store.batch_delete_hosts(&[h1.id, h2.id]).unwrap();
        assert_eq!(deleted, 2);
        assert!(store.list_hosts().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn formal_environment_word_boundaries_inheritance_and_migration_suggestions() {
        // 1. Word-boundary suggestion accuracy
        assert_eq!(suggest_environment_from_text("prod-api-01"), Some(HostEnvironment::Prod));
        assert_eq!(suggest_environment_from_text("us-east-prd-db"), Some(HostEnvironment::Prod));
        assert_eq!(suggest_environment_from_text("online-gateway"), Some(HostEnvironment::Prod));
        assert_eq!(suggest_environment_from_text("生产服务器01"), Some(HostEnvironment::Prod));
        assert_eq!(suggest_environment_from_text("正式环境-支付"), Some(HostEnvironment::Prod));
        assert_eq!(
            suggest_environment_from_text("product-test"),
            Some(HostEnvironment::Dev),
            "product-test must NOT be misclassified as Prod"
        );
        assert_eq!(suggest_environment_from_text("staging-worker"), Some(HostEnvironment::Staging));
        assert_eq!(suggest_environment_from_text("preprod-web"), Some(HostEnvironment::Staging));
        assert_eq!(suggest_environment_from_text("预发支付"), Some(HostEnvironment::Staging));
        assert_eq!(suggest_environment_from_text("web-01"), None);

        // 2. Multi-level group -> host inheritance (Host > nearest Group > ancestor Group > Unknown/Standard)
        let (store, dir) = temp_store();
        let g_prod = store
            .save_group(&GroupInput {
                label: "Business-Prod".into(),
                environment: Some(HostEnvironment::Prod),
                protection_mode: Some(HostProtectionMode::Guarded),
                ..Default::default()
            })
            .unwrap();
        let g_sub = store
            .save_group(&GroupInput {
                label: "Payments".into(),
                parent_group_id: Some(g_prod.id.clone()),
                protection_mode: Some(HostProtectionMode::StrictReadonly),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(g_sub.effective_environment, HostEnvironment::Prod);
        assert_eq!(g_sub.effective_protection_mode, HostProtectionMode::StrictReadonly);

        let h_inherit = store
            .save_host(&HostInput {
                label: "pay-01".into(),
                address: "10.9.0.1".into(),
                port: 22,
                group_id: Some(g_sub.id.clone()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(h_inherit.effective_environment, HostEnvironment::Prod);
        assert_eq!(h_inherit.effective_protection_mode, HostProtectionMode::StrictReadonly);
        let gov = store.resolve_host_governance(&h_inherit.id).unwrap();
        assert_eq!(gov.environment, HostEnvironment::Prod);
        assert_eq!(gov.environment_source, "group:Business-Prod");
        assert_eq!(gov.protection_mode, HostProtectionMode::StrictReadonly);
        assert_eq!(gov.protection_source, "group:Payments");
        assert!(!gov.is_unclassified);

        // Host override beats group
        let h_override = store
            .save_host(&HostInput {
                label: "pay-canary".into(),
                address: "10.9.0.2".into(),
                port: 22,
                group_id: Some(g_sub.id.clone()),
                environment: Some(HostEnvironment::Staging),
                protection_mode: Some(HostProtectionMode::Standard),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(h_override.effective_environment, HostEnvironment::Staging);
        assert_eq!(h_override.effective_protection_mode, HostProtectionMode::Standard);

        // Unclassified legacy hosts show up in suggestions wizard
        let h_legacy_cn = store
            .save_host(&HostInput {
                label: "生产服务器01".into(),
                address: "10.9.0.3".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();
        let h_legacy_ambig = store
            .save_host(&HostInput {
                label: "web-01".into(),
                address: "10.9.0.4".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(h_legacy_cn.effective_environment, HostEnvironment::Unknown);
        assert_eq!(h_legacy_ambig.effective_environment, HostEnvironment::Unknown);

        let suggestions = store.list_unclassified_hosts_with_suggestions().unwrap();
        assert_eq!(suggestions.len(), 2);
        let s_cn = suggestions.iter().find(|s| s.host_id == h_legacy_cn.id).unwrap();
        assert_eq!(s_cn.suggested_environment, HostEnvironment::Prod);
        let s_ambig = suggestions.iter().find(|s| s.host_id == h_legacy_ambig.id).unwrap();
        assert_eq!(s_ambig.suggested_environment, HostEnvironment::Unknown);

        // Batch confirm removes both from unclassified list
        let count = store
            .batch_update_host_governance(&[
                HostGovernanceUpdateItem {
                    host_id: h_legacy_cn.id.clone(),
                    environment: Some(HostEnvironment::Prod),
                    protection_mode: Some(HostProtectionMode::Guarded),
                },
                HostGovernanceUpdateItem {
                    host_id: h_legacy_ambig.id.clone(),
                    environment: Some(HostEnvironment::Unknown),
                    protection_mode: None,
                },
            ])
            .unwrap();
        assert_eq!(count, 2);
        assert!(store.list_unclassified_hosts_with_suggestions().unwrap().is_empty());
        assert_eq!(
            store.get_host(&h_legacy_cn.id).unwrap().effective_protection_mode,
            HostProtectionMode::Guarded
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_host_rejects_whitespace_and_control_chars_in_address() {
        let (store, dir) = temp_store();
        for bad_addr in [
            "example.com:22 HTTP/1.1\r\nX-Injected-Marker: flip-crlf-ssh-proxy\r\nHost: example.com",
            "example.com\r\n",
            "example.com\n",
            "example.com\0",
            "example.com extra",
            "example.com\tfoo",
        ] {
            let res = store.save_host(&HostInput {
                label: "bad-host".into(),
                address: bad_addr.into(),
                port: 22,
                ..Default::default()
            });
            assert!(
                matches!(res, Err(FlipError::InvalidArgument(_))),
                "expected InvalidArgument for address={bad_addr:?}"
            );
        }

        for good_addr in ["example.com", "10.0.0.1", "[::1]", "[2001:db8::1]", "2001:db8::1"] {
            let res = store.save_host(&HostInput {
                label: format!("ok-{good_addr}"),
                address: good_addr.into(),
                port: 22,
                ..Default::default()
            });
            assert!(res.is_ok(), "expected valid address={good_addr:?} to succeed");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn entity_cache_query_counts_constant_cold_and_zero_warm() {
        use std::ffi::c_void;
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

        unsafe extern "C" fn trace_stmt_cb(
            _mask: u32,
            ctx: *mut c_void,
            _p: *mut c_void,
            _x: *mut c_void,
        ) -> i32 {
            if !ctx.is_null() {
                let counter = unsafe { &*(ctx as *const AtomicUsize) };
                counter.fetch_add(1, AtomicOrdering::SeqCst);
            }
            0
        }

        let (store, dir) = temp_store();

        // Seed 5 groups, 100 hosts, 50 snippets, 20 jump chains, 10 identities
        let mut group_ids = Vec::new();
        for g in 0..5 {
            let grp = store
                .save_group(&GroupInput {
                    id: None,
                    label: format!("grp-{g:02}"),
                    parent_group_id: None,
                    environment: Some(HostEnvironment::Prod),
                    protection_mode: Some(HostProtectionMode::Guarded),
                    ssh_config: SshConfigData::default(),
                    password: None,
                    clear_password: false,
                    proxy_password: None,
                    clear_proxy_password: false,
                })
                .unwrap();
            group_ids.push(grp.id);
        }

        let mut host_ids = Vec::new();
        for i in 0..100 {
            let h = store
                .save_host(&HostInput {
                    label: format!("host-{i:03}"),
                    address: format!("10.1.0.{}", i + 1),
                    port: 22,
                    group_id: Some(group_ids[i % group_ids.len()].clone()),
                    tags: vec![format!("t{}", i % 4), format!("env{}", i % 2)],
                    ..Default::default()
                })
                .unwrap();
            host_ids.push(h.id);
        }

        let mut snippet_ids = Vec::new();
        for i in 0..50 {
            let s = store
                .save_snippet(&SnippetInput {
                    id: None,
                    label: format!("snip-{i:03}"),
                    script: format!("echo {i}"),
                    folder: Some(format!("folder-{}", i % 3)),
                    confirm_before_run: false,
                    tags: vec![format!("st{}", i % 3)],
                })
                .unwrap();
            snippet_ids.push(s.id);
        }

        let mut chain_ids = Vec::new();
        for i in 0..20 {
            let c = store
                .save_host_chain(
                    None,
                    &format!("chain-{i:02}"),
                    &[host_ids[i].clone(), host_ids[i + 20].clone()],
                )
                .unwrap();
            chain_ids.push(c.id);
        }

        let mut identity_ids = Vec::new();
        for i in 0..10 {
            let id = store
                .save_identity(&IdentityInput {
                    id: None,
                    label: format!("ident-{i:02}"),
                    username: format!("user{i}"),
                    password: None,
                    clear_password: false,
                    ssh_key_id: None,
                })
                .unwrap();
            identity_ids.push(id.id);
        }

        // Seed 10 recording groups with 2 panes each to verify direct PK query in get_recording_group
        let mut rec_group_ids = Vec::new();
        {
            let conn = store.conn_lock();
            let now = now_iso_utc();
            for i in 0..10 {
                let rg_id = new_uuid_v7();
                conn.execute(
                    "INSERT INTO recording_groups (id, title, layout_json, started_at, started_at_ms, ended_at, updated_at)
                     VALUES (?1, ?2, '{}', ?3, ?4, ?3, ?3)",
                    params![rg_id, format!("rec-group-{i}"), now, 1_700_000_000_000i64 + i as i64],
                )
                .unwrap();
                for p in 0..2 {
                    let lid = new_uuid_v7();
                    conn.execute(
                        "INSERT INTO session_logs (id, connection_id, host_label, file_name, size, encrypted, command_count, status, started_at, ended_at, session_kind, recording_group_id, started_at_ms)
                         VALUES (?1, ?2, ?3, ?4, 64, 0, 1, 'completed', ?5, ?5, 'local', ?6, ?7)",
                        params![
                            lid,
                            format!("conn-{i}-{p}"),
                            format!("pane-{p}"),
                            format!("{lid}.cast"),
                            now,
                            rg_id,
                            1_700_000_000_000i64 + p as i64
                        ],
                    )
                    .unwrap();
                }
                rec_group_ids.push(rg_id);
            }
        }

        // Attach SQLite statement counter via sqlite3_trace_v2
        let counter = Box::new(AtomicUsize::new(0));
        let counter_ptr = (&*counter as *const AtomicUsize) as *mut c_void;
        {
            let conn = store.conn_lock();
            unsafe {
                rusqlite::ffi::sqlite3_trace_v2(
                    conn.handle(),
                    rusqlite::ffi::SQLITE_TRACE_STMT,
                    Some(trace_stmt_cb),
                    counter_ptr,
                );
            }
        }

        // 1. Cold fill for hosts (with groups also cold): constant 3 queries (groups + hosts + batched host_tags)
        store.invalidate_entity_cache();
        counter.store(0, AtomicOrdering::SeqCst);
        let hosts = store.list_hosts().unwrap();
        let cold_hosts_queries = counter.load(AtomicOrdering::SeqCst);
        assert_eq!(hosts.len(), 100);
        assert!(
            cold_hosts_queries <= 3,
            "expected <= 3 SQLite queries for cold list_hosts on 100 hosts, got {cold_hosts_queries}"
        );

        // Warm reads for hosts and groups: ZERO SQLite queries
        counter.store(0, AtomicOrdering::SeqCst);
        for _ in 0..5 {
            assert_eq!(store.list_hosts().unwrap().len(), 100);
            assert_eq!(store.list_groups().unwrap().len(), 5);
        }
        for hid in &host_ids[..20] {
            assert_eq!(store.get_host(hid).unwrap().id, *hid);
        }
        assert_eq!(
            counter.load(AtomicOrdering::SeqCst),
            0,
            "warm list_hosts/get_host/list_groups must execute 0 SQLite queries"
        );

        // 2. Cold fill for snippets: constant 2 queries (snippets + batched snippet_tags)
        counter.store(0, AtomicOrdering::SeqCst);
        let snippets = store.list_snippets().unwrap();
        let cold_snips_queries = counter.load(AtomicOrdering::SeqCst);
        assert_eq!(snippets.len(), 50);
        assert_eq!(
            cold_snips_queries, 2,
            "expected 2 SQLite queries for cold list_snippets on 50 snippets, got {cold_snips_queries}"
        );

        // Warm reads for snippets: ZERO SQLite queries
        counter.store(0, AtomicOrdering::SeqCst);
        for _ in 0..5 {
            assert_eq!(store.list_snippets().unwrap().len(), 50);
        }
        for sid in &snippet_ids[..20] {
            assert!(store.get_snippet(sid).unwrap().is_some());
        }
        assert_eq!(
            counter.load(AtomicOrdering::SeqCst),
            0,
            "warm list_snippets/get_snippet must execute 0 SQLite queries"
        );

        // 3. Cold fill for host chains: constant 2 queries (host_chains + batched host_chain_hops)
        counter.store(0, AtomicOrdering::SeqCst);
        let chains = store.list_host_chains().unwrap();
        let cold_chains_queries = counter.load(AtomicOrdering::SeqCst);
        assert_eq!(chains.len(), 20);
        assert_eq!(
            cold_chains_queries, 2,
            "expected 2 SQLite queries for cold list_host_chains on 20 chains, got {cold_chains_queries}"
        );

        // Warm reads for host chains: ZERO SQLite queries
        counter.store(0, AtomicOrdering::SeqCst);
        for _ in 0..5 {
            assert_eq!(store.list_host_chains().unwrap().len(), 20);
        }
        for cid in &chain_ids {
            assert_eq!(store.get_host_chain(cid).unwrap().hop_host_ids.len(), 2);
        }
        assert_eq!(
            counter.load(AtomicOrdering::SeqCst),
            0,
            "warm list_host_chains/get_host_chain must execute 0 SQLite queries"
        );

        // 4. Cold fill for identities: constant 1 query; warm reads: 0 queries
        counter.store(0, AtomicOrdering::SeqCst);
        let idents = store.list_identities().unwrap();
        assert_eq!(idents.len(), 10);
        assert_eq!(counter.load(AtomicOrdering::SeqCst), 1);

        counter.store(0, AtomicOrdering::SeqCst);
        for _ in 0..5 {
            assert_eq!(store.list_identities().unwrap().len(), 10);
        }
        for iid in &identity_ids {
            assert_eq!(store.get_identity(iid).unwrap().id, *iid);
        }
        assert_eq!(
            counter.load(AtomicOrdering::SeqCst),
            0,
            "warm list_identities/get_identity must execute 0 SQLite queries"
        );

        // 5. Direct primary-key lookup in recording::get_recording_group (2 indexed queries)
        counter.store(0, AtomicOrdering::SeqCst);
        let rg = crate::recording::get_recording_group(&store, &rec_group_ids[5]).unwrap();
        let rg_queries = counter.load(AtomicOrdering::SeqCst);
        assert_eq!(rg.id, rec_group_ids[5]);
        assert_eq!(rg.panes.len(), 2);
        assert_eq!(
            rg_queries, 2,
            "expected 2 direct SQLite queries in get_recording_group, got {rg_queries}"
        );

        // Detach trace callback before dropping `counter`
        {
            let conn = store.conn_lock();
            unsafe {
                rusqlite::ffi::sqlite3_trace_v2(
                    conn.handle(),
                    0,
                    None,
                    std::ptr::null_mut(),
                );
            }
        }
        drop(counter);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sqlite_query_counts_stay_constant_for_batched_lists_and_point_lookups() {
        let (store, dir) = temp_store();

        // Seed 10 groups including a 3-level ancestor hierarchy
        let g_root = store
            .save_group(&GroupInput {
                label: "Root-Prod".into(),
                environment: Some(HostEnvironment::Prod),
                protection_mode: Some(HostProtectionMode::Guarded),
                ssh_config: SshConfigData {
                    username: Some("root-user".into()),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        let g_mid = store
            .save_group(&GroupInput {
                label: "Mid-Team".into(),
                parent_group_id: Some(g_root.id.clone()),
                ..Default::default()
            })
            .unwrap();
        let g_leaf = store
            .save_group(&GroupInput {
                label: "Leaf-Service".into(),
                parent_group_id: Some(g_mid.id.clone()),
                protection_mode: Some(HostProtectionMode::StrictReadonly),
                ..Default::default()
            })
            .unwrap();
        for i in 0..7 {
            store
                .save_group(&GroupInput {
                    label: format!("Extra-Group-{i}"),
                    ..Default::default()
                })
                .unwrap();
        }

        // Seed 10 identities
        let mut identity_ids = Vec::new();
        for i in 0..10 {
            let ident = store
                .save_identity(&IdentityInput {
                    id: None,
                    label: format!("ident-{i:02}"),
                    username: format!("user-{i:02}"),
                    password: Some("secret-pw".into()),
                    clear_password: false,
                    ssh_key_id: None,
                })
                .unwrap();
            identity_ids.push(ident.id);
        }

        // Seed 100 hosts (mix of ungrouped and 3-level grouped, with tags and favorites)
        let mut host_ids = Vec::with_capacity(100);
        for i in 0..100 {
            let group_id = if i % 2 == 0 {
                Some(g_leaf.id.clone())
            } else {
                None
            };
            let h = store
                .save_host(&HostInput {
                    label: format!("host-{i:03}"),
                    address: format!("10.20.0.{}", i + 1),
                    port: 22,
                    group_id,
                    is_favorite: i < 5,
                    tags: vec![format!("z-tag-{}", i % 4), "a-linux".into(), "m-ops".into()],
                    ssh_config: SshConfigData {
                        identity_id: if i == 0 {
                            Some(identity_ids[0].clone())
                        } else {
                            None
                        },
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .unwrap();
            host_ids.push(h.id);
        }

        // Seed 50 snippets with tags
        let mut snippet_ids = Vec::with_capacity(50);
        for i in 0..50 {
            let s = store
                .save_snippet(&SnippetInput {
                    id: None,
                    label: format!("snippet-{i:02}"),
                    script: format!("echo {i}"),
                    folder: Some(format!("folder-{}", i % 5)),
                    confirm_before_run: false,
                    tags: vec!["zebra".into(), format!("alpha-{}", i % 3)],
                })
                .unwrap();
            snippet_ids.push(s.id);
        }

        // Seed 20 jump chains with 3 hops each
        let mut chain_ids = Vec::with_capacity(20);
        for i in 0..20 {
            let hops = vec![
                host_ids[(i * 3) % host_ids.len()].clone(),
                host_ids[(i * 3 + 1) % host_ids.len()].clone(),
                host_ids[(i * 3 + 2) % host_ids.len()].clone(),
            ];
            let c = store
                .save_host_chain(None, &format!("chain-{i:02}"), &hops)
                .unwrap();
            chain_ids.push(c.id);
        }

        // Clear cache so cold list calls hit SQLite with batched queries
        store.invalidate_entity_cache();

        // Assert constant query counts for cold list calls (would be 102, 51, 21 with N+1!)
        let (q_list_hosts, hosts) = store.count_sql_queries(|| store.list_hosts().unwrap());
        assert_eq!(hosts.len(), 100);
        assert_eq!(q_list_hosts, 3, "cold list_hosts must execute exactly 3 queries (groups, hosts, batched host_tags)");

        let (q_list_snippets, snippets) = store.count_sql_queries(|| store.list_snippets().unwrap());
        assert_eq!(snippets.len(), 50);
        assert_eq!(q_list_snippets, 2, "cold list_snippets must execute exactly 2 queries (snippets, batched snippet_tags)");

        let (q_list_chains, chains) = store.count_sql_queries(|| store.list_host_chains().unwrap());
        assert_eq!(chains.len(), 20);
        assert_eq!(q_list_chains, 2, "cold list_host_chains must execute exactly 2 queries (chains, batched hops)");

        // Assert warm point lookups are served from EntityCache with 0 SQLite queries
        let (q_get_ungrouped, h_ungrouped) =
            store.count_sql_queries(|| store.get_host(&host_ids[1]).unwrap());
        assert_eq!(h_ungrouped.id, host_ids[1]);
        assert_eq!(q_get_ungrouped, 0, "warm get_host (ungrouped) must execute 0 SQLite queries");

        let (q_get_grouped, h_grouped) =
            store.count_sql_queries(|| store.get_host(&host_ids[0]).unwrap());
        assert_eq!(h_grouped.effective_environment, HostEnvironment::Prod);
        assert_eq!(h_grouped.effective_protection_mode, HostProtectionMode::StrictReadonly);
        assert_eq!(q_get_grouped, 0, "warm get_host (3-level group) must execute 0 SQLite queries");

        let (q_get_snippet, snip) =
            store.count_sql_queries(|| store.get_snippet(&snippet_ids[0]).unwrap().unwrap());
        assert_eq!(snip.id, snippet_ids[0]);
        assert_eq!(q_get_snippet, 0, "warm get_snippet must execute 0 SQLite queries");

        let (q_get_chain, chain) =
            store.count_sql_queries(|| store.get_host_chain(&chain_ids[0]).unwrap());
        assert_eq!(chain.id, chain_ids[0]);
        assert_eq!(chain.hop_host_ids.len(), 3);
        assert_eq!(q_get_chain, 0, "warm get_host_chain must execute 0 SQLite queries");

        let (q_get_ident, ident) =
            store.count_sql_queries(|| store.get_identity(&identity_ids[0]).unwrap());
        assert_eq!(ident.id, identity_ids[0]);
        assert_eq!(q_get_ident, 1, "cold get_identity must execute 1 query to populate cache");

        let (q_favs, favs) =
            store.count_sql_queries(|| store.list_favorite_host_labels().unwrap());
        assert_eq!(favs.len(), 5);
        assert_eq!(q_favs, 1, "list_favorite_host_labels must execute 1 query");

        let (q_merged, merged) =
            store.count_sql_queries(|| store.resolve_merged_host_config(&host_ids[0]).unwrap());
        assert_eq!(merged.environment, HostEnvironment::Prod);
        assert_eq!(merged.protection_mode, HostProtectionMode::StrictReadonly);
        assert_eq!(merged.username.as_deref(), Some("root-user"));
        assert!(
            q_merged <= 12,
            "resolve_merged_host_config must not scan full tables, got {q_merged} queries"
        );

        let (q_save_group, saved_g) = store.count_sql_queries(|| {
            store
                .save_group(&GroupInput {
                    id: Some(g_leaf.id.clone()),
                    label: "Leaf-Service-Updated".into(),
                    parent_group_id: Some(g_mid.id.clone()),
                    protection_mode: Some(HostProtectionMode::StrictReadonly),
                    ..Default::default()
                })
                .unwrap()
        });
        assert_eq!(saved_g.effective_environment, HostEnvironment::Prod);
        assert!(
            q_save_group <= 10,
            "save_group must stay within constant query budget, got {q_save_group} queries"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn entity_cache_coherence_across_mutations_and_mcp_policy() {
        let (store, dir) = temp_store();

        let grp = store
            .save_group(&GroupInput {
                id: None,
                label: "Prod Cluster".into(),
                parent_group_id: None,
                environment: Some(HostEnvironment::Staging),
                protection_mode: Some(HostProtectionMode::Standard),
                ssh_config: SshConfigData {
                    username: Some("groupuser".into()),
                    ..Default::default()
                },
                password: None,
                clear_password: false,
                proxy_password: None,
                clear_proxy_password: false,
            })
            .unwrap();

        let host_a = store
            .save_host(&HostInput {
                label: "alpha-01".into(),
                address: "10.2.0.1".into(),
                port: 22,
                group_id: Some(grp.id.clone()),
                ssh_config: SshConfigData {
                    username: Some("override-user".into()),
                    ..Default::default()
                },
                tags: vec!["initial".into()],
                ..Default::default()
            })
            .unwrap();

        let host_b = store
            .save_host(&HostInput {
                label: "beta-02".into(),
                address: "10.2.0.2".into(),
                port: 22,
                group_id: Some(grp.id.clone()),
                ..Default::default()
            })
            .unwrap();

        // Warm all caches
        assert_eq!(store.list_hosts().unwrap().len(), 2);
        assert_eq!(store.list_groups().unwrap().len(), 1);
        let ctx_before = crate::mcp::policy::McpVisibilityContext::build(&store);
        assert_eq!(
            ctx_before.host_gov[&host_a.id].protection_mode,
            HostProtectionMode::Standard
        );
        assert_eq!(
            ctx_before.host_gov[&host_a.id].environment,
            HostEnvironment::Staging
        );

        // 1. Mutate group protection_mode & environment -> host cache + MCP policy must update immediately
        store
            .save_group(&GroupInput {
                id: Some(grp.id.clone()),
                label: "Prod Cluster".into(),
                parent_group_id: None,
                environment: Some(HostEnvironment::Prod),
                protection_mode: Some(HostProtectionMode::StrictReadonly),
                ssh_config: SshConfigData {
                    username: Some("groupuser".into()),
                    ..Default::default()
                },
                password: None,
                clear_password: false,
                proxy_password: None,
                clear_proxy_password: false,
            })
            .unwrap();
        let h_after_grp = store.get_host(&host_a.id).unwrap();
        assert_eq!(h_after_grp.effective_environment, HostEnvironment::Prod);
        assert_eq!(
            h_after_grp.effective_protection_mode,
            HostProtectionMode::StrictReadonly
        );
        let ctx_after_grp = crate::mcp::policy::McpVisibilityContext::build(&store);
        assert_eq!(
            ctx_after_grp.host_gov[&host_a.id].environment,
            HostEnvironment::Prod
        );
        assert_eq!(
            ctx_after_grp.host_gov[&host_a.id].protection_mode,
            HostProtectionMode::StrictReadonly
        );

        // 2. Toggle favorite on host_b -> reflected in get_host, list_hosts ordering, and MCP context
        let fav_b = store.toggle_host_favorite(&host_b.id, true).unwrap();
        assert!(fav_b.is_favorite);
        assert!(store.get_host(&host_b.id).unwrap().is_favorite);
        let ordered = store.list_hosts().unwrap();
        assert_eq!(ordered[0].id, host_b.id, "favorited host must sort first");
        assert!(
            crate::mcp::policy::McpVisibilityContext::build(&store).hosts_by_id[&host_b.id]
                .is_favorite
        );

        // 3. Touch last_used_at -> reflected in get_host
        store.touch_host_last_used(&host_a.id).unwrap();
        assert!(store.get_host(&host_a.id).unwrap().last_used_at.is_some());

        // 4. Batch update host tags -> reflected in get_host & list_hosts
        store
            .batch_update_host_tags(
                &[host_a.id.clone()],
                &["canary".into()],
                &["initial".into()],
            )
            .unwrap();
        let h_tags = store.get_host(&host_a.id).unwrap();
        assert_eq!(h_tags.tags, vec!["canary".to_string()]);

        // 5. apply_group_defaults_to_members -> clears username override in cache
        let cleared = store
            .apply_group_defaults_to_members(&grp.id, false, true, false, false, false)
            .unwrap();
        assert_eq!(cleared, 1);
        assert_eq!(store.get_host(&host_a.id).unwrap().ssh_config.username, None);

        // 6. Delete host_a -> removed from get_host, list_hosts, and MCP context
        store.delete_host(&host_a.id).unwrap();
        assert!(store.get_host(&host_a.id).is_err());
        assert_eq!(store.list_hosts().unwrap().len(), 1);
        assert!(
            !crate::mcp::policy::McpVisibilityContext::build(&store)
                .hosts_by_id
                .contains_key(&host_a.id)
        );

        // 7. Snippet, host chain, and identity coherence
        let snip = store
            .save_snippet(&SnippetInput {
                id: None,
                label: "deploy".into(),
                script: "echo v1".into(),
                folder: None,
                confirm_before_run: false,
                tags: vec!["ops".into()],
            })
            .unwrap();
        assert_eq!(store.list_snippets().unwrap().len(), 1);
        store
            .save_snippet(&SnippetInput {
                id: Some(snip.id.clone()),
                label: "deploy".into(),
                script: "echo v2".into(),
                folder: None,
                confirm_before_run: true,
                tags: vec!["ops".into(), "prod".into()],
            })
            .unwrap();
        let snip_updated = store.get_snippet(&snip.id).unwrap().unwrap();
        assert_eq!(snip_updated.script, "echo v2");
        assert!(snip_updated.confirm_before_run);
        assert_eq!(snip_updated.tags, vec!["ops".to_string(), "prod".to_string()]);
        store.delete_snippet(&snip.id).unwrap();
        assert!(store.get_snippet(&snip.id).unwrap().is_none());

        let chain = store
            .save_host_chain(None, "jump-1", &[host_b.id.clone()])
            .unwrap();
        assert_eq!(store.list_host_chains().unwrap().len(), 1);
        store
            .save_host_chain(Some(chain.id.clone()), "jump-1-renamed", &[host_b.id.clone()])
            .unwrap();
        assert_eq!(
            store.get_host_chain(&chain.id).unwrap().label,
            "jump-1-renamed"
        );
        store.delete_host_chain(&chain.id).unwrap();
        assert!(store.get_host_chain(&chain.id).is_err());

        let key = store
            .generate_ssh_key(&SshKeyGenerateInput {
                label: "temp-key".into(),
                key_type: "ed25519".into(),
                passphrase: None,
            })
            .unwrap();
        let ident = store
            .save_identity(&IdentityInput {
                id: None,
                label: "ops-id".into(),
                username: "ops".into(),
                password: None,
                clear_password: false,
                ssh_key_id: Some(key.id.clone()),
            })
            .unwrap();
        assert_eq!(
            store.get_identity(&ident.id).unwrap().ssh_key_id.as_deref(),
            Some(key.id.as_str())
        );
        // Deleting referenced SSH key triggers ON DELETE SET NULL on identities.ssh_key_id
        store.delete_ssh_key(&key.id).unwrap();
        assert_eq!(store.get_identity(&ident.id).unwrap().ssh_key_id, None);
        store.delete_identity(&ident.id).unwrap();
        assert!(store.get_identity(&ident.id).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn point_lookups_and_batched_lists_preserve_ordering_governance_and_not_found() {
        let (store, dir) = temp_store();

        // Missing-ID NotFound / None semantics
        assert!(matches!(
            store.get_host("nonexistent-host"),
            Err(FlipError::NotFound(_))
        ));
        assert!(matches!(
            store.get_host_chain("nonexistent-chain"),
            Err(FlipError::NotFound(_))
        ));
        assert!(matches!(
            store.get_identity("nonexistent-identity"),
            Err(FlipError::NotFound(_))
        ));
        assert!(store.get_snippet("nonexistent-snippet").unwrap().is_none());

        // Host tag ordering (ORDER BY t.name ASC) in both get_host and list_hosts
        let h1 = store
            .save_host(&HostInput {
                label: "Zeta".into(),
                address: "10.0.0.1".into(),
                port: 22,
                is_favorite: true,
                tags: vec!["zeta".into(), "alpha".into(), "middle".into()],
                ..Default::default()
            })
            .unwrap();
        let h2 = store
            .save_host(&HostInput {
                label: "alpha-fav".into(),
                address: "10.0.0.2".into(),
                port: 22,
                is_favorite: true,
                tags: vec!["b-tag".into(), "a-tag".into()],
                ..Default::default()
            })
            .unwrap();
        let h3 = store
            .save_host(&HostInput {
                label: "not-fav".into(),
                address: "10.0.0.3".into(),
                port: 22,
                is_favorite: false,
                ..Default::default()
            })
            .unwrap();

        assert_eq!(h1.tags, vec!["alpha", "middle", "zeta"]);
        let listed_hosts = store.list_hosts().unwrap();
        let listed_h1 = listed_hosts.iter().find(|h| h.id == h1.id).unwrap();
        assert_eq!(listed_h1.tags, vec!["alpha", "middle", "zeta"]);
        assert_eq!(store.get_host(&h1.id).unwrap().tags, vec!["alpha", "middle", "zeta"]);

        // Favorite host labels: only favorites, sorted case-insensitively
        let favs = store.list_favorite_host_labels().unwrap();
        assert_eq!(
            favs,
            vec![
                (h2.id.clone(), "alpha-fav".to_string()),
                (h1.id.clone(), "Zeta".to_string()),
            ]
        );

        // Snippet tag ordering (ORDER BY t.name ASC) in both get_snippet and list_snippets
        let snip = store
            .save_snippet(&SnippetInput {
                id: None,
                label: "deploy".into(),
                script: "echo deploy".into(),
                folder: None,
                confirm_before_run: false,
                tags: vec!["prod".into(), "ci".into(), "ops".into()],
            })
            .unwrap();
        assert_eq!(snip.tags, vec!["ci", "ops", "prod"]);
        assert_eq!(
            store.get_snippet(&snip.id).unwrap().unwrap().tags,
            vec!["ci", "ops", "prod"]
        );
        assert_eq!(store.list_snippets().unwrap()[0].tags, vec!["ci", "ops", "prod"]);

        // Host chain hop ordering (ORDER BY seq ASC, independent of host_id lexicographical order)
        let expected_hops = vec![h3.id.clone(), h1.id.clone(), h2.id.clone()];
        let chain = store
            .save_host_chain(None, "custom-hop-order", &expected_hops)
            .unwrap();
        assert_eq!(chain.hop_host_ids, expected_hops);
        assert_eq!(store.get_host_chain(&chain.id).unwrap().hop_host_ids, expected_hops);
        assert_eq!(store.list_host_chains().unwrap()[0].hop_host_ids, expected_hops);

        // Cycle safety when walking ancestors on corrupted/cyclic DB rows
        let g1 = store
            .save_group(&GroupInput {
                label: "Cycle-A".into(),
                ..Default::default()
            })
            .unwrap();
        let g2 = store
            .save_group(&GroupInput {
                label: "Cycle-B".into(),
                parent_group_id: Some(g1.id.clone()),
                ..Default::default()
            })
            .unwrap();
        // Force a cycle directly in SQLite to verify MAX_GROUP_DEPTH / visited guard never loops
        {
            let conn = store.conn_lock();
            conn.execute(
                "UPDATE groups SET parent_group_id = ?1 WHERE id = ?2",
                params![g2.id, g1.id],
            )
            .unwrap();
        }
        store.invalidate_entity_cache();
        let h_cycle = store
            .save_host(&HostInput {
                label: "cycle-host".into(),
                address: "10.0.0.9".into(),
                port: 22,
                group_id: Some(g2.id.clone()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(h_cycle.effective_environment, HostEnvironment::Unknown);
        let merged_cycle = store.resolve_merged_host_config(&h_cycle.id).unwrap();
        assert_eq!(merged_cycle.environment, HostEnvironment::Unknown);

        let _ = fs::remove_dir_all(&dir);
    }
}
