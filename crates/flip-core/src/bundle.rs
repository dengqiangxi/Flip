use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use data_encoding::HEXLOWER;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use rusqlite::{TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::crypto::{
    ARGON2_M_KIB, ARGON2_P_COST, ARGON2_T_COST, derive_kek_from_passphrase, encrypt_db_field,
    hkdf_derive_32, random_bytes,
};
use crate::error::{FlipError, FlipResult};
use crate::paths::{set_mode_0600, set_mode_0700};
use crate::recording::{SessionLogRecord, list_session_logs, load_session_key, recordings_dir};
use crate::shell_integration::osc::filter_secret_command;
use crate::store::entities::{
    GroupRecord, HardwareKeyRecord, HostChainRecord, HostRecord, IdentityRecord, KeyStorageMode,
    KnownHostRecord, PortForwardRuleRecord, SnippetRecord, SshCertificateRecord, SshConfigData,
    SshKeyRecord, compute_pubkey_fingerprint,
};
use crate::store::history::CommandHistoryRecord;
use crate::store::knowledge::{
    OpsKnowledgeInput, OpsKnowledgeRecord, OpsKnowledgeScopeType,
    validate_and_normalize_ops_knowledge,
};
use crate::store::settings::{AppSettings, ThemeDefinition, validate_theme_colors};
use crate::store::{
    McpServerRecord, Store, SyncTombstoneRecord, TagRecord, WorkspaceRecord, clear_tombstone_conn,
    host_sync_natural_key, known_host_sync_natural_key, new_uuid_v7, now_iso_utc, parse_ts_secs,
    pf_rule_sync_natural_key, record_tombstone_conn,
};

pub const BUNDLE_FORMAT_VERSION: u32 = 1;
pub const BUNDLE_FORMAT_VERSION_V2: u32 = 2;
const SECRETS_MAGIC: &[u8; 8] = b"FLIPSEC1";
const SECRETS_VERSION: u8 = 1;
const SECRETS_HEADER_LEN: usize = 8 + 1 + 16 + 4 + 4 + 4 + 24;
const PAYLOAD_V2_MAGIC: &[u8; 8] = b"FLIPPAY2";
const PAYLOAD_V2_VERSION: u8 = 2;
const PAYLOAD_V2_HEADER_LEN: usize = 8 + 1 + 16 + 4 + 4 + 4 + 24;
const HKDF_DOMAIN_SECRETS: &[u8] = b"flip-export-secrets-v1";
const HKDF_DOMAIN_MANIFEST_HMAC: &[u8] = b"flip-export-manifest-hmac-v1";
const HKDF_DOMAIN_PAYLOAD_V2: &[u8] = b"flip-export-payload-v2";

const MAX_BUNDLE_ZIP_BYTES: u64 = 512 * 1024 * 1024;
const MAX_UNCOMPRESSED_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const MAX_JSON_ENTRY_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 5000;
const MIN_ARGON2_M_KIB: u32 = 8 * 1024;
const MAX_ARGON2_M_KIB: u32 = 512 * 1024;
const MIN_ARGON2_T_COST: u32 = 1;
const MAX_ARGON2_T_COST: u32 = 20;
const MIN_ARGON2_P_COST: u32 = 1;
const MAX_ARGON2_P_COST: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportStrategy {
    Merge,
    Skip,
    Replace,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleIncludes {
    pub secrets: bool,
    pub history: bool,
    pub logs: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BundleKdfParams {
    pub algorithm: String,
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleManifest {
    pub format_version: u32,
    pub app_version: String,
    pub exported_at: String,
    pub encrypted: bool,
    pub includes: BundleIncludes,
    pub checksums: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<BundleKdfParams>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportOptions {
    pub with_secrets: bool,
    pub include_history: bool,
    pub include_logs: bool,
    #[serde(default)]
    pub plaintext_json: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportSensitiveSummary {
    pub hosts_count: usize,
    pub groups_count: usize,
    pub identities_count: usize,
    pub ssh_keys_count: usize,
    pub known_hosts_count: usize,
    pub port_forward_rules_count: usize,
    pub host_chains_count: usize,
    pub snippets_count: usize,
    pub custom_themes_count: usize,
    pub identity_passwords: usize,
    pub proxy_passwords: usize,
    pub embedded_private_keys: usize,
    pub key_passphrases: usize,
    pub named_secrets: usize,
    pub encrypted_session_logs: usize,
    pub plaintext_session_logs: usize,
    pub history_entries: usize,
    pub total_sensitive_items: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportResult {
    pub output_path: String,
    pub bytes_written: u64,
    pub encrypted: bool,
    pub authenticated: bool,
    pub format: String,
    pub summary: ExportSensitiveSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleValidationReport {
    pub valid: bool,
    pub format_version: u32,
    pub app_version: String,
    pub exported_at: String,
    pub encrypted: bool,
    pub authenticated: bool,
    pub includes: BundleIncludes,
    pub file_count: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportDiffItem {
    pub entity_type: String,
    pub action: String, // "add" | "update" | "conflict_keep_local" | "skip" | "delete"
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportEntityCounts {
    pub added: usize,
    pub updated: usize,
    pub conflicts: usize,
    pub skipped: usize,
    pub deleted: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreviewReport {
    pub format_version: u32,
    pub app_version: String,
    pub exported_at: String,
    pub strategy: ImportStrategy,
    pub encrypted: bool,
    pub authenticated: bool,
    pub includes: BundleIncludes,
    pub counts_by_type: BTreeMap<String, ImportEntityCounts>,
    pub totals: ImportEntityCounts,
    pub id_mappings_count: usize,
    pub diffs: Vec<ImportDiffItem>,
    pub file_ref_missing_warnings: Vec<String>,
    pub warnings: Vec<String>,
    #[serde(default)]
    pub governance_downgrades: Vec<String>,
    #[serde(default)]
    pub requires_governance_downgrade_confirm: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportExecutionResult {
    pub preview: ImportPreviewReport,
    pub applied: bool,
}

/// Sanitized non-sensitive bundle dataset written to `data/*.json` (and plaintext JSON export).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleDataSnapshot {
    #[serde(default)]
    pub groups: Vec<GroupRecord>,
    #[serde(default)]
    pub hosts: Vec<HostRecord>,
    #[serde(default)]
    pub ssh_keys: Vec<SshKeyRecord>,
    #[serde(default)]
    pub ssh_certificates: Vec<SshCertificateRecord>,
    #[serde(default)]
    pub hardware_keys: Vec<HardwareKeyRecord>,
    #[serde(default)]
    pub identities: Vec<IdentityRecord>,
    #[serde(default)]
    pub known_hosts: Vec<KnownHostRecord>,
    #[serde(default)]
    pub port_forward_rules: Vec<PortForwardRuleRecord>,
    #[serde(default)]
    pub host_chains: Vec<HostChainRecord>,
    #[serde(default)]
    pub snippets: Vec<SnippetRecord>,
    #[serde(default)]
    pub tags: Vec<TagRecord>,
    #[serde(default)]
    pub themes: Vec<ThemeDefinition>,
    #[serde(default)]
    pub settings: Option<AppSettings>,
    #[serde(default)]
    pub workspaces: Vec<WorkspaceRecord>,
    #[serde(default)]
    pub mcp_servers: Vec<McpServerRecord>,
    #[serde(default)]
    pub ops_knowledge: Vec<OpsKnowledgeRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sync_tombstones: Vec<SyncTombstoneRecord>,
}

/// Encrypted v2 full-bundle envelope payload (`payload.enc`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct BundleV2Envelope {
    files: BTreeMap<String, Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secrets: Option<BundleSecretsPayload>,
}

/// Sensitive secret payload encrypted inside `secrets.enc` ONLY when `--with-secrets` or encrypted logs are exported.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BundleSecretsPayload {
    #[serde(default)]
    group_passwords: BTreeMap<String, String>,
    #[serde(default)]
    host_passwords: BTreeMap<String, String>,
    #[serde(default)]
    group_proxy_passwords: BTreeMap<String, String>,
    #[serde(default)]
    host_proxy_passwords: BTreeMap<String, String>,
    #[serde(default)]
    identity_passwords: BTreeMap<String, String>,
    #[serde(default)]
    ssh_key_private_pems: BTreeMap<String, String>,
    #[serde(default)]
    ssh_key_passphrases: BTreeMap<String, String>,
    #[serde(default)]
    named_secrets: BTreeMap<String, String>,
    #[serde(default)]
    session_log_keys_hex: BTreeMap<String, String>,
}

impl Drop for BundleSecretsPayload {
    fn drop(&mut self) {
        for v in self.group_passwords.values_mut() {
            v.zeroize();
        }
        for v in self.host_passwords.values_mut() {
            v.zeroize();
        }
        for v in self.group_proxy_passwords.values_mut() {
            v.zeroize();
        }
        for v in self.host_proxy_passwords.values_mut() {
            v.zeroize();
        }
        for v in self.identity_passwords.values_mut() {
            v.zeroize();
        }
        for v in self.ssh_key_private_pems.values_mut() {
            v.zeroize();
        }
        for v in self.ssh_key_passphrases.values_mut() {
            v.zeroize();
        }
        for v in self.named_secrets.values_mut() {
            v.zeroize();
        }
        for v in self.session_log_keys_hex.values_mut() {
            v.zeroize();
        }
    }
}

struct ParsedBundle {
    manifest: BundleManifest,
    authenticated: bool,
    present_types: BTreeSet<String>,
    data: BundleDataSnapshot,
    secrets: Option<BundleSecretsPayload>,
    history: Option<Vec<CommandHistoryRecord>>,
    session_logs: Option<Vec<SessionLogRecord>>,
    log_blobs: HashMap<String, Vec<u8>>,
    warnings: Vec<String>,
}

// =============================================================================
// Safe Atomic Output + Crypto Helpers
// =============================================================================

pub use flip_primitives::paths::{reject_unsafe_dest, write_atomic_0600};

fn sha256_hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(&Sha256::digest(bytes))
}

/// Derive `secrets_key`, `manifest_mac_key`, and v2 `payload_key` from a SINGLE Argon2id derivation via HKDF-SHA256 (§6.17).
fn derive_bundle_keys(
    passphrase: &str,
    salt: &[u8; 16],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> FlipResult<(
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 32]>,
)> {
    let root = derive_kek_from_passphrase(passphrase.as_bytes(), salt, m_kib, t_cost, p_cost)?;
    let secrets_key = hkdf_derive_32(&*root, salt, HKDF_DOMAIN_SECRETS)?;
    let mac_key = hkdf_derive_32(&*root, salt, HKDF_DOMAIN_MANIFEST_HMAC)?;
    let payload_key = hkdf_derive_32(&*root, salt, HKDF_DOMAIN_PAYLOAD_V2)?;
    Ok((secrets_key, mac_key, payload_key))
}

fn encrypt_v2_envelope(
    envelope: &BundleV2Envelope,
    payload_key: &[u8; 32],
    salt: &[u8; 16],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> FlipResult<Vec<u8>> {
    let raw_json = Zeroizing::new(
        serde_json::to_vec(envelope)
            .map_err(|e| FlipError::Storage(format!("v2 envelope serialize failed: {e}")))?,
    );
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&raw_json)?;
    let compressed = Zeroizing::new(encoder.finish()?);

    let nonce_bytes = random_bytes::<24>()?;
    let mut header = Vec::with_capacity(PAYLOAD_V2_HEADER_LEN);
    header.extend_from_slice(PAYLOAD_V2_MAGIC);
    header.push(PAYLOAD_V2_VERSION);
    header.extend_from_slice(salt);
    header.extend_from_slice(&m_kib.to_be_bytes());
    header.extend_from_slice(&t_cost.to_be_bytes());
    header.extend_from_slice(&p_cost.to_be_bytes());
    header.extend_from_slice(&nonce_bytes);

    let cipher = XChaCha20Poly1305::new(payload_key.into());
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: &compressed,
                aad: &header,
            },
        )
        .map_err(|_| FlipError::Crypto("failed to encrypt v2 payload.enc".into()))?;

    let mut out = header;
    out.extend_from_slice(&ct);
    Ok(out)
}

fn decrypt_v2_envelope(
    blob: &[u8],
    payload_key: &[u8; 32],
    expected_kdf: &BundleKdfParams,
) -> FlipResult<BundleV2Envelope> {
    if blob.len() < PAYLOAD_V2_HEADER_LEN + 16 {
        return Err(FlipError::Crypto("truncated v2 payload.enc blob".into()));
    }
    let header = &blob[..PAYLOAD_V2_HEADER_LEN];
    if &header[0..8] != PAYLOAD_V2_MAGIC || header[8] != PAYLOAD_V2_VERSION {
        return Err(FlipError::Crypto(
            "invalid v2 payload.enc magic or version".into(),
        ));
    }
    let salt_hex = HEXLOWER.encode(&header[9..25]);
    let m_kib = u32::from_be_bytes(header[25..29].try_into().unwrap());
    let t_cost = u32::from_be_bytes(header[29..33].try_into().unwrap());
    let p_cost = u32::from_be_bytes(header[33..37].try_into().unwrap());
    if salt_hex != expected_kdf.salt_hex
        || m_kib != expected_kdf.m_kib
        || t_cost != expected_kdf.t_cost
        || p_cost != expected_kdf.p_cost
    {
        return Err(FlipError::Crypto(
            "payload.enc KDF header does not match manifest".into(),
        ));
    }
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes.copy_from_slice(&header[37..61]);
    let cipher = XChaCha20Poly1305::new(payload_key.into());
    let compressed = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(nonce_bytes),
                Payload {
                    msg: &blob[PAYLOAD_V2_HEADER_LEN..],
                    aad: header,
                },
            )
            .map_err(|_| {
                FlipError::Crypto(
                    "payload.enc decryption failed (wrong passphrase or tampered)".into(),
                )
            })?,
    );
    let mut decoder =
        ZlibDecoder::new(compressed.as_slice()).take(MAX_UNCOMPRESSED_TOTAL_BYTES + 1);
    let mut raw_json = Zeroizing::new(Vec::new());
    decoder.read_to_end(&mut raw_json)?;
    if raw_json.len() as u64 > MAX_UNCOMPRESSED_TOTAL_BYTES {
        return Err(FlipError::InvalidArgument(
            "v2 payload.enc uncompressed size exceeds safety limit".into(),
        ));
    }
    serde_json::from_slice(&raw_json)
        .map_err(|e| FlipError::Crypto(format!("corrupt v2 payload.enc JSON: {e}")))
}

fn compute_manifest_hmac(manifest: &BundleManifest, mac_key: &[u8; 32]) -> FlipResult<String> {
    let mut unsigned = manifest.clone();
    unsigned.hmac = None;
    let canonical = serde_json::to_vec(&unsigned)
        .map_err(|e| FlipError::Storage(format!("manifest serialize failed: {e}")))?;
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(mac_key)
        .map_err(|_| FlipError::Crypto("HMAC init failed".into()))?;
    mac.update(&canonical);
    Ok(HEXLOWER.encode(&mac.finalize().into_bytes()))
}

fn verify_manifest_hmac(manifest: &BundleManifest, mac_key: &[u8; 32]) -> FlipResult<()> {
    let expected_hex = manifest
        .hmac
        .as_deref()
        .ok_or_else(|| FlipError::Crypto("manifest missing HMAC".into()))?;
    let expected = HEXLOWER
        .decode(expected_hex.as_bytes())
        .map_err(|_| FlipError::Crypto("malformed manifest HMAC hex".into()))?;
    let mut unsigned = manifest.clone();
    unsigned.hmac = None;
    let canonical = serde_json::to_vec(&unsigned)
        .map_err(|e| FlipError::Storage(format!("manifest serialize failed: {e}")))?;
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(mac_key)
        .map_err(|_| FlipError::Crypto("HMAC init failed".into()))?;
    mac.update(&canonical);
    mac.verify_slice(&expected).map_err(|_| {
        FlipError::Crypto(
            "bundle HMAC verification failed (wrong passphrase or tampered manifest)".into(),
        )
    })
}

fn encrypt_secrets_blob(
    payload: &BundleSecretsPayload,
    secrets_key: &[u8; 32],
    salt: &[u8; 16],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> FlipResult<Vec<u8>> {
    let pt = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|e| FlipError::Storage(format!("secrets serialize failed: {e}")))?,
    );
    let nonce_bytes = random_bytes::<24>()?;
    let mut header = Vec::with_capacity(SECRETS_HEADER_LEN);
    header.extend_from_slice(SECRETS_MAGIC);
    header.push(SECRETS_VERSION);
    header.extend_from_slice(salt);
    header.extend_from_slice(&m_kib.to_be_bytes());
    header.extend_from_slice(&t_cost.to_be_bytes());
    header.extend_from_slice(&p_cost.to_be_bytes());
    header.extend_from_slice(&nonce_bytes);

    let cipher = XChaCha20Poly1305::new(secrets_key.into());
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: &pt,
                aad: &header,
            },
        )
        .map_err(|_| FlipError::Crypto("failed to encrypt secrets.enc".into()))?;

    let mut out = header;
    out.extend_from_slice(&ct);
    Ok(out)
}

fn decrypt_secrets_blob(
    blob: &[u8],
    secrets_key: &[u8; 32],
    expected_kdf: &BundleKdfParams,
) -> FlipResult<BundleSecretsPayload> {
    if blob.len() < SECRETS_HEADER_LEN + 16 {
        return Err(FlipError::Crypto("truncated secrets.enc blob".into()));
    }
    let header = &blob[..SECRETS_HEADER_LEN];
    if &header[0..8] != SECRETS_MAGIC || header[8] != SECRETS_VERSION {
        return Err(FlipError::Crypto(
            "invalid secrets.enc magic or version".into(),
        ));
    }
    let salt_hex = HEXLOWER.encode(&header[9..25]);
    let m_kib = u32::from_be_bytes(header[25..29].try_into().unwrap());
    let t_cost = u32::from_be_bytes(header[29..33].try_into().unwrap());
    let p_cost = u32::from_be_bytes(header[33..37].try_into().unwrap());
    if salt_hex != expected_kdf.salt_hex
        || m_kib != expected_kdf.m_kib
        || t_cost != expected_kdf.t_cost
        || p_cost != expected_kdf.p_cost
    {
        return Err(FlipError::Crypto(
            "secrets.enc KDF header does not match manifest".into(),
        ));
    }
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes.copy_from_slice(&header[37..61]);
    let cipher = XChaCha20Poly1305::new(secrets_key.into());
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(nonce_bytes),
                Payload {
                    msg: &blob[SECRETS_HEADER_LEN..],
                    aad: header,
                },
            )
            .map_err(|_| {
                FlipError::Crypto(
                    "secrets.enc decryption failed (wrong passphrase or tampered)".into(),
                )
            })?,
    );
    serde_json::from_slice(&pt)
        .map_err(|e| FlipError::Crypto(format!("corrupt secrets.enc JSON: {e}")))
}

fn validate_zip_entry_name(name: &str) -> FlipResult<()> {
    if name.is_empty()
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains(':')
    {
        return Err(FlipError::InvalidArgument(format!(
            "unsafe path in bundle archive: '{name}'"
        )));
    }
    for comp in name.split('/') {
        if comp == ".." || comp == "." || comp.is_empty() {
            return Err(FlipError::InvalidArgument(format!(
                "path traversal or empty component in bundle archive: '{name}'"
            )));
        }
    }
    Ok(())
}

// =============================================================================
// Export Summary & Bundle Export
// =============================================================================

pub fn preview_export_summary(
    store: &Store,
    _data_dir: &Path,
    opts: &ExportOptions,
) -> FlipResult<ExportSensitiveSummary> {
    let groups = store.list_groups()?;
    let hosts = store.list_hosts()?;
    let identities = store.list_identities()?;
    let ssh_keys = store.list_ssh_keys()?;
    let known_hosts = store.list_app_known_hosts()?;
    let pf_rules = store.list_port_forward_rules()?;
    let chains = store.list_host_chains()?;
    let snippets = store.list_snippets()?;
    let custom_themes = store
        .list_themes()?
        .into_iter()
        .filter(|t| !t.is_builtin)
        .count();

    let identity_passwords = identities.iter().filter(|i| i.has_password).count()
        + groups.iter().filter(|g| g.has_password).count()
        + hosts.iter().filter(|h| h.has_password).count();
    let proxy_passwords = groups.iter().filter(|g| g.has_proxy_password).count()
        + hosts.iter().filter(|h| h.has_proxy_password).count();
    let embedded_private_keys = ssh_keys
        .iter()
        .filter(|k| k.storage_mode == KeyStorageMode::Embedded && k.has_private_key)
        .count();
    let key_passphrases = ssh_keys.iter().filter(|k| k.has_passphrase).count();
    let named_secrets = store
        .list_secret_names()?
        .into_iter()
        .filter(|n| !n.starts_with("__flip_"))
        .count();

    let logs = if opts.include_logs {
        list_session_logs(store)?
    } else {
        Vec::new()
    };
    let encrypted_session_logs = logs.iter().filter(|l| l.encrypted).count();
    let plaintext_session_logs = logs.iter().filter(|l| !l.encrypted).count();

    let history_entries = if opts.include_history {
        store.list_all_command_history(50_000)?.len()
    } else {
        0
    };

    let total_sensitive_items = if opts.with_secrets {
        identity_passwords
            + proxy_passwords
            + embedded_private_keys
            + key_passphrases
            + named_secrets
            + encrypted_session_logs
    } else {
        encrypted_session_logs
    };

    Ok(ExportSensitiveSummary {
        hosts_count: hosts.len(),
        groups_count: groups.len(),
        identities_count: identities.len(),
        ssh_keys_count: ssh_keys.len(),
        known_hosts_count: known_hosts.len(),
        port_forward_rules_count: pf_rules.len(),
        host_chains_count: chains.len(),
        snippets_count: snippets.len(),
        custom_themes_count: custom_themes,
        identity_passwords,
        proxy_passwords,
        embedded_private_keys,
        key_passphrases,
        named_secrets,
        encrypted_session_logs,
        plaintext_session_logs,
        history_entries,
        total_sensitive_items,
    })
}

fn collect_sanitized_snapshot(store: &Store) -> FlipResult<BundleDataSnapshot> {
    let mut groups = store.list_groups()?;
    for g in &mut groups {
        g.has_password = false;
        g.has_proxy_password = false;
    }
    let mut hosts = store.list_hosts()?;
    for h in &mut hosts {
        h.has_password = false;
        h.has_proxy_password = false;
    }
    let mut ssh_keys = store.list_ssh_keys()?;
    for k in &mut ssh_keys {
        k.has_passphrase = false;
        if k.storage_mode == KeyStorageMode::Embedded {
            k.has_private_key = false;
        }
    }
    let ssh_certificates = store.list_all_ssh_certificates()?;
    let hardware_keys = store.list_hardware_keys()?;
    let mut identities = store.list_identities()?;
    for i in &mut identities {
        i.has_password = false;
    }
    let known_hosts = store.list_app_known_hosts()?;
    let port_forward_rules = store.list_port_forward_rules()?;
    let host_chains = store.list_host_chains()?;
    let snippets = store.list_snippets()?;
    let tags = store.list_tags()?;
    let themes: Vec<ThemeDefinition> = store
        .list_themes()?
        .into_iter()
        .filter(|t| !t.is_builtin)
        .collect();
    let settings = Some(store.get_settings()?);
    let workspaces = store.list_workspaces()?;
    let mcp_servers = store.list_mcp_servers()?;
    let ops_knowledge = store.list_all_ops_knowledge()?;
    let sync_tombstones = store.list_sync_tombstones()?;

    Ok(BundleDataSnapshot {
        groups,
        hosts,
        ssh_keys,
        ssh_certificates,
        hardware_keys,
        identities,
        known_hosts,
        port_forward_rules,
        host_chains,
        snippets,
        tags,
        themes,
        settings,
        workspaces,
        mcp_servers,
        ops_knowledge,
        sync_tombstones,
    })
}

pub fn export_bundle(
    store: &Store,
    data_dir: &Path,
    dest_path: &Path,
    opts: &ExportOptions,
    passphrase: Option<&str>,
) -> FlipResult<ExportResult> {
    export_bundle_internal(store, data_dir, dest_path, opts, passphrase, false)
}

/// Export a Bundle v2 archive with full-payload XChaCha20-Poly1305 envelope encryption (`payload.enc`)
/// so `data/*.json`, `history/*.json`, `sync_tombstones`, and `secrets` are all encrypted at rest.
pub fn export_bundle_v2(
    store: &Store,
    data_dir: &Path,
    dest_path: &Path,
    opts: &ExportOptions,
    passphrase: &str,
) -> FlipResult<ExportResult> {
    export_bundle_internal(store, data_dir, dest_path, opts, Some(passphrase), true)
}

fn export_bundle_internal(
    store: &Store,
    data_dir: &Path,
    dest_path: &Path,
    opts: &ExportOptions,
    passphrase: Option<&str>,
    encrypt_envelope: bool,
) -> FlipResult<ExportResult> {
    reject_unsafe_dest(dest_path)?;
    let summary = preview_export_summary(store, data_dir, opts)?;

    // Plaintext sanitized JSON mode (§6.17 #2): strictly strips ALL secrets!
    if opts.plaintext_json {
        if opts.with_secrets {
            return Err(FlipError::InvalidArgument(
                "plaintext JSON export cannot include secrets; use .flip bundle with passphrase"
                    .into(),
            ));
        }
        let snapshot = collect_sanitized_snapshot(store)?;
        let json = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| FlipError::Storage(format!("plaintext export serialize failed: {e}")))?;
        let bytes_written = write_atomic_0600(dest_path, &json)?;
        return Ok(ExportResult {
            output_path: dest_path.display().to_string(),
            bytes_written,
            encrypted: false,
            authenticated: false,
            format: "plaintext_json".into(),
            summary,
        });
    }

    let pass_clean = passphrase.map(str::trim).filter(|s| !s.is_empty());

    // §6.17: --with-secrets or full-envelope encryption (v2) requires passphrase (>= 6 chars)
    if opts.with_secrets || encrypt_envelope {
        match pass_clean {
            None => {
                return Err(FlipError::InvalidArgument(
                    "encrypted export requires an encryption passphrase".into(),
                ));
            }
            Some(p) if p.len() < 6 => {
                return Err(FlipError::InvalidArgument(
                    "export passphrase must be at least 6 characters".into(),
                ));
            }
            _ => {}
        }
    }

    // §6.17: --include-logs with ANY encrypted session log MUST refuse export without passphrase!
    if opts.include_logs && summary.encrypted_session_logs > 0 && pass_clean.is_none() {
        return Err(FlipError::InvalidArgument(format!(
            "cannot export {} encrypted session log(s) without an export passphrase; provide a passphrase to re-encrypt log keys",
            summary.encrypted_session_logs
        )));
    }
    if let Some(p) = pass_clean
        && p.len() < 6
    {
        return Err(FlipError::InvalidArgument(
            "export passphrase must be at least 6 characters".into(),
        ));
    }

    let snapshot = collect_sanitized_snapshot(store)?;
    let need_secrets_blob =
        opts.with_secrets || (opts.include_logs && summary.encrypted_session_logs > 0);

    let secrets_payload = if need_secrets_blob {
        let mut sec = BundleSecretsPayload::default();
        if opts.with_secrets {
            // Require unlocked vault so we never silently omit secrets!
            let _ = store.require_dek()?;
            for g in &snapshot.groups {
                if let Some(pw) = store.decrypt_entity_password("groups", &g.id)? {
                    sec.group_passwords.insert(g.id.clone(), pw.to_string());
                }
                if let Some(pw) = store.decrypt_proxy_password("groups", &g.id)? {
                    sec.group_proxy_passwords
                        .insert(g.id.clone(), pw.to_string());
                }
            }
            for h in &snapshot.hosts {
                if let Some(pw) = store.decrypt_entity_password("hosts", &h.id)? {
                    sec.host_passwords.insert(h.id.clone(), pw.to_string());
                }
                if let Some(pw) = store.decrypt_proxy_password("hosts", &h.id)? {
                    sec.host_proxy_passwords
                        .insert(h.id.clone(), pw.to_string());
                }
            }
            for i in &snapshot.identities {
                if let Some(pw) = store.decrypt_identity_password(&i.id)? {
                    sec.identity_passwords.insert(i.id.clone(), pw.to_string());
                }
            }
            for k in &snapshot.ssh_keys {
                let (pem, pass) = store.decrypt_ssh_key_db_secrets(&k.id)?;
                if let Some(p) = pem {
                    sec.ssh_key_private_pems.insert(k.id.clone(), p.to_string());
                }
                if let Some(pp) = pass {
                    sec.ssh_key_passphrases.insert(k.id.clone(), pp.to_string());
                }
            }
            for name in store.list_secret_names()? {
                if name.starts_with("__flip_") {
                    continue;
                }
                if let Some(val) = store.get_secret(&name)? {
                    let s = String::from_utf8(val.to_vec()).map_err(|_| {
                        FlipError::Crypto(format!("named secret '{name}' is not valid UTF-8"))
                    })?;
                    sec.named_secrets.insert(name, s);
                }
            }
        }
        if opts.include_logs && summary.encrypted_session_logs > 0 {
            let _ = store.require_dek()?;
            for log in list_session_logs(store)? {
                if log.encrypted {
                    let sk = load_session_key(store, &log.id)?;
                    sec.session_log_keys_hex
                        .insert(log.id.clone(), HEXLOWER.encode(&*sk));
                }
            }
        }
        Some(sec)
    } else {
        None
    };

    // Assemble deterministic file map for zip + SHA-256 manifest
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    fn add_json<T: Serialize>(
        files: &mut BTreeMap<String, Vec<u8>>,
        name: &str,
        val: &T,
    ) -> FlipResult<()> {
        let bytes = serde_json::to_vec_pretty(val)
            .map_err(|e| FlipError::Storage(format!("serialize {name} failed: {e}")))?;
        files.insert(name.to_string(), bytes);
        Ok(())
    }

    add_json(&mut files, "data/groups.json", &snapshot.groups)?;
    add_json(&mut files, "data/hosts.json", &snapshot.hosts)?;
    add_json(&mut files, "data/ssh_keys.json", &snapshot.ssh_keys)?;
    add_json(
        &mut files,
        "data/ssh_certificates.json",
        &snapshot.ssh_certificates,
    )?;
    add_json(
        &mut files,
        "data/hardware_keys.json",
        &snapshot.hardware_keys,
    )?;
    add_json(&mut files, "data/identities.json", &snapshot.identities)?;
    add_json(&mut files, "data/known_hosts.json", &snapshot.known_hosts)?;
    add_json(
        &mut files,
        "data/port_forward_rules.json",
        &snapshot.port_forward_rules,
    )?;
    add_json(&mut files, "data/host_chains.json", &snapshot.host_chains)?;
    add_json(&mut files, "data/snippets.json", &snapshot.snippets)?;
    add_json(&mut files, "data/tags.json", &snapshot.tags)?;
    add_json(&mut files, "data/themes.json", &snapshot.themes)?;
    if let Some(ref s) = snapshot.settings {
        add_json(&mut files, "data/settings.json", s)?;
    }
    add_json(&mut files, "data/workspaces.json", &snapshot.workspaces)?;
    add_json(&mut files, "data/mcp_servers.json", &snapshot.mcp_servers)?;
    add_json(
        &mut files,
        "data/ops_knowledge.json",
        &snapshot.ops_knowledge,
    )?;
    if encrypt_envelope || !snapshot.sync_tombstones.is_empty() {
        add_json(
            &mut files,
            "data/sync_tombstones.json",
            &snapshot.sync_tombstones,
        )?;
    }

    if opts.include_history {
        let history = store.list_all_command_history(50_000)?;
        add_json(&mut files, "history/command_history.json", &history)?;
    }

    if opts.include_logs {
        let logs = list_session_logs(store)?;
        add_json(&mut files, "logs/session_logs.json", &logs)?;
        let rec_dir = recordings_dir(data_dir);
        for log in &logs {
            let cast_path = rec_dir.join(&log.file_name);
            if cast_path.exists() {
                files.insert(format!("logs/{}", log.file_name), fs::read(&cast_path)?);
            }
            let idx_name = if log.encrypted {
                format!("{}.index.enc", log.id)
            } else {
                format!("{}.index.ndjson", log.id)
            };
            let idx_path = rec_dir.join(&idx_name);
            if idx_path.exists() {
                files.insert(format!("logs/{idx_name}"), fs::read(&idx_path)?);
            }
        }
    }

    // Optional single Argon2id + HKDF domain-separated keys
    let format_version = if encrypt_envelope {
        BUNDLE_FORMAT_VERSION_V2
    } else {
        BUNDLE_FORMAT_VERSION
    };
    let (kdf_params, mac_key_opt, archive_files, manifest_encrypted) = if let Some(pw) = pass_clean
    {
        let salt = random_bytes::<16>()?;
        let (secrets_key, mac_key, payload_key) =
            derive_bundle_keys(pw, &salt, ARGON2_M_KIB, ARGON2_T_COST, ARGON2_P_COST)?;
        let kdf = BundleKdfParams {
            algorithm: "argon2id".into(),
            m_kib: ARGON2_M_KIB,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
            salt_hex: HEXLOWER.encode(&salt),
        };
        if encrypt_envelope {
            // Bundle v2: encrypt ALL data/*.json, history/*.json, tombstones, logs, and secrets
            // inside a single authenticated `payload.enc` envelope (zero plaintext metadata in zip).
            let envelope = BundleV2Envelope {
                files,
                secrets: secrets_payload,
            };
            let enc_payload = encrypt_v2_envelope(
                &envelope,
                &payload_key,
                &salt,
                ARGON2_M_KIB,
                ARGON2_T_COST,
                ARGON2_P_COST,
            )?;
            let mut v2_files = BTreeMap::new();
            v2_files.insert("payload.enc".to_string(), enc_payload);
            (Some(kdf), Some(mac_key), v2_files, true)
        } else {
            let has_secrets = secrets_payload.is_some();
            if let Some(ref sec) = secrets_payload {
                let enc = encrypt_secrets_blob(
                    sec,
                    &secrets_key,
                    &salt,
                    ARGON2_M_KIB,
                    ARGON2_T_COST,
                    ARGON2_P_COST,
                )?;
                files.insert("secrets.enc".into(), enc);
            }
            (Some(kdf), Some(mac_key), files, has_secrets)
        }
    } else {
        (None, None, files, false)
    };

    let mut checksums = BTreeMap::new();
    for (name, bytes) in &archive_files {
        checksums.insert(name.clone(), sha256_hex(bytes));
    }

    let mut manifest = BundleManifest {
        format_version,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        exported_at: now_iso_utc(),
        encrypted: manifest_encrypted,
        includes: BundleIncludes {
            secrets: opts.with_secrets,
            history: opts.include_history,
            logs: opts.include_logs,
        },
        checksums,
        kdf: kdf_params,
        hmac: None,
    };

    if let Some(ref mk) = mac_key_opt {
        manifest.hmac = Some(compute_manifest_hmac(&manifest, mk)?);
    }

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| FlipError::Storage(format!("manifest serialize failed: {e}")))?;

    // Write zip to unique temp file with 0600 permissions, then atomic rename
    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = dest_path.with_extension(format!("flip-tmp-{}", new_uuid_v7()));
    {
        let f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        let mut zip = ZipWriter::new(f);
        let zip_opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(0o600);
        zip.start_file("manifest.json", zip_opts)
            .map_err(|e| FlipError::Storage(format!("zip write manifest failed: {e}")))?;
        zip.write_all(&manifest_bytes)?;
        for (name, bytes) in &archive_files {
            zip.start_file(name, zip_opts)
                .map_err(|e| FlipError::Storage(format!("zip write {name} failed: {e}")))?;
            zip.write_all(bytes)?;
        }
        let mut f = zip
            .finish()
            .map_err(|e| FlipError::Storage(format!("zip finish failed: {e}")))?;
        f.flush()?;
    }
    set_mode_0600(&tmp)?;
    fs::rename(&tmp, dest_path)?;
    set_mode_0600(dest_path)?;
    let bytes_written = fs::metadata(dest_path)?.len();

    Ok(ExportResult {
        output_path: dest_path.display().to_string(),
        bytes_written,
        encrypted: manifest.encrypted,
        authenticated: manifest.hmac.is_some(),
        format: "flip_bundle".into(),
        summary,
    })
}

fn sanitize_ssh_config_alias(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else if c.is_whitespace() || c == '/' {
                '-'
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "host".into()
    } else {
        trimmed.to_string()
    }
}

fn sanitize_ssh_config_value(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect::<String>()
        .trim()
        .to_string()
}

/// Render all stored hosts (or a filtered subset when `host_ids` is non-empty) as sanitized
/// OpenSSH `~/.ssh/config` stanzas (zero secrets).
pub fn render_hosts_ssh_config(store: &Store, host_ids: Option<&[String]>) -> FlipResult<String> {
    let hosts = store.list_hosts()?;
    let chains = store.list_host_chains().unwrap_or_default();
    let chain_map: HashMap<&str, &[String]> = chains
        .iter()
        .map(|c| (c.id.as_str(), c.hop_host_ids.as_slice()))
        .collect();
    let host_map: HashMap<&str, &crate::store::entities::HostRecord> =
        hosts.iter().map(|h| (h.id.as_str(), h)).collect();
    let filter_set: Option<HashSet<&str>> =
        host_ids.map(|ids| ids.iter().map(String::as_str).collect());

    let mut out = String::from("# Generated by Flip (sanitized, no passwords)\n");
    let mut used_aliases: HashSet<String> = HashSet::new();

    for h in &hosts {
        if let Some(ref set) = filter_set
            && !set.contains(h.id.as_str())
        {
            continue;
        }
        let cfg = store.resolve_merged_host_config(&h.id).ok();
        let base_alias = sanitize_ssh_config_alias(&h.label);
        let mut alias = base_alias.clone();
        let mut suffix = 2usize;
        while !used_aliases.insert(alias.clone()) {
            alias = format!("{base_alias}-{suffix}");
            suffix += 1;
        }
        let host_name = sanitize_ssh_config_value(&h.address);
        if host_name.is_empty() {
            continue;
        }
        out.push('\n');
        out.push_str(&format!("Host {alias}\n"));
        out.push_str(&format!("    HostName {host_name}\n"));
        if h.port != 22 {
            out.push_str(&format!("    Port {}\n", h.port));
        }
        if let Some(user) = cfg
            .as_ref()
            .and_then(|c| c.username.as_deref())
            .or(h.ssh_config.username.as_deref())
        {
            let u = sanitize_ssh_config_value(user);
            if !u.is_empty() {
                out.push_str(&format!("    User {u}\n"));
            }
        }
        if let Some(ref c) = cfg {
            if c.agent_forwarding {
                out.push_str("    ForwardAgent yes\n");
            }
            if c.identities_only {
                out.push_str("    IdentitiesOnly yes\n");
            }
            if c.strict_host_key_checking {
                out.push_str("    StrictHostKeyChecking yes\n");
            }
            if let Some(ref hka) = c.host_key_alias {
                let v = sanitize_ssh_config_value(hka);
                if !v.is_empty() {
                    out.push_str(&format!("    HostKeyAlias {v}\n"));
                }
            }
            if c.keepalive_interval_secs > 0 {
                out.push_str(&format!(
                    "    ServerAliveInterval {}\n",
                    c.keepalive_interval_secs
                ));
            }
            if let Some(ref cid) = c.host_chain_id
                && let Some(hops) = chain_map.get(cid.as_str())
            {
                let mut jump_specs = Vec::new();
                for hop_id in *hops {
                    if let Some(hop_host) = host_map.get(hop_id.as_str()) {
                        let hop_cfg = store.resolve_merged_host_config(hop_id).ok();
                        let hop_user = hop_cfg
                            .as_ref()
                            .and_then(|hc| hc.username.as_deref())
                            .or(hop_host.ssh_config.username.as_deref())
                            .map(sanitize_ssh_config_value)
                            .filter(|u| !u.is_empty());
                        let hop_addr = sanitize_ssh_config_value(&hop_host.address);
                        if !hop_addr.is_empty() {
                            let spec = match (hop_user, hop_host.port) {
                                (Some(u), 22) => format!("{u}@{hop_addr}"),
                                (Some(u), p) => format!("{u}@{hop_addr}:{p}"),
                                (None, 22) => hop_addr,
                                (None, p) => format!("{hop_addr}:{p}"),
                            };
                            jump_specs.push(spec);
                        }
                    }
                }
                if !jump_specs.is_empty() {
                    out.push_str(&format!("    ProxyJump {}\n", jump_specs.join(",")));
                }
            }
            if let Some(ref pc) = c.proxy_command {
                let v = sanitize_ssh_config_value(pc);
                if !v.is_empty() {
                    out.push_str(&format!("    ProxyCommand {v}\n"));
                }
            }
        }
    }
    Ok(out)
}

/// Export hosts list in JSON, CSV, or OpenSSH `ssh_config` format (sanitized, zero secrets, 0600) (§6.17).
pub fn export_hosts_list(store: &Store, dest_path: &Path, format: &str) -> FlipResult<u64> {
    let hosts = store.list_hosts()?;
    let bytes = match format.to_ascii_lowercase().as_str() {
        "json" => serde_json::to_vec_pretty(&hosts)
            .map_err(|e| FlipError::Storage(format!("hosts JSON export failed: {e}")))?,
        "csv" => {
            let mut out = String::from("label,address,port,username,tags,os\n");
            let esc = |s: &str| -> String {
                if s.contains(',') || s.contains('"') || s.contains('\n') {
                    format!("\"{}\"", s.replace('"', "\"\""))
                } else {
                    s.to_string()
                }
            };
            for h in &hosts {
                let user = h.ssh_config.username.as_deref().unwrap_or("");
                let tags = h.tags.join(";");
                let os = h.os_name.as_deref().unwrap_or("");
                out.push_str(&format!(
                    "{},{},{},{},{},{}\n",
                    esc(&h.label),
                    esc(&h.address),
                    h.port,
                    esc(user),
                    esc(&tags),
                    esc(os)
                ));
            }
            out.into_bytes()
        }
        "ssh_config" | "ssh-config" | "sshconfig" => {
            render_hosts_ssh_config(store, None)?.into_bytes()
        }
        other => {
            return Err(FlipError::InvalidArgument(format!(
                "unsupported hosts export format '{other}'; expected 'json', 'csv', or 'ssh_config'"
            )));
        }
    };
    write_atomic_0600(dest_path, &bytes)
}

// =============================================================================
// Bundle Reading & Strict Validation
// =============================================================================

fn read_and_verify_bundle(
    bundle_path: &Path,
    passphrase: Option<&str>,
) -> FlipResult<ParsedBundle> {
    let meta = fs::metadata(bundle_path)?;
    if !meta.is_file() {
        return Err(FlipError::InvalidArgument(
            "bundle path is not a regular file".into(),
        ));
    }
    if meta.len() > MAX_BUNDLE_ZIP_BYTES {
        return Err(FlipError::InvalidArgument(format!(
            "bundle exceeds maximum allowed size ({} bytes)",
            MAX_BUNDLE_ZIP_BYTES
        )));
    }

    let file = File::open(bundle_path)?;
    let mut archive = ZipArchive::new(file).map_err(|e| {
        FlipError::InvalidArgument(format!("corrupt or invalid .flip zip archive: {e}"))
    })?;

    if archive.is_empty() || archive.len() > MAX_ZIP_ENTRIES {
        return Err(FlipError::InvalidArgument(format!(
            "bundle entry count {} out of bounds (1..={MAX_ZIP_ENTRIES})",
            archive.len()
        )));
    }

    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total_uncompressed: u64 = 0;

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| FlipError::InvalidArgument(format!("corrupt zip entry #{i}: {e}")))?;
        let name = entry
            .name()
            .map_err(|e| FlipError::InvalidArgument(format!("invalid zip entry name #{i}: {e}")))?
            .into_owned();
        if entry.is_dir() {
            continue;
        }
        // Reject unix symlinks inside archive
        if let Some(mode) = entry.unix_mode()
            && (mode & 0o170000) == 0o120000
        {
            return Err(FlipError::InvalidArgument(format!(
                "symlink entry not allowed in bundle: '{name}'"
            )));
        }
        validate_zip_entry_name(&name)?;
        if entries.contains_key(&name) {
            return Err(FlipError::InvalidArgument(format!(
                "duplicate entry '{name}' in bundle"
            )));
        }
        let per_file_cap = if name.ends_with(".json") {
            MAX_JSON_ENTRY_BYTES
        } else {
            MAX_UNCOMPRESSED_TOTAL_BYTES
        };
        let mut buf = Vec::new();
        let mut limited = entry.take(per_file_cap + 1);
        limited.read_to_end(&mut buf)?;
        if buf.len() as u64 > per_file_cap {
            return Err(FlipError::InvalidArgument(format!(
                "entry '{name}' exceeds size limit"
            )));
        }
        total_uncompressed = total_uncompressed.saturating_add(buf.len() as u64);
        if total_uncompressed > MAX_UNCOMPRESSED_TOTAL_BYTES {
            return Err(FlipError::InvalidArgument(
                "bundle uncompressed size exceeds safety limit".into(),
            ));
        }
        entries.insert(name, buf);
    }

    let manifest_bytes = entries
        .remove("manifest.json")
        .ok_or_else(|| FlipError::InvalidArgument("bundle missing manifest.json".into()))?;
    let manifest: BundleManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| FlipError::InvalidArgument(format!("corrupt manifest.json: {e}")))?;

    if manifest.format_version != BUNDLE_FORMAT_VERSION
        && manifest.format_version != BUNDLE_FORMAT_VERSION_V2
    {
        return Err(FlipError::InvalidArgument(format!(
            "unsupported bundle formatVersion {} (expected {BUNDLE_FORMAT_VERSION} or {BUNDLE_FORMAT_VERSION_V2})",
            manifest.format_version
        )));
    }

    // Verify 1-to-1 checksum match across EVERY archive entry (prevents unverified injection or deletion)
    if entries.len() != manifest.checksums.len() {
        return Err(FlipError::Crypto(format!(
            "manifest checksum count ({}) does not match archive files ({})",
            manifest.checksums.len(),
            entries.len()
        )));
    }
    for (name, expected_sha) in &manifest.checksums {
        validate_zip_entry_name(name)?;
        let actual_bytes = entries.get(name).ok_or_else(|| {
            FlipError::Crypto(format!("manifest references missing file '{name}'"))
        })?;
        let actual_sha = sha256_hex(actual_bytes);
        if actual_sha != *expected_sha {
            return Err(FlipError::Crypto(format!(
                "SHA-256 checksum mismatch for '{name}'"
            )));
        }
    }

    let pass_clean = passphrase.map(str::trim).filter(|s| !s.is_empty());
    let mut warnings = Vec::new();
    let mut authenticated = false;
    let mut secrets: Option<BundleSecretsPayload> = None;

    if manifest.format_version == BUNDLE_FORMAT_VERSION_V2
        || manifest.hmac.is_some()
        || manifest.encrypted
        || entries.contains_key("secrets.enc")
        || entries.contains_key("payload.enc")
    {
        let kdf = manifest.kdf.as_ref().ok_or_else(|| {
            FlipError::Crypto("encrypted/authenticated bundle missing KDF parameters".into())
        })?;
        if kdf.algorithm != "argon2id" {
            return Err(FlipError::Crypto(format!(
                "unsupported bundle KDF algorithm '{}'",
                kdf.algorithm
            )));
        }
        if !(MIN_ARGON2_M_KIB..=MAX_ARGON2_M_KIB).contains(&kdf.m_kib)
            || !(MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST).contains(&kdf.t_cost)
            || !(MIN_ARGON2_P_COST..=MAX_ARGON2_P_COST).contains(&kdf.p_cost)
        {
            return Err(FlipError::Crypto(format!(
                "untrusted bundle KDF parameters out of safe bounds (m={}, t={}, p={})",
                kdf.m_kib, kdf.t_cost, kdf.p_cost
            )));
        }
        if (manifest.format_version == BUNDLE_FORMAT_VERSION_V2
            || manifest.encrypted
            || entries.contains_key("secrets.enc")
            || entries.contains_key("payload.enc"))
            && manifest.hmac.is_none()
        {
            return Err(FlipError::Crypto(
                "encrypted bundle is missing mandatory manifest HMAC (possible downgrade/tampering)"
                    .into(),
            ));
        }
        let salt_vec = HEXLOWER
            .decode(kdf.salt_hex.as_bytes())
            .map_err(|_| FlipError::Crypto("invalid KDF salt hex".into()))?;
        if salt_vec.len() != 16 {
            return Err(FlipError::Crypto("invalid KDF salt length".into()));
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_vec);

        let pw = pass_clean.ok_or_else(|| {
            FlipError::Crypto(
                "this bundle is encrypted/HMAC-protected and requires a passphrase".into(),
            )
        })?;
        let (secrets_key, mac_key, payload_key) =
            derive_bundle_keys(pw, &salt, kdf.m_kib, kdf.t_cost, kdf.p_cost)?;

        if manifest.hmac.is_some() {
            verify_manifest_hmac(&manifest, &mac_key)?;
            authenticated = true;
        }
        if manifest.format_version == BUNDLE_FORMAT_VERSION_V2 {
            let payload_blob = entries.get("payload.enc").ok_or_else(|| {
                FlipError::Crypto("v2 bundle is missing mandatory payload.enc".into())
            })?;
            let envelope = decrypt_v2_envelope(payload_blob, &payload_key, kdf)?;
            for name in envelope.files.keys() {
                validate_zip_entry_name(name)?;
            }
            entries = envelope.files;
            secrets = envelope.secrets;
        } else if let Some(sec_bytes) = entries.get("secrets.enc") {
            secrets = Some(decrypt_secrets_blob(sec_bytes, &secrets_key, kdf)?);
        } else if manifest.encrypted {
            return Err(FlipError::Crypto(
                "manifest declares encrypted=true but secrets.enc is missing".into(),
            ));
        }
    } else {
        warnings.push(
            "Unauthenticated plaintext bundle (no HMAC): verify file origin before importing."
                .into(),
        );
    }

    // Parse data/*.json
    let mut data = BundleDataSnapshot::default();
    let mut present_types = BTreeSet::new();

    macro_rules! load_opt_json {
        ($path:expr, $type_key:expr, $field:expr) => {
            if let Some(raw) = entries.get($path) {
                $field = serde_json::from_slice(raw)
                    .map_err(|e| FlipError::InvalidArgument(format!("corrupt {}: {e}", $path)))?;
                present_types.insert($type_key.to_string());
            }
        };
    }

    load_opt_json!("data/groups.json", "groups", data.groups);
    load_opt_json!("data/hosts.json", "hosts", data.hosts);
    load_opt_json!("data/ssh_keys.json", "ssh_keys", data.ssh_keys);
    load_opt_json!(
        "data/ssh_certificates.json",
        "ssh_certificates",
        data.ssh_certificates
    );
    load_opt_json!(
        "data/hardware_keys.json",
        "hardware_keys",
        data.hardware_keys
    );
    load_opt_json!("data/identities.json", "identities", data.identities);
    load_opt_json!("data/known_hosts.json", "known_hosts", data.known_hosts);
    load_opt_json!(
        "data/port_forward_rules.json",
        "port_forward_rules",
        data.port_forward_rules
    );
    load_opt_json!("data/host_chains.json", "host_chains", data.host_chains);
    load_opt_json!("data/snippets.json", "snippets", data.snippets);
    load_opt_json!("data/tags.json", "tags", data.tags);
    load_opt_json!("data/themes.json", "themes", data.themes);
    for th in &data.themes {
        validate_theme_colors(&th.colors)?;
    }
    if let Some(raw) = entries.get("data/settings.json") {
        data.settings =
            Some(serde_json::from_slice(raw).map_err(|e| {
                FlipError::InvalidArgument(format!("corrupt data/settings.json: {e}"))
            })?);
        present_types.insert("settings".into());
    }
    load_opt_json!("data/workspaces.json", "workspaces", data.workspaces);
    load_opt_json!("data/mcp_servers.json", "mcp_servers", data.mcp_servers);
    load_opt_json!(
        "data/ops_knowledge.json",
        "ops_knowledge",
        data.ops_knowledge
    );
    load_opt_json!(
        "data/sync_tombstones.json",
        "sync_tombstones",
        data.sync_tombstones
    );

    let history = if let Some(raw) = entries.get("history/command_history.json") {
        present_types.insert("command_history".into());
        Some(
            serde_json::from_slice::<Vec<CommandHistoryRecord>>(raw).map_err(|e| {
                FlipError::InvalidArgument(format!("corrupt history/command_history.json: {e}"))
            })?,
        )
    } else {
        None
    };

    let mut log_blobs = HashMap::new();
    let session_logs = if let Some(raw) = entries.get("logs/session_logs.json") {
        present_types.insert("session_logs".into());
        let parsed: Vec<SessionLogRecord> = serde_json::from_slice(raw).map_err(|e| {
            FlipError::InvalidArgument(format!("corrupt logs/session_logs.json: {e}"))
        })?;
        for (k, v) in &entries {
            if let Some(fname) = k.strip_prefix("logs/")
                && fname != "session_logs.json"
            {
                log_blobs.insert(fname.to_string(), v.clone());
            }
        }
        Some(parsed)
    } else {
        None
    };

    if !data.known_hosts.is_empty() {
        warnings.push(format!(
            "{} imported known_hosts entries will be saved as unverified candidates (source=import) and require confirmation on first connect.",
            data.known_hosts.len()
        ));
    }

    Ok(ParsedBundle {
        manifest,
        authenticated,
        present_types,
        data,
        secrets,
        history,
        session_logs,
        log_blobs,
        warnings,
    })
}

pub fn validate_bundle(
    bundle_path: &Path,
    passphrase: Option<&str>,
) -> FlipResult<BundleValidationReport> {
    let parsed = read_and_verify_bundle(bundle_path, passphrase)?;
    Ok(BundleValidationReport {
        valid: true,
        format_version: parsed.manifest.format_version,
        app_version: parsed.manifest.app_version,
        exported_at: parsed.manifest.exported_at,
        encrypted: parsed.manifest.encrypted,
        authenticated: parsed.authenticated,
        includes: parsed.manifest.includes,
        file_count: parsed.manifest.checksums.len() + 1,
        warnings: parsed.warnings,
    })
}

// =============================================================================
// Import Plan (Read-Only Dry Run) & Single-Transaction Executor
// =============================================================================

fn expand_tilde_check(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

fn topological_sort_groups(groups: &[GroupRecord]) -> FlipResult<Vec<GroupRecord>> {
    let by_id: HashMap<&str, &GroupRecord> = groups.iter().map(|g| (g.id.as_str(), g)).collect();
    let mut visited: HashSet<&str> = HashSet::new();
    let mut visiting: HashSet<&str> = HashSet::new();
    let mut ordered: Vec<GroupRecord> = Vec::with_capacity(groups.len());

    fn visit<'a>(
        id: &'a str,
        by_id: &HashMap<&'a str, &'a GroupRecord>,
        visited: &mut HashSet<&'a str>,
        visiting: &mut HashSet<&'a str>,
        ordered: &mut Vec<GroupRecord>,
    ) -> FlipResult<()> {
        if visited.contains(id) {
            return Ok(());
        }
        if !visiting.insert(id) {
            return Err(FlipError::Constraint(format!(
                "bundle contains cyclic group hierarchy involving '{id}'"
            )));
        }
        if let Some(g) = by_id.get(id) {
            if let Some(ref pid) = g.parent_group_id
                && by_id.contains_key(pid.as_str())
            {
                visit(pid.as_str(), by_id, visited, visiting, ordered)?;
            }
            ordered.push((*g).clone());
        }
        visiting.remove(id);
        visited.insert(id);
        Ok(())
    }

    for g in groups {
        visit(
            g.id.as_str(),
            &by_id,
            &mut visited,
            &mut visiting,
            &mut ordered,
        )?;
    }
    Ok(ordered)
}

fn remap_ssh_config(
    cfg: &SshConfigData,
    ident_map: &HashMap<String, String>,
    key_map: &HashMap<String, String>,
    chain_map: &HashMap<String, String>,
    snippet_map: &HashMap<String, String>,
) -> SshConfigData {
    let mut out = cfg.clone();
    out.identity_id = out
        .identity_id
        .as_ref()
        .and_then(|old| ident_map.get(old).cloned());
    out.ssh_key_id = out
        .ssh_key_id
        .as_ref()
        .and_then(|old| key_map.get(old).cloned());
    out.host_chain_id = out
        .host_chain_id
        .as_ref()
        .and_then(|old| chain_map.get(old).cloned());
    out.startup_snippet_id = out
        .startup_snippet_id
        .as_ref()
        .and_then(|old| snippet_map.get(old).cloned());
    out
}

fn remap_workspace_json_host_ids(layout_json: &str, host_map: &HashMap<String, String>) -> String {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(layout_json) else {
        return layout_json.to_string();
    };
    fn walk(v: &mut serde_json::Value, host_map: &HashMap<String, String>) {
        match v {
            serde_json::Value::Object(map) => {
                if let Some(serde_json::Value::String(hid)) = map.get("hostId")
                    && let Some(mapped) = host_map.get(hid)
                {
                    map.insert("hostId".into(), serde_json::Value::String(mapped.clone()));
                }
                for child in map.values_mut() {
                    walk(child, host_map);
                }
            }
            serde_json::Value::Array(arr) => {
                for child in arr.iter_mut() {
                    walk(child, host_map);
                }
            }
            _ => {}
        }
    }
    walk(&mut val, host_map);
    serde_json::to_string(&val).unwrap_or_else(|_| layout_json.to_string())
}

fn norm_pubkey(pk: &str) -> String {
    let mut parts = pk.split_whitespace();
    match (parts.next(), parts.next()) {
        (Some(a), Some(b)) => format!("{a} {b}"),
        _ => pk.trim().to_string(),
    }
}

struct PlannedEntity<T> {
    old_id: String,
    target_id: String,
    action: PlanAction,
    item: T,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlanAction {
    Insert,
    Update,
    KeepLocal,
    /// Used by bidirectional E2EE sync when remote carries a stricter environment or protection mode:
    /// upgrades ONLY `environment` / `protection_mode` to `max(local, remote)` without touching other local fields.
    MergeStrictestGovernance,
}

fn format_gov_pair(
    env: Option<crate::store::entities::HostEnvironment>,
    prot: Option<crate::store::entities::HostProtectionMode>,
) -> String {
    format!(
        "env={}/prot={}",
        env.map(|e| e.as_str()).unwrap_or("inherit"),
        prot.map(|p| p.as_str()).unwrap_or("inherit")
    )
}

fn max_opt_ord<T: Ord + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

fn detect_governance_downgrade(
    entity_kind: &str,
    label: &str,
    local_explicit_env: Option<crate::store::entities::HostEnvironment>,
    local_effective_env: crate::store::entities::HostEnvironment,
    local_explicit_prot: Option<crate::store::entities::HostProtectionMode>,
    local_effective_prot: crate::store::entities::HostProtectionMode,
    bundle_env: Option<crate::store::entities::HostEnvironment>,
    bundle_prot: Option<crate::store::entities::HostProtectionMode>,
) -> Option<String> {
    use crate::store::entities::{HostEnvironment, HostProtectionMode};
    let mut reasons = Vec::new();
    if let Some(b_env) = bundle_env {
        let local_baseline = local_explicit_env.unwrap_or(local_effective_env);
        let has_local_env =
            local_explicit_env.is_some() || local_effective_env != HostEnvironment::Unknown;
        if has_local_env && b_env < local_baseline {
            reasons.push(format!(
                "environment {} -> {}",
                local_baseline.as_str(),
                b_env.as_str()
            ));
        }
    }
    if let Some(b_prot) = bundle_prot {
        let local_baseline = local_explicit_prot.unwrap_or(local_effective_prot);
        let has_local_prot =
            local_explicit_prot.is_some() || local_effective_prot != HostProtectionMode::Standard;
        if has_local_prot && b_prot < local_baseline {
            reasons.push(format!(
                "protection_mode {} -> {}",
                local_baseline.as_str(),
                b_prot.as_str()
            ));
        }
    }
    if reasons.is_empty() {
        None
    } else {
        Some(format!(
            "{entity_kind} '{label}' governance downgrade: {}",
            reasons.join(", ")
        ))
    }
}

struct ImportPlan {
    report: ImportPreviewReport,
    parsed: ParsedBundle,
    tag_map: HashMap<String, String>,
    key_map: HashMap<String, String>,
    hw_map: HashMap<String, String>,
    ident_map: HashMap<String, String>,
    group_map: HashMap<String, String>,
    host_map: HashMap<String, String>,
    chain_map: HashMap<String, String>,
    snippet_map: HashMap<String, String>,
    tags: Vec<PlannedEntity<TagRecord>>,
    themes: Vec<PlannedEntity<ThemeDefinition>>,
    ssh_keys: Vec<PlannedEntity<SshKeyRecord>>,
    hardware_keys: Vec<PlannedEntity<HardwareKeyRecord>>,
    ssh_certificates: Vec<PlannedEntity<SshCertificateRecord>>,
    identities: Vec<PlannedEntity<IdentityRecord>>,
    groups: Vec<PlannedEntity<GroupRecord>>,
    hosts: Vec<PlannedEntity<HostRecord>>,
    host_chains: Vec<PlannedEntity<HostChainRecord>>,
    port_forward_rules: Vec<PlannedEntity<PortForwardRuleRecord>>,
    snippets: Vec<PlannedEntity<SnippetRecord>>,
    known_hosts: Vec<PlannedEntity<KnownHostRecord>>,
    mcp_servers: Vec<PlannedEntity<McpServerRecord>>,
    workspaces: Vec<PlannedEntity<WorkspaceRecord>>,
    apply_settings: Option<AppSettings>,
    named_secrets: Vec<(String, Zeroizing<String>, PlanAction)>,
    history_inserts: Vec<CommandHistoryRecord>,
    session_logs: Vec<PlannedEntity<SessionLogRecord>>,
    // Replace-mode local deletions (IDs to remove)
    del_pf_rules: Vec<String>,
    del_host_chains: Vec<String>,
    del_hosts: Vec<String>,
    del_groups: Vec<String>,
    del_identities: Vec<String>,
    del_certs: Vec<String>,
    del_ssh_keys: Vec<String>,
    del_hw_keys: Vec<String>,
    del_snippets: Vec<String>,
    del_known_hosts: Vec<String>,
    del_themes: Vec<String>,
    del_mcp_servers: Vec<String>,
    del_workspaces: Vec<String>,
    del_tags: Vec<String>,
    upsert_tombstones: Vec<SyncTombstoneRecord>,
    clear_tombstones: Vec<(String, String, String)>,
}

/// Inspect whether a `.flip` bundle contains any PROD group or host (explicit or effective).
/// Used by the MCP policy engine so `prod_access = deny/readonly` cannot import new PROD inventory
/// even into a database that currently has zero PROD hosts.
pub fn bundle_contains_prod_inventory(
    bundle_path: &Path,
    passphrase: Option<&str>,
) -> FlipResult<bool> {
    use crate::store::entities::HostEnvironment;
    let parsed = read_and_verify_bundle(bundle_path, passphrase)?;
    let has_prod_group = parsed.data.groups.iter().any(|g| {
        g.environment == Some(HostEnvironment::Prod)
            || g.effective_environment == HostEnvironment::Prod
    });
    if has_prod_group {
        return Ok(true);
    }
    let has_prod_host = parsed.data.hosts.iter().any(|h| {
        h.environment == Some(HostEnvironment::Prod)
            || h.effective_environment == HostEnvironment::Prod
    });
    Ok(has_prod_host)
}

fn build_import_plan(
    store: &Store,
    bundle_path: &Path,
    strategy: ImportStrategy,
    passphrase: Option<&str>,
) -> FlipResult<ImportPlan> {
    build_import_plan_with_options(store, bundle_path, strategy, passphrase, false)
}

fn build_import_plan_with_options(
    store: &Store,
    bundle_path: &Path,
    strategy: ImportStrategy,
    passphrase: Option<&str>,
    preserve_strictest_governance_on_merge: bool,
) -> FlipResult<ImportPlan> {
    let mut parsed = read_and_verify_bundle(bundle_path, passphrase)?;
    let mut extra_warnings: Vec<String> = Vec::new();
    let mut governance_downgrades: Vec<String> = Vec::new();

    // LWW tombstone index for bidirectional E2EE sync: prevents deleted entities from
    // resurrecting and propagates remote deletions to local records unless edited more recently.
    let mut upsert_tombstones: Vec<SyncTombstoneRecord> = Vec::new();
    let mut clear_tombstones: Vec<(String, String, String)> = Vec::new();
    let mut remote_tomb_by_id: HashMap<(String, String), (u64, String)> = HashMap::new();
    let mut remote_tomb_by_nkey: HashMap<(String, String), (u64, String)> = HashMap::new();

    if preserve_strictest_governance_on_merge {
        let local_tombstones = store.list_sync_tombstones()?;
        let mut combined_by_id: HashMap<(String, String), u64> = HashMap::new();
        let mut combined_by_nkey: HashMap<(String, String), u64> = HashMap::new();

        for t in &local_tombstones {
            let ts = parse_ts_secs(&t.deleted_at);
            combined_by_id
                .entry((t.entity_type.clone(), t.entity_id.clone()))
                .and_modify(|cur| *cur = (*cur).max(ts))
                .or_insert(ts);
            if !t.natural_key.is_empty() {
                combined_by_nkey
                    .entry((t.entity_type.clone(), t.natural_key.clone()))
                    .and_modify(|cur| *cur = (*cur).max(ts))
                    .or_insert(ts);
            }
        }
        for t in &parsed.data.sync_tombstones {
            let ts = parse_ts_secs(&t.deleted_at);
            upsert_tombstones.push(t.clone());
            combined_by_id
                .entry((t.entity_type.clone(), t.entity_id.clone()))
                .and_modify(|cur| *cur = (*cur).max(ts))
                .or_insert(ts);
            remote_tomb_by_id
                .entry((t.entity_type.clone(), t.entity_id.clone()))
                .and_modify(|cur| {
                    if ts >= cur.0 {
                        *cur = (ts, t.deleted_at.clone());
                    }
                })
                .or_insert((ts, t.deleted_at.clone()));
            if !t.natural_key.is_empty() {
                combined_by_nkey
                    .entry((t.entity_type.clone(), t.natural_key.clone()))
                    .and_modify(|cur| *cur = (*cur).max(ts))
                    .or_insert(ts);
                remote_tomb_by_nkey
                    .entry((t.entity_type.clone(), t.natural_key.clone()))
                    .and_modify(|cur| {
                        if ts >= cur.0 {
                            *cur = (ts, t.deleted_at.clone());
                        }
                    })
                    .or_insert((ts, t.deleted_at.clone()));
            }
        }

        let tomb_lookup = |etype: &str, id: &str, nkey: &str| -> Option<u64> {
            let by_id = combined_by_id
                .get(&(etype.to_string(), id.to_string()))
                .copied();
            let by_nk = if !nkey.is_empty() {
                combined_by_nkey
                    .get(&(etype.to_string(), nkey.to_string()))
                    .copied()
            } else {
                None
            };
            match (by_id, by_nk) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            }
        };

        let mut keep_or_clear = |etype: &str, id: &str, nkey: &str, updated_at: &str| -> bool {
            let Some(tomb_ts) = tomb_lookup(etype, id, nkey) else {
                return true;
            };
            let item_ts = parse_ts_secs(updated_at);
            if tomb_ts >= item_ts {
                false
            } else {
                clear_tombstones.push((etype.to_string(), id.to_string(), nkey.to_string()));
                true
            }
        };

        parsed.data.hosts.retain(|h| {
            let nkey = host_sync_natural_key(&h.address, h.port, &h.label);
            keep_or_clear("hosts", &h.id, &nkey, &h.updated_at)
        });
        parsed
            .data
            .groups
            .retain(|g| keep_or_clear("groups", &g.id, g.label.trim(), &g.updated_at));
        parsed
            .data
            .snippets
            .retain(|s| keep_or_clear("snippets", &s.id, s.label.trim(), &s.updated_at));
        parsed
            .data
            .identities
            .retain(|i| keep_or_clear("identities", &i.id, i.label.trim(), &i.updated_at));
        parsed.data.ssh_keys.retain(|k| {
            let pk_norm = norm_pubkey(&k.public_key);
            let nkey = if !pk_norm.is_empty() {
                pk_norm
            } else {
                k.label.trim().to_string()
            };
            keep_or_clear("ssh_keys", &k.id, &nkey, &k.created_at)
        });
        parsed
            .data
            .host_chains
            .retain(|c| keep_or_clear("host_chains", &c.id, c.label.trim(), &c.updated_at));
        parsed.data.port_forward_rules.retain(|r| {
            let nkey = pf_rule_sync_natural_key(
                &r.rule_type,
                &r.bind_address,
                r.local_port,
                r.target_host.as_deref(),
                r.target_port,
            );
            // Port forward rules have no updated_at; any tombstone suppresses resurrection unless re-saved locally.
            tomb_lookup("port_forward_rules", &r.id, &nkey).is_none()
        });
        parsed.data.known_hosts.retain(|kh| {
            let nkey = known_host_sync_natural_key(&kh.hostnames, &kh.marker, &kh.public_key);
            keep_or_clear("known_hosts", &kh.id, &nkey, &kh.added_at)
        });
        parsed
            .data
            .mcp_servers
            .retain(|m| keep_or_clear("mcp_servers", &m.id, m.name.trim(), &m.updated_at));
        parsed
            .data
            .themes
            .retain(|th| tomb_lookup("themes", &th.id, &th.id).is_none());
        parsed.data.workspaces.retain(|w| {
            if w.id == "default" {
                return true;
            }
            keep_or_clear("workspaces", &w.id, w.name.trim(), &w.updated_at)
        });
    }

    let local_tags = store.list_tags()?;
    let local_themes = store.list_themes()?;
    let local_keys = store.list_ssh_keys()?;
    let local_hw = store.list_hardware_keys()?;
    let local_certs = store.list_all_ssh_certificates()?;
    let local_idents = store.list_identities()?;
    let local_groups = store.list_groups()?;
    let local_hosts = store.list_hosts()?;
    let local_chains = store.list_host_chains()?;
    let local_pfs = store.list_port_forward_rules()?;
    let local_snippets = store.list_snippets()?;
    let local_kh = store.list_app_known_hosts()?;
    let local_mcp = store.list_mcp_servers()?;
    let local_ws = store.list_workspaces()?;
    let local_settings = store.get_settings()?;
    let local_secret_names: HashSet<String> = store.list_secret_names()?.into_iter().collect();
    let local_logs = list_session_logs(store)?;
    let local_history = if parsed.history.is_some() {
        store.list_all_command_history(50_000)?
    } else {
        Vec::new()
    };

    let mut counts: BTreeMap<String, ImportEntityCounts> = BTreeMap::new();
    let mut diffs: Vec<ImportDiffItem> = Vec::new();
    let mut file_ref_missing_warnings: Vec<String> = Vec::new();
    let mut id_mappings_count: usize = 0;

    let mut bump = |etype: &str, action: &str, label: String, detail: Option<String>| {
        let c = counts.entry(etype.to_string()).or_default();
        match action {
            "add" => c.added += 1,
            "update" => c.updated += 1,
            "conflict_keep_local" => c.conflicts += 1,
            "skip" => c.skipped += 1,
            "delete" => c.deleted += 1,
            _ => {}
        }
        if diffs.len() < 500 {
            diffs.push(ImportDiffItem {
                entity_type: etype.to_string(),
                action: action.to_string(),
                label,
                detail,
            });
        }
    };

    // 1. Tags (natural key: name)
    let mut tag_map = HashMap::new();
    let mut planned_tags = Vec::new();
    let mut matched_local_tags = HashSet::new();
    for t in &parsed.data.tags {
        if let Some(ex) = local_tags.iter().find(|lt| lt.name == t.name) {
            matched_local_tags.insert(ex.id.clone());
            tag_map.insert(t.id.clone(), ex.id.clone());
            let act = match strategy {
                ImportStrategy::Replace => {
                    bump("tags", "update", t.name.clone(), None);
                    PlanAction::Update
                }
                ImportStrategy::Skip => {
                    bump("tags", "skip", t.name.clone(), None);
                    PlanAction::KeepLocal
                }
                ImportStrategy::Merge => {
                    if ex.color != t.color {
                        bump(
                            "tags",
                            "conflict_keep_local",
                            t.name.clone(),
                            Some("color differs".into()),
                        );
                    } else {
                        bump("tags", "skip", t.name.clone(), None);
                    }
                    PlanAction::KeepLocal
                }
            };
            planned_tags.push(PlannedEntity {
                old_id: t.id.clone(),
                target_id: ex.id.clone(),
                action: act,
                item: t.clone(),
            });
        } else {
            let nid = new_uuid_v7();
            tag_map.insert(t.id.clone(), nid.clone());
            id_mappings_count += 1;
            bump("tags", "add", t.name.clone(), None);
            planned_tags.push(PlannedEntity {
                old_id: t.id.clone(),
                target_id: nid,
                action: PlanAction::Insert,
                item: t.clone(),
            });
        }
    }

    // 2. Custom Themes (natural key: id, never overwrite builtins)
    let mut planned_themes = Vec::new();
    let mut matched_local_themes = HashSet::new();
    for th in &parsed.data.themes {
        if th.is_builtin {
            continue;
        }
        if let Some(ex) = local_themes.iter().find(|lt| lt.id == th.id) {
            if ex.is_builtin {
                bump(
                    "themes",
                    "skip",
                    th.name.clone(),
                    Some("builtin theme protected".into()),
                );
                continue;
            }
            matched_local_themes.insert(ex.id.clone());
            let act = match strategy {
                ImportStrategy::Replace => {
                    bump("themes", "update", th.name.clone(), None);
                    PlanAction::Update
                }
                ImportStrategy::Skip => {
                    bump("themes", "skip", th.name.clone(), None);
                    PlanAction::KeepLocal
                }
                ImportStrategy::Merge => {
                    bump(
                        "themes",
                        "conflict_keep_local",
                        th.name.clone(),
                        Some("custom theme id exists".into()),
                    );
                    PlanAction::KeepLocal
                }
            };
            planned_themes.push(PlannedEntity {
                old_id: th.id.clone(),
                target_id: ex.id.clone(),
                action: act,
                item: th.clone(),
            });
        } else {
            bump("themes", "add", th.name.clone(), None);
            planned_themes.push(PlannedEntity {
                old_id: th.id.clone(),
                target_id: th.id.clone(),
                action: PlanAction::Insert,
                item: th.clone(),
            });
        }
    }

    // 3. SSH Keys (natural key: normalized public_key or label)
    let mut key_map = HashMap::new();
    let mut planned_keys = Vec::new();
    let mut matched_local_keys = HashSet::new();
    let mut key_fp_by_new_id: HashMap<String, String> = HashMap::new();
    for k in &parsed.data.ssh_keys {
        if k.storage_mode == KeyStorageMode::FileRef
            && let Some(ref raw_path) = k.private_key_path
        {
            let expanded = expand_tilde_check(raw_path);
            if !expanded.exists() {
                file_ref_missing_warnings.push(format!(
                    "SSH key '{}' references local file '{}' which does not exist on this machine",
                    k.label, raw_path
                ));
            }
        }
        let npk = norm_pubkey(&k.public_key);
        let found = local_keys.iter().find(|lk| {
            (!npk.is_empty() && norm_pubkey(&lk.public_key) == npk) || lk.label == k.label
        });
        if let Some(ex) = found {
            matched_local_keys.insert(ex.id.clone());
            key_map.insert(k.id.clone(), ex.id.clone());
            key_fp_by_new_id.insert(ex.id.clone(), ex.fingerprint.clone());
            let act = match strategy {
                ImportStrategy::Replace => {
                    bump("ssh_keys", "update", k.label.clone(), None);
                    PlanAction::Update
                }
                ImportStrategy::Skip => {
                    bump("ssh_keys", "skip", k.label.clone(), None);
                    PlanAction::KeepLocal
                }
                ImportStrategy::Merge => {
                    if ex.label != k.label || norm_pubkey(&ex.public_key) != npk {
                        bump(
                            "ssh_keys",
                            "conflict_keep_local",
                            k.label.clone(),
                            Some(format!("matches local key '{}'", ex.label)),
                        );
                    } else {
                        bump("ssh_keys", "skip", k.label.clone(), None);
                    }
                    PlanAction::KeepLocal
                }
            };
            planned_keys.push(PlannedEntity {
                old_id: k.id.clone(),
                target_id: ex.id.clone(),
                action: act,
                item: k.clone(),
            });
        } else {
            let nid = new_uuid_v7();
            key_map.insert(k.id.clone(), nid.clone());
            key_fp_by_new_id.insert(nid.clone(), compute_pubkey_fingerprint(&k.public_key));
            id_mappings_count += 1;
            bump("ssh_keys", "add", k.label.clone(), None);
            planned_keys.push(PlannedEntity {
                old_id: k.id.clone(),
                target_id: nid,
                action: PlanAction::Insert,
                item: k.clone(),
            });
        }
    }

    // 4. Hardware Keys (natural key: credential_id + public_key)
    let mut hw_map = HashMap::new();
    let mut planned_hw = Vec::new();
    let mut matched_local_hw = HashSet::new();
    for hw in &parsed.data.hardware_keys {
        let found = local_hw
            .iter()
            .find(|l| l.credential_id == hw.credential_id && l.public_key == hw.public_key);
        if let Some(ex) = found {
            matched_local_hw.insert(ex.id.clone());
            hw_map.insert(hw.id.clone(), ex.id.clone());
            let act = match strategy {
                ImportStrategy::Replace => {
                    bump("hardware_keys", "update", hw.label.clone(), None);
                    PlanAction::Update
                }
                ImportStrategy::Skip => {
                    bump("hardware_keys", "skip", hw.label.clone(), None);
                    PlanAction::KeepLocal
                }
                ImportStrategy::Merge => {
                    bump("hardware_keys", "skip", hw.label.clone(), None);
                    PlanAction::KeepLocal
                }
            };
            planned_hw.push(PlannedEntity {
                old_id: hw.id.clone(),
                target_id: ex.id.clone(),
                action: act,
                item: hw.clone(),
            });
        } else {
            let nid = new_uuid_v7();
            hw_map.insert(hw.id.clone(), nid.clone());
            id_mappings_count += 1;
            bump("hardware_keys", "add", hw.label.clone(), None);
            planned_hw.push(PlannedEntity {
                old_id: hw.id.clone(),
                target_id: nid,
                action: PlanAction::Insert,
                item: hw.clone(),
            });
        }
    }

    // 5. SSH Certificates (natural key: mapped ssh_key_id + certificate)
    let mut planned_certs = Vec::new();
    let mut matched_local_certs = HashSet::new();
    for c in &parsed.data.ssh_certificates {
        let Some(mapped_key_id) = key_map.get(&c.ssh_key_id).cloned() else {
            continue;
        };
        let found = local_certs.iter().find(|lc| {
            lc.ssh_key_id == mapped_key_id && lc.certificate.trim() == c.certificate.trim()
        });
        if let Some(ex) = found {
            matched_local_certs.insert(ex.id.clone());
            let act = if strategy == ImportStrategy::Replace {
                bump("ssh_certificates", "update", c.label.clone(), None);
                PlanAction::Update
            } else {
                bump("ssh_certificates", "skip", c.label.clone(), None);
                PlanAction::KeepLocal
            };
            planned_certs.push(PlannedEntity {
                old_id: c.id.clone(),
                target_id: ex.id.clone(),
                action: act,
                item: SshCertificateRecord {
                    ssh_key_id: mapped_key_id,
                    ..c.clone()
                },
            });
        } else {
            let nid = new_uuid_v7();
            id_mappings_count += 1;
            bump("ssh_certificates", "add", c.label.clone(), None);
            planned_certs.push(PlannedEntity {
                old_id: c.id.clone(),
                target_id: nid,
                action: PlanAction::Insert,
                item: SshCertificateRecord {
                    ssh_key_id: mapped_key_id,
                    ..c.clone()
                },
            });
        }
    }

    // 6. Identities (natural key: username + key fingerprint, or label)
    let mut ident_map = HashMap::new();
    let mut planned_idents = Vec::new();
    let mut matched_local_idents = HashSet::new();
    let local_key_fp: HashMap<&str, &str> = local_keys
        .iter()
        .map(|k| (k.id.as_str(), k.fingerprint.as_str()))
        .collect();
    for ident in &parsed.data.identities {
        let mapped_kid = ident
            .ssh_key_id
            .as_ref()
            .and_then(|old| key_map.get(old).cloned());
        let mapped_hw = ident
            .hardware_key_id
            .as_ref()
            .and_then(|old| hw_map.get(old).cloned());
        let target_fp = mapped_kid
            .as_ref()
            .and_then(|kid| key_fp_by_new_id.get(kid).cloned());

        let found = local_idents.iter().find(|li| {
            let li_fp = li
                .ssh_key_id
                .as_deref()
                .and_then(|k| local_key_fp.get(k).copied());
            if let Some(ref fp) = target_fp
                && li.username == ident.username
                && li_fp == Some(fp.as_str())
            {
                return true;
            }
            li.label == ident.label
        });

        let remapped = IdentityRecord {
            ssh_key_id: mapped_kid,
            hardware_key_id: mapped_hw,
            ..ident.clone()
        };

        if let Some(ex) = found {
            matched_local_idents.insert(ex.id.clone());
            ident_map.insert(ident.id.clone(), ex.id.clone());
            let act = match strategy {
                ImportStrategy::Replace => {
                    bump("identities", "update", ident.label.clone(), None);
                    PlanAction::Update
                }
                ImportStrategy::Skip => {
                    bump("identities", "skip", ident.label.clone(), None);
                    PlanAction::KeepLocal
                }
                ImportStrategy::Merge => {
                    if ex.username != ident.username || ex.ssh_key_id != remapped.ssh_key_id {
                        bump(
                            "identities",
                            "conflict_keep_local",
                            ident.label.clone(),
                            Some(format!(
                                "local username='{}' vs bundle '{}'",
                                ex.username, ident.username
                            )),
                        );
                    } else {
                        bump("identities", "skip", ident.label.clone(), None);
                    }
                    PlanAction::KeepLocal
                }
            };
            planned_idents.push(PlannedEntity {
                old_id: ident.id.clone(),
                target_id: ex.id.clone(),
                action: act,
                item: remapped,
            });
        } else {
            let nid = new_uuid_v7();
            ident_map.insert(ident.id.clone(), nid.clone());
            id_mappings_count += 1;
            bump("identities", "add", ident.label.clone(), None);
            planned_idents.push(PlannedEntity {
                old_id: ident.id.clone(),
                target_id: nid,
                action: PlanAction::Insert,
                item: remapped,
            });
        }
    }

    // 7. Snippets (natural key: label) — planned before hosts so `startup_snippet_id` can be remapped!
    let mut snippet_map = HashMap::new();
    let mut planned_snippets = Vec::new();
    let mut matched_local_snippets = HashSet::new();
    for s in &parsed.data.snippets {
        if let Some(ex) = local_snippets.iter().find(|ls| ls.label == s.label) {
            matched_local_snippets.insert(ex.id.clone());
            snippet_map.insert(s.id.clone(), ex.id.clone());
            let act = match strategy {
                ImportStrategy::Replace => {
                    bump("snippets", "update", s.label.clone(), None);
                    PlanAction::Update
                }
                ImportStrategy::Skip => {
                    bump("snippets", "skip", s.label.clone(), None);
                    PlanAction::KeepLocal
                }
                ImportStrategy::Merge => {
                    if ex.script != s.script {
                        bump(
                            "snippets",
                            "conflict_keep_local",
                            s.label.clone(),
                            Some("script content differs".into()),
                        );
                    } else {
                        bump("snippets", "skip", s.label.clone(), None);
                    }
                    PlanAction::KeepLocal
                }
            };
            planned_snippets.push(PlannedEntity {
                old_id: s.id.clone(),
                target_id: ex.id.clone(),
                action: act,
                item: s.clone(),
            });
        } else {
            let nid = new_uuid_v7();
            snippet_map.insert(s.id.clone(), nid.clone());
            id_mappings_count += 1;
            bump("snippets", "add", s.label.clone(), None);
            planned_snippets.push(PlannedEntity {
                old_id: s.id.clone(),
                target_id: nid,
                action: PlanAction::Insert,
                item: s.clone(),
            });
        }
    }

    // 8. Groups in topological parent-first order (natural key: label + mapped parent_group_id)
    let ordered_groups = topological_sort_groups(&parsed.data.groups)?;
    let mut group_map = HashMap::new();
    let mut planned_groups = Vec::new();
    let mut matched_local_groups = HashSet::new();
    for g in &ordered_groups {
        let mapped_parent = g
            .parent_group_id
            .as_ref()
            .and_then(|old| group_map.get(old).cloned());
        let found = local_groups
            .iter()
            .find(|lg| lg.label == g.label && lg.parent_group_id == mapped_parent);
        let mut item = GroupRecord {
            parent_group_id: mapped_parent,
            ..g.clone()
        };
        if let Some(ex) = found {
            matched_local_groups.insert(ex.id.clone());
            group_map.insert(g.id.clone(), ex.id.clone());
            let gov_differs =
                ex.environment != g.environment || ex.protection_mode != g.protection_mode;
            let act = match strategy {
                ImportStrategy::Replace => {
                    let downgrade = detect_governance_downgrade(
                        "group",
                        &g.label,
                        ex.environment,
                        ex.effective_environment,
                        ex.protection_mode,
                        ex.effective_protection_mode,
                        g.environment,
                        g.protection_mode,
                    );
                    if let Some(ref dg) = downgrade {
                        governance_downgrades.push(dg.clone());
                        extra_warnings.push(format!("BLOCKING: {dg}"));
                    }
                    bump("groups", "update", g.label.clone(), downgrade);
                    PlanAction::Update
                }
                ImportStrategy::Skip => {
                    bump("groups", "skip", g.label.clone(), None);
                    PlanAction::KeepLocal
                }
                ImportStrategy::Merge => {
                    if preserve_strictest_governance_on_merge && gov_differs {
                        let strict_env = max_opt_ord(ex.environment, g.environment);
                        let strict_prot = max_opt_ord(ex.protection_mode, g.protection_mode);
                        let msg = format!(
                            "sync governance conflict on group '{}': local ({}) vs remote ({}) -> kept strictest ({})",
                            g.label,
                            format_gov_pair(ex.environment, ex.protection_mode),
                            format_gov_pair(g.environment, g.protection_mode),
                            format_gov_pair(strict_env, strict_prot),
                        );
                        extra_warnings.push(msg.clone());
                        bump("groups", "conflict_keep_local", g.label.clone(), Some(msg));
                        if strict_env != ex.environment || strict_prot != ex.protection_mode {
                            item.environment = strict_env;
                            item.protection_mode = strict_prot;
                            PlanAction::MergeStrictestGovernance
                        } else {
                            PlanAction::KeepLocal
                        }
                    } else if gov_differs {
                        let detail = format!(
                            "local governance preserved ({}) vs bundle ({})",
                            format_gov_pair(ex.environment, ex.protection_mode),
                            format_gov_pair(g.environment, g.protection_mode),
                        );
                        bump(
                            "groups",
                            "conflict_keep_local",
                            g.label.clone(),
                            Some(detail),
                        );
                        PlanAction::KeepLocal
                    } else if ex.ssh_config.username != g.ssh_config.username {
                        bump(
                            "groups",
                            "conflict_keep_local",
                            g.label.clone(),
                            Some("group ssh_config differs".into()),
                        );
                        PlanAction::KeepLocal
                    } else {
                        bump("groups", "skip", g.label.clone(), None);
                        PlanAction::KeepLocal
                    }
                }
            };
            planned_groups.push(PlannedEntity {
                old_id: g.id.clone(),
                target_id: ex.id.clone(),
                action: act,
                item,
            });
        } else {
            let nid = new_uuid_v7();
            group_map.insert(g.id.clone(), nid.clone());
            id_mappings_count += 1;
            bump("groups", "add", g.label.clone(), None);
            planned_groups.push(PlannedEntity {
                old_id: g.id.clone(),
                target_id: nid,
                action: PlanAction::Insert,
                item,
            });
        }
    }

    // 9. Hosts (natural key: address + port + effective username, or address + port + label)
    let bundle_ident_user: HashMap<&str, &str> = parsed
        .data
        .identities
        .iter()
        .map(|i| (i.id.as_str(), i.username.as_str()))
        .collect();
    let local_ident_user: HashMap<&str, &str> = local_idents
        .iter()
        .map(|i| (i.id.as_str(), i.username.as_str()))
        .collect();

    let mut host_map = HashMap::new();
    let mut planned_hosts = Vec::new();
    let mut matched_local_hosts = HashSet::new();

    // Compute projected post-import effective governance for each target group ID so
    // `Replace` mode catches re-parenting downgrades (e.g., moving an inheriting host out of a PROD group).
    let projected_group_gov: HashMap<
        String,
        (
            crate::store::entities::HostEnvironment,
            crate::store::entities::HostProtectionMode,
        ),
    > = {
        use crate::store::entities::{HostEnvironment, HostProtectionMode};
        let mut by_id: HashMap<
            String,
            (
                Option<String>,
                Option<HostEnvironment>,
                Option<HostProtectionMode>,
            ),
        > = HashMap::new();
        for g in &local_groups {
            by_id.insert(
                g.id.clone(),
                (g.parent_group_id.clone(), g.environment, g.protection_mode),
            );
        }
        for pg in &planned_groups {
            match pg.action {
                PlanAction::Insert => {
                    by_id.insert(
                        pg.target_id.clone(),
                        (
                            pg.item.parent_group_id.clone(),
                            pg.item.environment,
                            pg.item.protection_mode,
                        ),
                    );
                }
                PlanAction::Update => {
                    let prev = by_id
                        .get(&pg.target_id)
                        .cloned()
                        .unwrap_or((None, None, None));
                    by_id.insert(
                        pg.target_id.clone(),
                        (
                            pg.item.parent_group_id.clone(),
                            pg.item.environment.or(prev.1),
                            pg.item.protection_mode.or(prev.2),
                        ),
                    );
                }
                PlanAction::MergeStrictestGovernance => {
                    let prev = by_id
                        .get(&pg.target_id)
                        .cloned()
                        .unwrap_or((None, None, None));
                    by_id.insert(
                        pg.target_id.clone(),
                        (
                            prev.0,
                            pg.item.environment.or(prev.1),
                            pg.item.protection_mode.or(prev.2),
                        ),
                    );
                }
                PlanAction::KeepLocal => {}
            }
        }
        let mut resolved = HashMap::new();
        for gid in by_id.keys() {
            let mut env: Option<HostEnvironment> = None;
            let mut prot: Option<HostProtectionMode> = None;
            let mut cur = Some(gid.clone());
            let mut visited = HashSet::new();
            while let Some(cid) = cur {
                if !visited.insert(cid.clone()) {
                    break;
                }
                if let Some((parent, ge, gp)) = by_id.get(&cid) {
                    if env.is_none() {
                        env = *ge;
                    }
                    if prot.is_none() {
                        prot = *gp;
                    }
                    if env.is_some() && prot.is_some() {
                        break;
                    }
                    cur = parent.clone();
                } else {
                    break;
                }
            }
            resolved.insert(
                gid.clone(),
                (
                    env.unwrap_or(HostEnvironment::Unknown),
                    prot.unwrap_or(HostProtectionMode::Standard),
                ),
            );
        }
        resolved
    };

    for h in &parsed.data.hosts {
        let mapped_gid = h
            .group_id
            .as_ref()
            .and_then(|old| group_map.get(old).cloned());
        let h_user = h
            .ssh_config
            .username
            .as_deref()
            .or_else(|| {
                h.ssh_config
                    .identity_id
                    .as_deref()
                    .and_then(|iid| bundle_ident_user.get(iid).copied())
            })
            .unwrap_or("");
        let found = local_hosts.iter().find(|lh| {
            if lh.address != h.address || lh.port != h.port {
                return false;
            }
            let lh_user = lh
                .ssh_config
                .username
                .as_deref()
                .or_else(|| {
                    lh.ssh_config
                        .identity_id
                        .as_deref()
                        .and_then(|iid| local_ident_user.get(iid).copied())
                })
                .unwrap_or("");
            if !h_user.is_empty() || !lh_user.is_empty() {
                h_user == lh_user
            } else {
                lh.label == h.label
            }
        });
        let mut item = HostRecord {
            group_id: mapped_gid,
            ..h.clone()
        };
        if let Some(ex) = found {
            matched_local_hosts.insert(ex.id.clone());
            host_map.insert(h.id.clone(), ex.id.clone());
            let gov_differs =
                ex.environment != h.environment || ex.protection_mode != h.protection_mode;
            let act = match strategy {
                ImportStrategy::Replace => {
                    let projected_parent = item
                        .group_id
                        .as_ref()
                        .and_then(|gid| projected_group_gov.get(gid).copied())
                        .unwrap_or((
                            crate::store::entities::HostEnvironment::Unknown,
                            crate::store::entities::HostProtectionMode::Standard,
                        ));
                    let projected_host_env = h
                        .environment
                        .or(ex.environment)
                        .unwrap_or(projected_parent.0);
                    let projected_host_prot = h
                        .protection_mode
                        .or(ex.protection_mode)
                        .unwrap_or(projected_parent.1);
                    let downgrade = detect_governance_downgrade(
                        "host",
                        &h.label,
                        ex.environment,
                        ex.effective_environment,
                        ex.protection_mode,
                        ex.effective_protection_mode,
                        h.environment
                            .or((projected_host_env < ex.effective_environment)
                                .then_some(projected_host_env)),
                        h.protection_mode
                            .or((projected_host_prot < ex.effective_protection_mode)
                                .then_some(projected_host_prot)),
                    );
                    if let Some(ref dg) = downgrade {
                        governance_downgrades.push(dg.clone());
                        extra_warnings.push(format!("BLOCKING: {dg}"));
                    }
                    bump(
                        "hosts",
                        "update",
                        format!("{} ({}:{})", h.label, h.address, h.port),
                        downgrade,
                    );
                    PlanAction::Update
                }
                ImportStrategy::Skip => {
                    bump(
                        "hosts",
                        "skip",
                        format!("{} ({}:{})", h.label, h.address, h.port),
                        None,
                    );
                    PlanAction::KeepLocal
                }
                ImportStrategy::Merge => {
                    if preserve_strictest_governance_on_merge {
                        let strict_env = max_opt_ord(ex.environment, h.environment);
                        let strict_prot = max_opt_ord(ex.protection_mode, h.protection_mode);
                        let remote_newer =
                            match (h.updated_at.parse::<u64>(), ex.updated_at.parse::<u64>()) {
                                (Ok(a), Ok(b)) => a > b,
                                _ => h.updated_at > ex.updated_at,
                            };
                        let merged_fav = ex.is_favorite || h.is_favorite;
                        let merged_notes =
                            if h.notes.is_some() && (remote_newer || ex.notes.is_none()) {
                                h.notes.clone()
                            } else {
                                ex.notes.clone()
                            };
                        let merged_owner =
                            if h.owner.is_some() && (remote_newer || ex.owner.is_none()) {
                                h.owner.clone()
                            } else {
                                ex.owner.clone()
                            };
                        let merged_purpose =
                            if h.purpose.is_some() && (remote_newer || ex.purpose.is_none()) {
                                h.purpose.clone()
                            } else {
                                ex.purpose.clone()
                            };
                        let gov_upgraded =
                            strict_env != ex.environment || strict_prot != ex.protection_mode;
                        let asset_updated = merged_fav != ex.is_favorite
                            || merged_notes != ex.notes
                            || merged_owner != ex.owner
                            || merged_purpose != ex.purpose;

                        if gov_differs {
                            let msg = format!(
                                "sync governance conflict on host '{}': local ({}) vs remote ({}) -> kept strictest ({})",
                                h.label,
                                format_gov_pair(ex.environment, ex.protection_mode),
                                format_gov_pair(h.environment, h.protection_mode),
                                format_gov_pair(strict_env, strict_prot),
                            );
                            extra_warnings.push(msg.clone());
                            bump(
                                "hosts",
                                "conflict_keep_local",
                                format!("{} ({}:{})", h.label, h.address, h.port),
                                Some(msg),
                            );
                        } else if asset_updated {
                            bump(
                                "hosts",
                                "update",
                                format!("{} ({}:{})", h.label, h.address, h.port),
                                Some("merged synced host asset metadata".into()),
                            );
                        } else {
                            let detail = if ex.label != h.label || ex.tags != h.tags {
                                Some(format!("local '{}' vs bundle '{}'", ex.label, h.label))
                            } else {
                                Some("existing host preserved".into())
                            };
                            bump(
                                "hosts",
                                "conflict_keep_local",
                                format!("{} ({}:{})", h.label, h.address, h.port),
                                detail,
                            );
                        }

                        if gov_upgraded || asset_updated {
                            item.environment = strict_env;
                            item.protection_mode = strict_prot;
                            item.is_favorite = merged_fav;
                            item.notes = merged_notes;
                            item.owner = merged_owner;
                            item.purpose = merged_purpose;
                            PlanAction::MergeStrictestGovernance
                        } else {
                            PlanAction::KeepLocal
                        }
                    } else {
                        let detail = if gov_differs {
                            Some(format!(
                                "local governance preserved ({}) vs bundle ({})",
                                format_gov_pair(ex.environment, ex.protection_mode),
                                format_gov_pair(h.environment, h.protection_mode),
                            ))
                        } else if ex.label != h.label || ex.tags != h.tags {
                            Some(format!("local '{}' vs bundle '{}'", ex.label, h.label))
                        } else {
                            Some("existing host preserved".into())
                        };
                        bump(
                            "hosts",
                            "conflict_keep_local",
                            format!("{} ({}:{})", h.label, h.address, h.port),
                            detail,
                        );
                        PlanAction::KeepLocal
                    }
                }
            };
            planned_hosts.push(PlannedEntity {
                old_id: h.id.clone(),
                target_id: ex.id.clone(),
                action: act,
                item,
            });
        } else {
            let nid = new_uuid_v7();
            host_map.insert(h.id.clone(), nid.clone());
            id_mappings_count += 1;
            bump(
                "hosts",
                "add",
                format!("{} ({}:{})", h.label, h.address, h.port),
                None,
            );
            planned_hosts.push(PlannedEntity {
                old_id: h.id.clone(),
                target_id: nid,
                action: PlanAction::Insert,
                item,
            });
        }
    }

    // 10. Host Chains (natural key: label; remap hop_host_ids via host_map!)
    let mut chain_map = HashMap::new();
    let mut planned_chains = Vec::new();
    let mut matched_local_chains = HashSet::new();
    for ch in &parsed.data.host_chains {
        let mapped_hops: Vec<String> = ch
            .hop_host_ids
            .iter()
            .filter_map(|old| host_map.get(old).cloned())
            .collect();
        if mapped_hops.is_empty() {
            continue;
        }
        let item = HostChainRecord {
            hop_host_ids: mapped_hops,
            ..ch.clone()
        };
        if let Some(ex) = local_chains.iter().find(|lc| lc.label == ch.label) {
            matched_local_chains.insert(ex.id.clone());
            chain_map.insert(ch.id.clone(), ex.id.clone());
            let act = match strategy {
                ImportStrategy::Replace => {
                    bump("host_chains", "update", ch.label.clone(), None);
                    PlanAction::Update
                }
                ImportStrategy::Skip => {
                    bump("host_chains", "skip", ch.label.clone(), None);
                    PlanAction::KeepLocal
                }
                ImportStrategy::Merge => {
                    if ex.hop_host_ids != item.hop_host_ids {
                        bump(
                            "host_chains",
                            "conflict_keep_local",
                            ch.label.clone(),
                            Some("hop list differs".into()),
                        );
                    } else {
                        bump("host_chains", "skip", ch.label.clone(), None);
                    }
                    PlanAction::KeepLocal
                }
            };
            planned_chains.push(PlannedEntity {
                old_id: ch.id.clone(),
                target_id: ex.id.clone(),
                action: act,
                item,
            });
        } else {
            let nid = new_uuid_v7();
            chain_map.insert(ch.id.clone(), nid.clone());
            id_mappings_count += 1;
            bump("host_chains", "add", ch.label.clone(), None);
            planned_chains.push(PlannedEntity {
                old_id: ch.id.clone(),
                target_id: nid,
                action: PlanAction::Insert,
                item,
            });
        }
    }

    // Second pass: remap ssh_config_json references (identity_id, ssh_key_id, host_chain_id, startup_snippet_id)
    for pg in &mut planned_groups {
        pg.item.ssh_config = remap_ssh_config(
            &pg.item.ssh_config,
            &ident_map,
            &key_map,
            &chain_map,
            &snippet_map,
        );
    }
    for ph in &mut planned_hosts {
        ph.item.ssh_config = remap_ssh_config(
            &ph.item.ssh_config,
            &ident_map,
            &key_map,
            &chain_map,
            &snippet_map,
        );
    }

    // 11. Port Forward Rules (natural key: mapped host_id + type + bind + local_port + target)
    let mut planned_pfs = Vec::new();
    let mut matched_local_pfs = HashSet::new();
    for pf in &parsed.data.port_forward_rules {
        let Some(mapped_hid) = host_map.get(&pf.host_id).cloned() else {
            continue;
        };
        let label = format!(
            "{} {}:{} -> {}:{}",
            pf.rule_type,
            pf.bind_address,
            pf.local_port,
            pf.target_host.as_deref().unwrap_or("*"),
            pf.target_port.unwrap_or(0)
        );
        let found = local_pfs.iter().find(|lp| {
            lp.host_id == mapped_hid
                && lp.rule_type == pf.rule_type
                && lp.bind_address == pf.bind_address
                && lp.local_port == pf.local_port
                && lp.target_host == pf.target_host
                && lp.target_port == pf.target_port
        });
        let item = PortForwardRuleRecord {
            host_id: mapped_hid,
            ..pf.clone()
        };
        if let Some(ex) = found {
            matched_local_pfs.insert(ex.id.clone());
            let act = if strategy == ImportStrategy::Replace {
                bump("port_forward_rules", "update", label, None);
                PlanAction::Update
            } else {
                bump("port_forward_rules", "skip", label, None);
                PlanAction::KeepLocal
            };
            planned_pfs.push(PlannedEntity {
                old_id: pf.id.clone(),
                target_id: ex.id.clone(),
                action: act,
                item,
            });
        } else {
            let nid = new_uuid_v7();
            id_mappings_count += 1;
            bump("port_forward_rules", "add", label, None);
            planned_pfs.push(PlannedEntity {
                old_id: pf.id.clone(),
                target_id: nid,
                action: PlanAction::Insert,
                item,
            });
        }
    }

    // 12. Known Hosts (natural key: hostnames + marker + public_key; ALWAYS imported as source='import'!)
    let mut planned_kh = Vec::new();
    let mut matched_local_kh = HashSet::new();
    for kh in &parsed.data.known_hosts {
        let npk = norm_pubkey(&kh.public_key);
        let found = local_kh.iter().find(|lk| {
            lk.hostnames == kh.hostnames
                && lk.marker == kh.marker
                && norm_pubkey(&lk.public_key) == npk
        });
        let mut item = kh.clone();
        item.source = "import".into(); // §6.17 mandatory security rule: candidate only!
        if let Some(ex) = found {
            matched_local_kh.insert(ex.id.clone());
            bump(
                "known_hosts",
                "skip",
                kh.hostnames.clone(),
                Some(format!("already in local ({})", ex.source)),
            );
            planned_kh.push(PlannedEntity {
                old_id: kh.id.clone(),
                target_id: ex.id.clone(),
                action: PlanAction::KeepLocal,
                item,
            });
        } else {
            let nid = new_uuid_v7();
            id_mappings_count += 1;
            bump(
                "known_hosts",
                "add",
                kh.hostnames.clone(),
                Some("source=import (candidate)".into()),
            );
            planned_kh.push(PlannedEntity {
                old_id: kh.id.clone(),
                target_id: nid,
                action: PlanAction::Insert,
                item,
            });
        }
    }

    // 13. MCP Servers (natural key: name)
    let mut planned_mcp = Vec::new();
    let mut matched_local_mcp = HashSet::new();
    for m in &parsed.data.mcp_servers {
        if let Some(ex) = local_mcp.iter().find(|lm| lm.name == m.name) {
            matched_local_mcp.insert(ex.id.clone());
            let act = match strategy {
                ImportStrategy::Replace => {
                    bump("mcp_servers", "update", m.name.clone(), None);
                    PlanAction::Update
                }
                ImportStrategy::Skip => {
                    bump("mcp_servers", "skip", m.name.clone(), None);
                    PlanAction::KeepLocal
                }
                ImportStrategy::Merge => {
                    bump("mcp_servers", "conflict_keep_local", m.name.clone(), None);
                    PlanAction::KeepLocal
                }
            };
            planned_mcp.push(PlannedEntity {
                old_id: m.id.clone(),
                target_id: ex.id.clone(),
                action: act,
                item: m.clone(),
            });
        } else {
            let nid = new_uuid_v7();
            id_mappings_count += 1;
            bump("mcp_servers", "add", m.name.clone(), None);
            planned_mcp.push(PlannedEntity {
                old_id: m.id.clone(),
                target_id: nid,
                action: PlanAction::Insert,
                item: m.clone(),
            });
        }
    }

    // 14. Workspaces (remap any hostId refs inside layout_json)
    let mut planned_ws = Vec::new();
    for w in &parsed.data.workspaces {
        let mut item = w.clone();
        item.layout_json = remap_workspace_json_host_ids(&w.layout_json, &host_map);
        if let Some(ex) = local_ws.iter().find(|lw| lw.id == w.id) {
            let act = if strategy == ImportStrategy::Replace {
                bump("workspaces", "update", w.name.clone(), None);
                PlanAction::Update
            } else {
                bump("workspaces", "skip", w.name.clone(), None);
                PlanAction::KeepLocal
            };
            planned_ws.push(PlannedEntity {
                old_id: w.id.clone(),
                target_id: ex.id.clone(),
                action: act,
                item,
            });
        } else {
            bump("workspaces", "add", w.name.clone(), None);
            planned_ws.push(PlannedEntity {
                old_id: w.id.clone(),
                target_id: w.id.clone(),
                action: PlanAction::Insert,
                item,
            });
        }
    }

    // 15. Settings
    let mut apply_settings = None;
    if let Some(ref bundle_settings) = parsed.data.settings {
        let is_local_default = local_settings == AppSettings::default();
        if local_settings == *bundle_settings {
            bump("settings", "skip", "app".into(), None);
        } else {
            match strategy {
                ImportStrategy::Replace => {
                    bump("settings", "update", "app".into(), None);
                    apply_settings = Some(bundle_settings.clone());
                }
                ImportStrategy::Merge => {
                    if is_local_default {
                        bump(
                            "settings",
                            "update",
                            "app".into(),
                            Some("restoring into default settings".into()),
                        );
                        apply_settings = Some(bundle_settings.clone());
                    } else {
                        bump(
                            "settings",
                            "conflict_keep_local",
                            "app".into(),
                            Some("local customized settings preserved".into()),
                        );
                    }
                }
                ImportStrategy::Skip => {
                    if is_local_default {
                        bump("settings", "update", "app".into(), None);
                        apply_settings = Some(bundle_settings.clone());
                    } else {
                        bump("settings", "skip", "app".into(), None);
                    }
                }
            }
        }
    }

    // 16. Named secrets (from secrets.enc)
    let mut named_secrets = Vec::new();
    if let Some(ref sec) = parsed.secrets {
        for (name, val) in &sec.named_secrets {
            if local_secret_names.contains(name) {
                let act = match strategy {
                    ImportStrategy::Replace => {
                        bump("secrets", "update", name.clone(), None);
                        PlanAction::Update
                    }
                    ImportStrategy::Skip => {
                        bump("secrets", "skip", name.clone(), None);
                        PlanAction::KeepLocal
                    }
                    ImportStrategy::Merge => {
                        bump(
                            "secrets",
                            "conflict_keep_local",
                            name.clone(),
                            Some("secret exists locally".into()),
                        );
                        PlanAction::KeepLocal
                    }
                };
                named_secrets.push((name.clone(), Zeroizing::new(val.clone()), act));
            } else {
                bump("secrets", "add", name.clone(), None);
                named_secrets.push((
                    name.clone(),
                    Zeroizing::new(val.clone()),
                    PlanAction::Insert,
                ));
            }
        }
    }

    // 17. Command history (dedup by command + started_at + remapped host_id)
    let mut history_inserts = Vec::new();
    if let Some(ref hist) = parsed.history {
        let existing_keys: HashSet<(String, String, Option<String>)> = local_history
            .iter()
            .map(|h| (h.command.clone(), h.started_at.clone(), h.host_id.clone()))
            .collect();
        for h in hist {
            let (_, filtered) = filter_secret_command(&h.command);
            if filtered {
                continue;
            }
            let mapped_hid = h
                .host_id
                .as_ref()
                .and_then(|old| host_map.get(old).cloned());
            let key = (h.command.clone(), h.started_at.clone(), mapped_hid.clone());
            if existing_keys.contains(&key) {
                bump(
                    "command_history",
                    "skip",
                    h.command.chars().take(48).collect(),
                    None,
                );
            } else {
                bump(
                    "command_history",
                    "add",
                    h.command.chars().take(48).collect(),
                    None,
                );
                history_inserts.push(CommandHistoryRecord {
                    id: new_uuid_v7(),
                    host_id: mapped_hid,
                    ..h.clone()
                });
            }
        }
    }

    // 18. Session logs (dedup by checksum or host_label + started_at)
    let mut planned_logs = Vec::new();
    if let Some(ref logs) = parsed.session_logs {
        for l in logs {
            let dup = local_logs.iter().any(|ll| {
                (l.checksum.is_some() && ll.checksum == l.checksum)
                    || (ll.host_label == l.host_label && ll.started_at == l.started_at)
            });
            if dup {
                bump(
                    "session_logs",
                    "skip",
                    format!("{} ({})", l.host_label, l.started_at),
                    None,
                );
            } else {
                let nid = new_uuid_v7();
                id_mappings_count += 1;
                bump(
                    "session_logs",
                    "add",
                    format!("{} ({})", l.host_label, l.started_at),
                    None,
                );
                let mut item = l.clone();
                item.host_id = l
                    .host_id
                    .as_ref()
                    .and_then(|old| host_map.get(old).cloned());
                planned_logs.push(PlannedEntity {
                    old_id: l.id.clone(),
                    target_id: nid,
                    action: PlanAction::Insert,
                    item,
                });
            }
        }
    }

    // Replace-mode deletions (ONLY for entity types present in the bundle!)
    let mut del_pf_rules = Vec::new();
    let mut del_host_chains = Vec::new();
    let mut del_hosts = Vec::new();
    let mut del_groups = Vec::new();
    let mut del_identities = Vec::new();
    let mut del_certs = Vec::new();
    let mut del_ssh_keys = Vec::new();
    let mut del_hw_keys = Vec::new();
    let mut del_snippets = Vec::new();
    let mut del_known_hosts = Vec::new();
    let mut del_themes = Vec::new();
    let mut del_mcp_servers = Vec::new();
    let mut del_workspaces = Vec::new();
    let mut del_tags = Vec::new();

    if strategy == ImportStrategy::Replace {
        if parsed.present_types.contains("port_forward_rules") {
            for r in &local_pfs {
                if !matched_local_pfs.contains(&r.id) {
                    bump(
                        "port_forward_rules",
                        "delete",
                        format!("{}:{}", r.bind_address, r.local_port),
                        None,
                    );
                    del_pf_rules.push(r.id.clone());
                }
            }
        }
        if parsed.present_types.contains("host_chains") {
            for c in &local_chains {
                if !matched_local_chains.contains(&c.id) {
                    bump("host_chains", "delete", c.label.clone(), None);
                    del_host_chains.push(c.id.clone());
                }
            }
        }
        if parsed.present_types.contains("hosts") {
            for h in &local_hosts {
                if !matched_local_hosts.contains(&h.id) {
                    bump("hosts", "delete", h.label.clone(), None);
                    del_hosts.push(h.id.clone());
                }
            }
        }
        if parsed.present_types.contains("groups") {
            for g in &local_groups {
                if !matched_local_groups.contains(&g.id) {
                    bump("groups", "delete", g.label.clone(), None);
                    del_groups.push(g.id.clone());
                }
            }
        }
        if parsed.present_types.contains("identities") {
            for i in &local_idents {
                if !matched_local_idents.contains(&i.id) {
                    bump("identities", "delete", i.label.clone(), None);
                    del_identities.push(i.id.clone());
                }
            }
        }
        if parsed.present_types.contains("ssh_certificates") {
            for c in &local_certs {
                if !matched_local_certs.contains(&c.id) {
                    bump("ssh_certificates", "delete", c.label.clone(), None);
                    del_certs.push(c.id.clone());
                }
            }
        }
        if parsed.present_types.contains("ssh_keys") {
            for k in &local_keys {
                if !matched_local_keys.contains(&k.id) {
                    bump("ssh_keys", "delete", k.label.clone(), None);
                    del_ssh_keys.push(k.id.clone());
                }
            }
        }
        if parsed.present_types.contains("hardware_keys") {
            for h in &local_hw {
                if !matched_local_hw.contains(&h.id) {
                    bump("hardware_keys", "delete", h.label.clone(), None);
                    del_hw_keys.push(h.id.clone());
                }
            }
        }
        if parsed.present_types.contains("snippets") {
            for s in &local_snippets {
                if !matched_local_snippets.contains(&s.id) {
                    bump("snippets", "delete", s.label.clone(), None);
                    del_snippets.push(s.id.clone());
                }
            }
        }
        if parsed.present_types.contains("known_hosts") {
            for kh in &local_kh {
                if !matched_local_kh.contains(&kh.id) {
                    bump("known_hosts", "delete", kh.hostnames.clone(), None);
                    del_known_hosts.push(kh.id.clone());
                }
            }
        }
        if parsed.present_types.contains("themes") {
            for th in &local_themes {
                if !th.is_builtin && !matched_local_themes.contains(&th.id) {
                    bump("themes", "delete", th.name.clone(), None);
                    del_themes.push(th.id.clone());
                }
            }
        }
        if parsed.present_types.contains("mcp_servers") {
            for m in &local_mcp {
                if !matched_local_mcp.contains(&m.id) {
                    bump("mcp_servers", "delete", m.name.clone(), None);
                    del_mcp_servers.push(m.id.clone());
                }
            }
        }
        if parsed.present_types.contains("tags") {
            for t in &local_tags {
                if !matched_local_tags.contains(&t.id) {
                    bump("tags", "delete", t.name.clone(), None);
                    del_tags.push(t.id.clone());
                }
            }
        }
    } else if preserve_strictest_governance_on_merge && !parsed.data.sync_tombstones.is_empty() {
        // Propagate remote LWW tombstones to local records when deleted_at >= local.updated_at.
        let remote_tomb_match = |etype: &str, id: &str, nkey: &str| -> Option<(u64, String)> {
            let a = remote_tomb_by_id
                .get(&(etype.to_string(), id.to_string()))
                .cloned();
            let b = if !nkey.is_empty() {
                remote_tomb_by_nkey
                    .get(&(etype.to_string(), nkey.to_string()))
                    .cloned()
            } else {
                None
            };
            match (a, b) {
                (Some(x), Some(y)) => Some(if x.0 >= y.0 { x } else { y }),
                (Some(x), None) => Some(x),
                (None, Some(y)) => Some(y),
                (None, None) => None,
            }
        };

        for r in &local_pfs {
            let nkey = pf_rule_sync_natural_key(
                &r.rule_type,
                &r.bind_address,
                r.local_port,
                r.target_host.as_deref(),
                r.target_port,
            );
            if let Some((_, ts_str)) = remote_tomb_match("port_forward_rules", &r.id, &nkey) {
                bump(
                    "port_forward_rules",
                    "delete",
                    format!("{}:{}", r.bind_address, r.local_port),
                    Some("sync tombstone".into()),
                );
                del_pf_rules.push(r.id.clone());
                upsert_tombstones.push(SyncTombstoneRecord {
                    entity_type: "port_forward_rules".into(),
                    entity_id: r.id.clone(),
                    natural_key: nkey,
                    deleted_at: ts_str,
                });
            }
        }
        for c in &local_chains {
            let nkey = c.label.trim().to_string();
            if let Some((tomb_ts, ts_str)) = remote_tomb_match("host_chains", &c.id, &nkey)
                && tomb_ts >= parse_ts_secs(&c.updated_at)
            {
                bump(
                    "host_chains",
                    "delete",
                    c.label.clone(),
                    Some("sync tombstone".into()),
                );
                del_host_chains.push(c.id.clone());
                upsert_tombstones.push(SyncTombstoneRecord {
                    entity_type: "host_chains".into(),
                    entity_id: c.id.clone(),
                    natural_key: nkey,
                    deleted_at: ts_str,
                });
            }
        }
        for h in &local_hosts {
            let nkey = host_sync_natural_key(&h.address, h.port, &h.label);
            if let Some((tomb_ts, ts_str)) = remote_tomb_match("hosts", &h.id, &nkey)
                && tomb_ts >= parse_ts_secs(&h.updated_at)
            {
                bump(
                    "hosts",
                    "delete",
                    h.label.clone(),
                    Some("sync tombstone".into()),
                );
                del_hosts.push(h.id.clone());
                upsert_tombstones.push(SyncTombstoneRecord {
                    entity_type: "hosts".into(),
                    entity_id: h.id.clone(),
                    natural_key: nkey,
                    deleted_at: ts_str,
                });
            }
        }
        for g in &local_groups {
            let nkey = g.label.trim().to_string();
            if let Some((tomb_ts, ts_str)) = remote_tomb_match("groups", &g.id, &nkey)
                && tomb_ts >= parse_ts_secs(&g.updated_at)
            {
                bump(
                    "groups",
                    "delete",
                    g.label.clone(),
                    Some("sync tombstone".into()),
                );
                del_groups.push(g.id.clone());
                upsert_tombstones.push(SyncTombstoneRecord {
                    entity_type: "groups".into(),
                    entity_id: g.id.clone(),
                    natural_key: nkey,
                    deleted_at: ts_str,
                });
            }
        }
        for i in &local_idents {
            let nkey = i.label.trim().to_string();
            if let Some((tomb_ts, ts_str)) = remote_tomb_match("identities", &i.id, &nkey)
                && tomb_ts >= parse_ts_secs(&i.updated_at)
            {
                bump(
                    "identities",
                    "delete",
                    i.label.clone(),
                    Some("sync tombstone".into()),
                );
                del_identities.push(i.id.clone());
                upsert_tombstones.push(SyncTombstoneRecord {
                    entity_type: "identities".into(),
                    entity_id: i.id.clone(),
                    natural_key: nkey,
                    deleted_at: ts_str,
                });
            }
        }
        for k in &local_keys {
            let pk_norm = norm_pubkey(&k.public_key);
            let nkey = if !pk_norm.is_empty() {
                pk_norm
            } else {
                k.label.trim().to_string()
            };
            if let Some((tomb_ts, ts_str)) = remote_tomb_match("ssh_keys", &k.id, &nkey)
                && tomb_ts >= parse_ts_secs(&k.created_at)
            {
                bump(
                    "ssh_keys",
                    "delete",
                    k.label.clone(),
                    Some("sync tombstone".into()),
                );
                del_ssh_keys.push(k.id.clone());
                upsert_tombstones.push(SyncTombstoneRecord {
                    entity_type: "ssh_keys".into(),
                    entity_id: k.id.clone(),
                    natural_key: nkey,
                    deleted_at: ts_str,
                });
            }
        }
        for s in &local_snippets {
            let nkey = s.label.trim().to_string();
            if let Some((tomb_ts, ts_str)) = remote_tomb_match("snippets", &s.id, &nkey)
                && tomb_ts >= parse_ts_secs(&s.updated_at)
            {
                bump(
                    "snippets",
                    "delete",
                    s.label.clone(),
                    Some("sync tombstone".into()),
                );
                del_snippets.push(s.id.clone());
                upsert_tombstones.push(SyncTombstoneRecord {
                    entity_type: "snippets".into(),
                    entity_id: s.id.clone(),
                    natural_key: nkey,
                    deleted_at: ts_str,
                });
            }
        }
        for kh in &local_kh {
            let nkey = known_host_sync_natural_key(&kh.hostnames, &kh.marker, &kh.public_key);
            if let Some((tomb_ts, ts_str)) = remote_tomb_match("known_hosts", &kh.id, &nkey)
                && tomb_ts >= parse_ts_secs(&kh.added_at)
            {
                bump(
                    "known_hosts",
                    "delete",
                    kh.hostnames.clone(),
                    Some("sync tombstone".into()),
                );
                del_known_hosts.push(kh.id.clone());
                upsert_tombstones.push(SyncTombstoneRecord {
                    entity_type: "known_hosts".into(),
                    entity_id: kh.id.clone(),
                    natural_key: nkey,
                    deleted_at: ts_str,
                });
            }
        }
        for th in local_themes.iter().filter(|t| !t.is_builtin) {
            if let Some((_, ts_str)) = remote_tomb_match("themes", &th.id, &th.id) {
                bump(
                    "themes",
                    "delete",
                    th.name.clone(),
                    Some("sync tombstone".into()),
                );
                del_themes.push(th.id.clone());
                upsert_tombstones.push(SyncTombstoneRecord {
                    entity_type: "themes".into(),
                    entity_id: th.id.clone(),
                    natural_key: th.id.clone(),
                    deleted_at: ts_str,
                });
            }
        }
        for m in &local_mcp {
            let nkey = m.name.trim().to_string();
            if let Some((tomb_ts, ts_str)) = remote_tomb_match("mcp_servers", &m.id, &nkey)
                && tomb_ts >= parse_ts_secs(&m.updated_at)
            {
                bump(
                    "mcp_servers",
                    "delete",
                    m.name.clone(),
                    Some("sync tombstone".into()),
                );
                del_mcp_servers.push(m.id.clone());
                upsert_tombstones.push(SyncTombstoneRecord {
                    entity_type: "mcp_servers".into(),
                    entity_id: m.id.clone(),
                    natural_key: nkey,
                    deleted_at: ts_str,
                });
            }
        }
        for w in local_ws.iter().filter(|w| w.id != "default") {
            let nkey = w.name.trim().to_string();
            if let Some((tomb_ts, ts_str)) = remote_tomb_match("workspaces", &w.id, &nkey)
                && tomb_ts >= parse_ts_secs(&w.updated_at)
            {
                bump(
                    "workspaces",
                    "delete",
                    w.name.clone(),
                    Some("sync tombstone".into()),
                );
                del_workspaces.push(w.id.clone());
                upsert_tombstones.push(SyncTombstoneRecord {
                    entity_type: "workspaces".into(),
                    entity_id: w.id.clone(),
                    natural_key: nkey,
                    deleted_at: ts_str,
                });
            }
        }
    }

    let mut totals = ImportEntityCounts::default();
    for c in counts.values() {
        totals.added += c.added;
        totals.updated += c.updated;
        totals.conflicts += c.conflicts;
        totals.skipped += c.skipped;
        totals.deleted += c.deleted;
    }

    let mut warnings = parsed.warnings.clone();
    warnings.extend(extra_warnings);
    let requires_governance_downgrade_confirm = !governance_downgrades.is_empty();

    let report = ImportPreviewReport {
        format_version: parsed.manifest.format_version,
        app_version: parsed.manifest.app_version.clone(),
        exported_at: parsed.manifest.exported_at.clone(),
        strategy,
        encrypted: parsed.manifest.encrypted,
        authenticated: parsed.authenticated,
        includes: parsed.manifest.includes.clone(),
        counts_by_type: counts,
        totals,
        id_mappings_count,
        diffs,
        file_ref_missing_warnings,
        warnings,
        governance_downgrades,
        requires_governance_downgrade_confirm,
    };

    Ok(ImportPlan {
        report,
        parsed,
        tag_map,
        key_map,
        hw_map,
        ident_map,
        group_map,
        host_map,
        chain_map,
        snippet_map,
        tags: planned_tags,
        themes: planned_themes,
        ssh_keys: planned_keys,
        hardware_keys: planned_hw,
        ssh_certificates: planned_certs,
        identities: planned_idents,
        groups: planned_groups,
        hosts: planned_hosts,
        host_chains: planned_chains,
        port_forward_rules: planned_pfs,
        snippets: planned_snippets,
        known_hosts: planned_kh,
        mcp_servers: planned_mcp,
        workspaces: planned_ws,
        apply_settings,
        named_secrets,
        history_inserts,
        session_logs: planned_logs,
        del_pf_rules,
        del_host_chains,
        del_hosts,
        del_groups,
        del_identities,
        del_certs,
        del_ssh_keys,
        del_hw_keys,
        del_snippets,
        del_known_hosts,
        del_themes,
        del_mcp_servers,
        del_workspaces,
        del_tags,
        upsert_tombstones,
        clear_tombstones,
    })
}

pub fn preview_import_bundle(
    store: &Store,
    bundle_path: &Path,
    strategy: ImportStrategy,
    passphrase: Option<&str>,
) -> FlipResult<ImportPreviewReport> {
    let plan = build_import_plan(store, bundle_path, strategy, passphrase)?;
    Ok(plan.report)
}

/// Apply `.flip` bundle atomically inside a single `BEGIN IMMEDIATE` SQLite transaction (§6.17/§7.9).
/// If ANY write or decryption/encryption fails, rolls back 100% of DB rows AND cleans up any staged log files.
pub fn import_bundle(
    store: &Store,
    data_dir: &Path,
    bundle_path: &Path,
    strategy: ImportStrategy,
    passphrase: Option<&str>,
) -> FlipResult<ImportExecutionResult> {
    import_bundle_with_options(store, data_dir, bundle_path, strategy, passphrase, false)
}

/// Apply `.flip` bundle with explicit governance downgrade confirmation control.
/// In `Replace` mode, any explicit downgrade of `environment` or `protection_mode` is blocked
/// unless `confirm_governance_downgrade == true`.
pub fn import_bundle_with_options(
    store: &Store,
    data_dir: &Path,
    bundle_path: &Path,
    strategy: ImportStrategy,
    passphrase: Option<&str>,
    confirm_governance_downgrade: bool,
) -> FlipResult<ImportExecutionResult> {
    import_bundle_internal(
        store,
        data_dir,
        bundle_path,
        strategy,
        passphrase,
        confirm_governance_downgrade,
        false,
    )
}

/// Apply `.flip` bundle for bidirectional E2EE sync (`Merge` strategy + strictest-side governance
/// resolution `max(local, remote)` so sync never silently downgrades protection).
pub fn import_bundle_for_sync(
    store: &Store,
    data_dir: &Path,
    bundle_path: &Path,
    passphrase: Option<&str>,
) -> FlipResult<ImportExecutionResult> {
    import_bundle_internal(
        store,
        data_dir,
        bundle_path,
        ImportStrategy::Merge,
        passphrase,
        false,
        true,
    )
}

fn import_bundle_internal(
    store: &Store,
    data_dir: &Path,
    bundle_path: &Path,
    strategy: ImportStrategy,
    passphrase: Option<&str>,
    confirm_governance_downgrade: bool,
    preserve_strictest_governance_on_merge: bool,
) -> FlipResult<ImportExecutionResult> {
    let plan = build_import_plan_with_options(
        store,
        bundle_path,
        strategy,
        passphrase,
        preserve_strictest_governance_on_merge,
    )?;

    if strategy == ImportStrategy::Replace
        && plan.report.requires_governance_downgrade_confirm
        && !confirm_governance_downgrade
    {
        return Err(FlipError::PolicyDenied {
            code: "GOVERNANCE_DOWNGRADE_CONFIRM_REQUIRED".into(),
            stage: "bundle_import".into(),
            message: format!(
                "Replace import would downgrade local governance ({} item(s)): {}. Explicit confirmation is required.",
                plan.report.governance_downgrades.len(),
                plan.report.governance_downgrades.join("; ")
            ),
        });
    }

    // Check vault unlocked if we need to write ANY encrypted secret / encrypted session log key
    let needs_dek =
        plan.parsed.secrets.is_some() || plan.session_logs.iter().any(|l| l.item.encrypted);
    let dek = if needs_dek {
        Some(store.require_dek()?)
    } else {
        None
    };

    // Keep reference to ID maps cleanly (all used during planning; drop warnings impossible)
    let _ = (
        &plan.tag_map,
        &plan.key_map,
        &plan.hw_map,
        &plan.ident_map,
        &plan.group_map,
        &plan.host_map,
        &plan.chain_map,
        &plan.snippet_map,
    );

    let mut staged_files: Vec<PathBuf> = Vec::new();
    let result: FlipResult<()> = (|| {
        // Stage recording files onto disk before committing DB (cleaned up on error)
        if !plan.session_logs.is_empty() {
            let rec_dir = recordings_dir(data_dir);
            fs::create_dir_all(&rec_dir)?;
            set_mode_0700(&rec_dir)?;
            for pl in &plan.session_logs {
                let new_cast_name = format!("{}.flipcast", pl.target_id);
                let blob = plan
                    .parsed
                    .log_blobs
                    .get(&pl.item.file_name)
                    .ok_or_else(|| {
                        FlipError::InvalidArgument(format!(
                            "bundle session_logs references missing recording file 'logs/{}'",
                            pl.item.file_name
                        ))
                    })?;
                let dst = rec_dir.join(&new_cast_name);
                write_atomic_0600(&dst, blob)?;
                staged_files.push(dst);
                let old_idx = if pl.item.encrypted {
                    format!("{}.index.enc", pl.old_id)
                } else {
                    format!("{}.index.ndjson", pl.old_id)
                };
                let new_idx = if pl.item.encrypted {
                    format!("{}.index.enc", pl.target_id)
                } else {
                    format!("{}.index.ndjson", pl.target_id)
                };
                if let Some(blob) = plan.parsed.log_blobs.get(&old_idx) {
                    let dst = rec_dir.join(&new_idx);
                    write_atomic_0600(&dst, blob)?;
                    staged_files.push(dst);
                }
            }
        }

        let mut conn = store.conn_lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| FlipError::Storage(format!("BEGIN IMMEDIATE failed: {e}")))?;
        let now = now_iso_utc();

        // 0. Replace-mode deletions in strict FK-safe order (children before parents)
        for id in &plan.del_pf_rules {
            tx.execute("DELETE FROM port_forward_rules WHERE id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        for id in &plan.del_host_chains {
            tx.execute("DELETE FROM host_chains WHERE id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        // Also clear host_chain_hops and ops_knowledge referencing hosts about to be deleted
        for id in &plan.del_hosts {
            tx.execute(
                "DELETE FROM ops_knowledge WHERE scope_type = 'host' AND scope_id = ?1",
                params![id],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            tx.execute(
                "DELETE FROM host_chain_hops WHERE host_id = ?1",
                params![id],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            tx.execute("DELETE FROM hosts WHERE id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        for id in &plan.del_groups {
            tx.execute(
                "DELETE FROM ops_knowledge WHERE scope_type = 'group' AND scope_id = ?1",
                params![id],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            tx.execute("DELETE FROM groups WHERE id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        for id in &plan.del_identities {
            tx.execute("DELETE FROM identities WHERE id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        for id in &plan.del_certs {
            tx.execute("DELETE FROM ssh_certificates WHERE id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        for id in &plan.del_ssh_keys {
            tx.execute("DELETE FROM ssh_keys WHERE id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        for id in &plan.del_hw_keys {
            tx.execute("DELETE FROM hardware_keys WHERE id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        for id in &plan.del_snippets {
            tx.execute("DELETE FROM snippets WHERE id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        for id in &plan.del_known_hosts {
            tx.execute("DELETE FROM known_hosts WHERE id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        for id in &plan.del_themes {
            tx.execute(
                "DELETE FROM themes WHERE id = ?1 AND is_builtin = 0",
                params![id],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        for id in &plan.del_mcp_servers {
            tx.execute("DELETE FROM mcp_servers WHERE id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        for id in &plan.del_workspaces {
            tx.execute(
                "DELETE FROM workspaces WHERE id = ?1 AND id != 'default'",
                params![id],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        for id in &plan.del_tags {
            tx.execute("DELETE FROM tags WHERE id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        // Helper closure for tag name -> tag_id resolution inside transaction
        let ensure_tag = |tx: &rusqlite::Transaction<'_>, name: &str| -> FlipResult<String> {
            if let Ok(existing_id) =
                tx.query_row("SELECT id FROM tags WHERE name = ?1", params![name], |r| {
                    r.get::<_, String>(0)
                })
            {
                return Ok(existing_id);
            }
            let tid = new_uuid_v7();
            tx.execute(
                "INSERT INTO tags (id, name, color) VALUES (?1, ?2, NULL)",
                params![tid, name],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            Ok(tid)
        };

        // 1. Tags
        for pt in &plan.tags {
            match pt.action {
                PlanAction::Insert => {
                    tx.execute(
                        "INSERT INTO tags (id, name, color) VALUES (?1, ?2, ?3)",
                        params![pt.target_id, pt.item.name, pt.item.color],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
                PlanAction::Update => {
                    tx.execute(
                        "UPDATE tags SET color = ?1 WHERE id = ?2",
                        params![pt.item.color, pt.target_id],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
                PlanAction::KeepLocal | PlanAction::MergeStrictestGovernance => {}
            }
        }

        // 2. Custom themes
        for pth in &plan.themes {
            if matches!(pth.action, PlanAction::Insert | PlanAction::Update) {
                let cjson = serde_json::to_string(&pth.item.colors)
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                tx.execute(
                    "INSERT INTO themes (id, name, colors_json, is_builtin) VALUES (?1, ?2, ?3, 0)
                     ON CONFLICT(id) DO UPDATE SET name = excluded.name, colors_json = excluded.colors_json WHERE is_builtin = 0",
                    params![pth.target_id, pth.item.name, cjson],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            }
        }

        // 3. SSH Keys (with re-encrypted embedded PEM & passphrase bound to new target_id AAD!)
        for pk in &plan.ssh_keys {
            if pk.action == PlanAction::KeepLocal {
                continue;
            }
            let mode_str = match pk.item.storage_mode {
                KeyStorageMode::Embedded => "embedded",
                KeyStorageMode::FileRef => "file_ref",
            };
            let priv_enc: Option<Vec<u8>> = if pk.item.storage_mode == KeyStorageMode::Embedded
                && let Some(ref sec) = plan.parsed.secrets
                && let Some(pem) = sec.ssh_key_private_pems.get(&pk.old_id)
            {
                let d = dek
                    .as_ref()
                    .ok_or_else(|| FlipError::VaultLocked("vault locked".into()))?;
                Some(encrypt_db_field(
                    d,
                    "ssh_keys",
                    &pk.target_id,
                    "private_key_enc",
                    pem.as_bytes(),
                )?)
            } else {
                None
            };
            let pass_enc: Option<Vec<u8>> = if let Some(ref sec) = plan.parsed.secrets
                && let Some(pp) = sec.ssh_key_passphrases.get(&pk.old_id)
            {
                let d = dek
                    .as_ref()
                    .ok_or_else(|| FlipError::VaultLocked("vault locked".into()))?;
                Some(encrypt_db_field(
                    d,
                    "ssh_keys",
                    &pk.target_id,
                    "passphrase_enc",
                    pp.as_bytes(),
                )?)
            } else {
                None
            };

            match pk.action {
                PlanAction::Insert => {
                    tx.execute(
                        "INSERT INTO ssh_keys (id, label, key_type, storage_mode, public_key, private_key_enc, private_key_path, passphrase_enc, is_encrypted, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                        params![
                            pk.target_id,
                            pk.item.label,
                            pk.item.key_type,
                            mode_str,
                            pk.item.public_key,
                            priv_enc,
                            pk.item.private_key_path,
                            pass_enc,
                            if pk.item.is_encrypted { 1i64 } else { 0i64 },
                            pk.item.created_at,
                            now,
                        ],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
                PlanAction::Update => {
                    tx.execute(
                        "UPDATE ssh_keys SET label = ?1, key_type = ?2, storage_mode = ?3, public_key = ?4,
                           private_key_enc = COALESCE(?5, private_key_enc),
                           private_key_path = ?6,
                           passphrase_enc = COALESCE(?7, passphrase_enc),
                           is_encrypted = ?8, updated_at = ?9
                         WHERE id = ?10",
                        params![
                            pk.item.label,
                            pk.item.key_type,
                            mode_str,
                            pk.item.public_key,
                            priv_enc,
                            pk.item.private_key_path,
                            pass_enc,
                            if pk.item.is_encrypted { 1i64 } else { 0i64 },
                            now,
                            pk.target_id,
                        ],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
                PlanAction::KeepLocal | PlanAction::MergeStrictestGovernance => {}
            }
        }

        // 4. Hardware Keys
        for phw in &plan.hardware_keys {
            if phw.action == PlanAction::KeepLocal {
                continue;
            }
            tx.execute(
                "INSERT INTO hardware_keys (id, label, public_key, storage, credential_id, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET label = excluded.label, public_key = excluded.public_key, storage = excluded.storage, credential_id = excluded.credential_id, updated_at = excluded.updated_at",
                params![
                    phw.target_id,
                    phw.item.label,
                    phw.item.public_key,
                    phw.item.storage,
                    phw.item.credential_id,
                    phw.item.created_at,
                    now,
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        // 5. SSH Certificates
        for pc in &plan.ssh_certificates {
            if pc.action == PlanAction::KeepLocal {
                continue;
            }
            tx.execute(
                "INSERT INTO ssh_certificates (id, ssh_key_id, certificate, label, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET label = excluded.label, certificate = excluded.certificate, updated_at = excluded.updated_at",
                params![
                    pc.target_id,
                    pc.item.ssh_key_id,
                    pc.item.certificate,
                    pc.item.label,
                    pc.item.created_at,
                    now,
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        // 6. Identities (with re-encrypted password bound to target_id AAD)
        for pi in &plan.identities {
            if pi.action == PlanAction::KeepLocal {
                continue;
            }
            let pw_enc: Option<Vec<u8>> = if let Some(ref sec) = plan.parsed.secrets
                && let Some(pw) = sec.identity_passwords.get(&pi.old_id)
            {
                let d = dek
                    .as_ref()
                    .ok_or_else(|| FlipError::VaultLocked("vault locked".into()))?;
                Some(encrypt_db_field(
                    d,
                    "identities",
                    &pi.target_id,
                    "password_enc",
                    pw.as_bytes(),
                )?)
            } else {
                None
            };
            match pi.action {
                PlanAction::Insert => {
                    tx.execute(
                        "INSERT INTO identities (id, label, username, password_enc, ssh_key_id, hardware_key_id, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        params![
                            pi.target_id,
                            pi.item.label,
                            pi.item.username,
                            pw_enc,
                            pi.item.ssh_key_id,
                            pi.item.hardware_key_id,
                            pi.item.created_at,
                            now,
                        ],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
                PlanAction::Update => {
                    tx.execute(
                        "UPDATE identities SET label = ?1, username = ?2,
                           password_enc = COALESCE(?3, password_enc),
                           ssh_key_id = ?4, hardware_key_id = ?5, updated_at = ?6
                         WHERE id = ?7",
                        params![
                            pi.item.label,
                            pi.item.username,
                            pw_enc,
                            pi.item.ssh_key_id,
                            pi.item.hardware_key_id,
                            now,
                            pi.target_id,
                        ],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
                PlanAction::KeepLocal | PlanAction::MergeStrictestGovernance => {}
            }
        }

        // 7. Snippets + snippet_tags
        for ps in &plan.snippets {
            if ps.action == PlanAction::KeepLocal {
                continue;
            }
            tx.execute(
                "INSERT INTO snippets (id, label, script, folder, confirm_before_run, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET
                   label = excluded.label,
                   script = excluded.script,
                   folder = excluded.folder,
                   confirm_before_run = excluded.confirm_before_run,
                   updated_at = excluded.updated_at",
                params![
                    ps.target_id,
                    ps.item.label,
                    ps.item.script,
                    ps.item.folder,
                    if ps.item.confirm_before_run { 1i64 } else { 0i64 },
                    ps.item.created_at,
                    now
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            tx.execute(
                "DELETE FROM snippet_tags WHERE snippet_id = ?1",
                params![ps.target_id],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            for tname in &ps.item.tags {
                let tid = ensure_tag(&tx, tname)?;
                tx.execute(
                    "INSERT OR IGNORE INTO snippet_tags (snippet_id, tag_id) VALUES (?1, ?2)",
                    params![ps.target_id, tid],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            }
        }

        // 8. Groups (topological parent-first order + password_enc & proxy_password_enc re-encryption)
        for pg in &plan.groups {
            if pg.action == PlanAction::KeepLocal {
                continue;
            }
            let cfg_json = serde_json::to_string(&pg.item.ssh_config)
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            let login_pw_enc: Option<Vec<u8>> = if let Some(ref sec) = plan.parsed.secrets
                && let Some(pw) = sec.group_passwords.get(&pg.old_id)
            {
                let d = dek
                    .as_ref()
                    .ok_or_else(|| FlipError::VaultLocked("vault locked".into()))?;
                Some(encrypt_db_field(
                    d,
                    "groups",
                    &pg.target_id,
                    "password_enc",
                    pw.as_bytes(),
                )?)
            } else {
                None
            };
            let proxy_enc: Option<Vec<u8>> = if let Some(ref sec) = plan.parsed.secrets
                && let Some(pw) = sec.group_proxy_passwords.get(&pg.old_id)
            {
                let d = dek
                    .as_ref()
                    .ok_or_else(|| FlipError::VaultLocked("vault locked".into()))?;
                Some(encrypt_db_field(
                    d,
                    "groups",
                    &pg.target_id,
                    "proxy_password_enc",
                    pw.as_bytes(),
                )?)
            } else {
                None
            };
            let env_str = pg.item.environment.map(|e| e.as_str());
            let prot_str = pg.item.protection_mode.map(|p| p.as_str());
            match pg.action {
                PlanAction::Insert => {
                    tx.execute(
                        "INSERT INTO groups (id, label, parent_group_id, environment, protection_mode, ssh_config_json, password_enc, proxy_password_enc, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                        params![
                            pg.target_id,
                            pg.item.label,
                            pg.item.parent_group_id,
                            env_str,
                            prot_str,
                            cfg_json,
                            login_pw_enc,
                            proxy_enc,
                            pg.item.created_at,
                            now,
                        ],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
                PlanAction::Update => {
                    tx.execute(
                        "UPDATE groups SET label = ?1, parent_group_id = ?2,
                           environment = COALESCE(?3, environment),
                           protection_mode = COALESCE(?4, protection_mode),
                           ssh_config_json = ?5,
                           password_enc = COALESCE(?6, password_enc),
                           proxy_password_enc = COALESCE(?7, proxy_password_enc), updated_at = ?8
                         WHERE id = ?9",
                        params![
                            pg.item.label,
                            pg.item.parent_group_id,
                            env_str,
                            prot_str,
                            cfg_json,
                            login_pw_enc,
                            proxy_enc,
                            now,
                            pg.target_id,
                        ],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
                PlanAction::MergeStrictestGovernance => {
                    tx.execute(
                        "UPDATE groups SET
                           environment = COALESCE(?1, environment),
                           protection_mode = COALESCE(?2, protection_mode),
                           updated_at = ?3
                         WHERE id = ?4",
                        params![env_str, prot_str, now, pg.target_id],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
                PlanAction::KeepLocal => {}
            }
        }

        // 9. Hosts + host_tags + password_enc & proxy_password_enc re-encryption
        for ph in &plan.hosts {
            if ph.action == PlanAction::KeepLocal {
                continue;
            }
            let cfg_json = serde_json::to_string(&ph.item.ssh_config)
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            let login_pw_enc: Option<Vec<u8>> = if let Some(ref sec) = plan.parsed.secrets
                && let Some(pw) = sec.host_passwords.get(&ph.old_id)
            {
                let d = dek
                    .as_ref()
                    .ok_or_else(|| FlipError::VaultLocked("vault locked".into()))?;
                Some(encrypt_db_field(
                    d,
                    "hosts",
                    &ph.target_id,
                    "password_enc",
                    pw.as_bytes(),
                )?)
            } else {
                None
            };
            let proxy_enc: Option<Vec<u8>> = if let Some(ref sec) = plan.parsed.secrets
                && let Some(pw) = sec.host_proxy_passwords.get(&ph.old_id)
            {
                let d = dek
                    .as_ref()
                    .ok_or_else(|| FlipError::VaultLocked("vault locked".into()))?;
                Some(encrypt_db_field(
                    d,
                    "hosts",
                    &ph.target_id,
                    "proxy_password_enc",
                    pw.as_bytes(),
                )?)
            } else {
                None
            };
            let env_str = ph.item.environment.map(|e| e.as_str());
            let prot_str = ph.item.protection_mode.map(|p| p.as_str());
            let is_fav: i64 = if ph.item.is_favorite { 1 } else { 0 };
            match ph.action {
                PlanAction::Insert => {
                    tx.execute(
                        "INSERT INTO hosts (id, label, address, port, group_id, environment, protection_mode, ip_version, os_name, ssh_config_json, password_enc, proxy_password_enc, created_at, updated_at, last_used_at, is_favorite, notes, owner, purpose)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                        params![
                            ph.target_id,
                            ph.item.label,
                            ph.item.address,
                            ph.item.port as i64,
                            ph.item.group_id,
                            env_str,
                            prot_str,
                            ph.item.ip_version,
                            ph.item.os_name,
                            cfg_json,
                            login_pw_enc,
                            proxy_enc,
                            ph.item.created_at,
                            now,
                            ph.item.last_used_at,
                            is_fav,
                            ph.item.notes,
                            ph.item.owner,
                            ph.item.purpose,
                        ],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
                PlanAction::Update => {
                    tx.execute(
                        "UPDATE hosts SET label = ?1, address = ?2, port = ?3, group_id = ?4,
                           environment = COALESCE(?5, environment),
                           protection_mode = COALESCE(?6, protection_mode),
                           ip_version = ?7, os_name = ?8, ssh_config_json = ?9,
                           password_enc = COALESCE(?10, password_enc),
                           proxy_password_enc = COALESCE(?11, proxy_password_enc), updated_at = ?12,
                           is_favorite = MAX(is_favorite, ?13),
                           notes = COALESCE(?14, notes),
                           owner = COALESCE(?15, owner),
                           purpose = COALESCE(?16, purpose)
                         WHERE id = ?17",
                        params![
                            ph.item.label,
                            ph.item.address,
                            ph.item.port as i64,
                            ph.item.group_id,
                            env_str,
                            prot_str,
                            ph.item.ip_version,
                            ph.item.os_name,
                            cfg_json,
                            login_pw_enc,
                            proxy_enc,
                            now,
                            is_fav,
                            ph.item.notes,
                            ph.item.owner,
                            ph.item.purpose,
                            ph.target_id,
                        ],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
                PlanAction::MergeStrictestGovernance => {
                    tx.execute(
                        "UPDATE hosts SET
                           environment = COALESCE(?1, environment),
                           protection_mode = COALESCE(?2, protection_mode),
                           is_favorite = MAX(is_favorite, ?3),
                           notes = COALESCE(?4, notes),
                           owner = COALESCE(?5, owner),
                           purpose = COALESCE(?6, purpose),
                           updated_at = ?7
                         WHERE id = ?8",
                        params![
                            env_str,
                            prot_str,
                            is_fav,
                            ph.item.notes,
                            ph.item.owner,
                            ph.item.purpose,
                            now,
                            ph.target_id,
                        ],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
                PlanAction::KeepLocal => {}
            }
            if ph.action != PlanAction::MergeStrictestGovernance {
                tx.execute(
                    "DELETE FROM host_tags WHERE host_id = ?1",
                    params![ph.target_id],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
                for tname in &ph.item.tags {
                    let tid = ensure_tag(&tx, tname)?;
                    tx.execute(
                        "INSERT OR IGNORE INTO host_tags (host_id, tag_id) VALUES (?1, ?2)",
                        params![ph.target_id, tid],
                    )
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                }
            }
        }

        // 10. Host Chains + host_chain_hops (after hosts exist for FK ON DELETE RESTRICT!)
        for pch in &plan.host_chains {
            if pch.action == PlanAction::KeepLocal {
                continue;
            }
            tx.execute(
                "INSERT INTO host_chains (id, label, created_at, updated_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET label = excluded.label, updated_at = excluded.updated_at",
                params![pch.target_id, pch.item.label, pch.item.created_at, now],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            tx.execute(
                "DELETE FROM host_chain_hops WHERE chain_id = ?1",
                params![pch.target_id],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            for (seq, hop_hid) in pch.item.hop_host_ids.iter().enumerate() {
                tx.execute(
                    "INSERT INTO host_chain_hops (chain_id, seq, host_id) VALUES (?1, ?2, ?3)",
                    params![pch.target_id, seq as i64, hop_hid],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            }
        }

        // 11. Port Forward Rules
        for ppf in &plan.port_forward_rules {
            if ppf.action == PlanAction::KeepLocal {
                continue;
            }
            tx.execute(
                "INSERT INTO port_forward_rules (id, host_id, type, bind_address, local_port, target_host, target_port, enabled, auto_start)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(id) DO UPDATE SET type = excluded.type, bind_address = excluded.bind_address,
                   local_port = excluded.local_port, target_host = excluded.target_host,
                   target_port = excluded.target_port, enabled = excluded.enabled, auto_start = excluded.auto_start",
                params![
                    ppf.target_id,
                    ppf.item.host_id,
                    ppf.item.rule_type,
                    ppf.item.bind_address,
                    ppf.item.local_port as i64,
                    ppf.item.target_host,
                    ppf.item.target_port.map(|p| p as i64),
                    if ppf.item.enabled { 1i64 } else { 0i64 },
                    if ppf.item.auto_start { 1i64 } else { 0i64 },
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        // 12. Known Hosts (ALWAYS source='import'!)
        for pkh in &plan.known_hosts {
            if pkh.action != PlanAction::Insert {
                continue;
            }
            tx.execute(
                "INSERT INTO known_hosts (id, hostnames, marker, key_type, public_key, added_at, source)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'import')",
                params![
                    pkh.target_id,
                    pkh.item.hostnames,
                    pkh.item.marker,
                    pkh.item.key_type,
                    pkh.item.public_key,
                    pkh.item.added_at,
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        // 13. MCP Servers
        for pm in &plan.mcp_servers {
            if pm.action == PlanAction::KeepLocal {
                continue;
            }
            tx.execute(
                "INSERT INTO mcp_servers (id, name, transport, command, args_json, env_refs_json, url, auth_ref, enabled, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(id) DO UPDATE SET transport = excluded.transport, command = excluded.command,
                   args_json = excluded.args_json, env_refs_json = excluded.env_refs_json, url = excluded.url,
                   auth_ref = excluded.auth_ref, enabled = excluded.enabled, updated_at = excluded.updated_at",
                params![
                    pm.target_id,
                    pm.item.name,
                    pm.item.transport,
                    pm.item.command,
                    pm.item.args_json,
                    pm.item.env_refs_json,
                    pm.item.url,
                    pm.item.auth_ref,
                    if pm.item.enabled { 1i64 } else { 0i64 },
                    pm.item.created_at,
                    now,
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        // 14. Workspaces
        for pw in &plan.workspaces {
            if pw.action == PlanAction::KeepLocal {
                continue;
            }
            tx.execute(
                "INSERT INTO workspaces (id, name, layout_json, updated_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET name = excluded.name, layout_json = excluded.layout_json, updated_at = excluded.updated_at",
                params![pw.target_id, pw.item.name, pw.item.layout_json, now],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        // 14b. Structured Host/Group Ops Knowledge (v0.5 M3 / P2-6):
        // Remap `scope_id` using UUIDv7 target mappings from imported groups & hosts, and enforce
        // secret scan + 32 KiB / 50-item limits before persisting!
        if !plan.parsed.data.ops_knowledge.is_empty() {
            let group_id_map: HashMap<&str, &str> = plan
                .groups
                .iter()
                .map(|pg| (pg.old_id.as_str(), pg.target_id.as_str()))
                .collect();
            let host_id_map: HashMap<&str, &str> = plan
                .hosts
                .iter()
                .map(|ph| (ph.old_id.as_str(), ph.target_id.as_str()))
                .collect();

            for rec in &plan.parsed.data.ops_knowledge {
                let mapped_scope_id = match rec.scope_type {
                    OpsKnowledgeScopeType::Group => {
                        group_id_map.get(rec.scope_id.as_str()).copied()
                    }
                    OpsKnowledgeScopeType::Host => host_id_map.get(rec.scope_id.as_str()).copied(),
                };
                let Some(target_scope_id) = mapped_scope_id else {
                    continue;
                };
                let input = OpsKnowledgeInput {
                    scope_type: rec.scope_type,
                    scope_id: target_scope_id.to_string(),
                    role_summary: rec.role_summary.clone(),
                    services: rec.services.clone(),
                    log_paths: rec.log_paths.clone(),
                    runbooks: rec.runbooks.clone(),
                    guardrails_text: rec.guardrails_text.clone(),
                };
                let validated = validate_and_normalize_ops_knowledge(&input)?;
                let services_json = serde_json::to_string(&validated.services)
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                let log_paths_json = serde_json::to_string(&validated.log_paths)
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                let runbooks_json = serde_json::to_string(&validated.runbooks)
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                let row_id = new_uuid_v7();
                let sql = if strategy == ImportStrategy::Skip {
                    "INSERT OR IGNORE INTO ops_knowledge (
                        id, scope_type, scope_id, role_summary, services_json,
                        log_paths_json, runbooks_json, guardrails_text, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
                } else {
                    "INSERT INTO ops_knowledge (
                        id, scope_type, scope_id, role_summary, services_json,
                        log_paths_json, runbooks_json, guardrails_text, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(scope_type, scope_id) DO UPDATE SET
                        role_summary = excluded.role_summary,
                        services_json = excluded.services_json,
                        log_paths_json = excluded.log_paths_json,
                        runbooks_json = excluded.runbooks_json,
                        guardrails_text = excluded.guardrails_text,
                        updated_at = excluded.updated_at"
                };
                tx.execute(
                    sql,
                    params![
                        row_id,
                        validated.scope_type.as_str(),
                        validated.scope_id,
                        validated.role_summary,
                        services_json,
                        log_paths_json,
                        runbooks_json,
                        validated.guardrails_text,
                        now,
                    ],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            }
        }

        // 15. Settings
        if let Some(ref next_settings) = plan.apply_settings {
            let raw = serde_json::to_string(next_settings)
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            tx.execute(
                "INSERT INTO settings (key, value_json) VALUES ('app', ?1)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
                params![raw],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        // 16. Named secrets (re-encrypted under destination DEK; never overwrite internal __flip_* keys)
        for (name, val, act) in &plan.named_secrets {
            if *act == PlanAction::KeepLocal || name.starts_with("__flip_") {
                continue;
            }
            let d = dek
                .as_ref()
                .ok_or_else(|| FlipError::VaultLocked("vault locked".into()))?;
            let ct = encrypt_db_field(d, "secrets", name, "value_enc", val.as_bytes())?;
            tx.execute(
                "INSERT INTO secrets (name, value_enc, created_at, updated_at) VALUES (?1, ?2, ?3, ?3)
                 ON CONFLICT(name) DO UPDATE SET value_enc = excluded.value_enc, updated_at = excluded.updated_at",
                params![name, ct, now],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        // 17. Command History + FTS5
        for h in &plan.history_inserts {
            tx.execute(
                "INSERT INTO command_history (id, command, host_id, cwd, exit_code, duration_ms, started_at, source, session_id, shell, environment)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    h.id,
                    h.command,
                    h.host_id,
                    h.cwd,
                    h.exit_code,
                    h.duration_ms,
                    h.started_at,
                    h.source,
                    h.session_id,
                    h.shell,
                    h.environment,
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            let rowid = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO command_history_fts(rowid, command) VALUES (?1, ?2)",
                params![rowid, h.command],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        // 18. Session Logs (re-wrap encrypted per-session keys under destination DEK + new log_id AAD!)
        for pl in &plan.session_logs {
            let new_file_name = format!("{}.flipcast", pl.target_id);
            let key_enc: Option<Vec<u8>> = if pl.item.encrypted {
                let d = dek
                    .as_ref()
                    .ok_or_else(|| FlipError::VaultLocked("vault locked".into()))?;
                let hex = plan
                    .parsed
                    .secrets
                    .as_ref()
                    .and_then(|s| s.session_log_keys_hex.get(&pl.old_id))
                    .ok_or_else(|| {
                        FlipError::Crypto(format!(
                            "missing decrypted session key for encrypted log '{}'",
                            pl.old_id
                        ))
                    })?;
                let raw_sk = Zeroizing::new(
                    HEXLOWER
                        .decode(hex.as_bytes())
                        .map_err(|_| FlipError::Crypto("invalid session log key hex".into()))?,
                );
                if raw_sk.len() != 32 {
                    return Err(FlipError::Crypto("invalid session log key length".into()));
                }
                Some(encrypt_db_field(
                    d,
                    "session_logs",
                    &pl.target_id,
                    "key_enc",
                    &raw_sk,
                )?)
            } else {
                None
            };
            tx.execute(
                "INSERT INTO session_logs (id, connection_id, host_label, file_name, size, encrypted, key_enc, checksum, command_count, status, started_at, ended_at, host_id, environment)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    pl.target_id,
                    pl.item.connection_id,
                    pl.item.host_label,
                    new_file_name,
                    pl.item.size as i64,
                    if pl.item.encrypted { 1i64 } else { 0i64 },
                    key_enc,
                    pl.item.checksum,
                    pl.item.command_count as i64,
                    pl.item.status,
                    pl.item.started_at,
                    pl.item.ended_at,
                    pl.item.host_id,
                    pl.item.environment,
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        for t in &plan.upsert_tombstones {
            record_tombstone_conn(
                &tx,
                &t.entity_type,
                &t.entity_id,
                &t.natural_key,
                &t.deleted_at,
            )?;
        }
        for (etype, eid, nkey) in &plan.clear_tombstones {
            clear_tombstone_conn(&tx, etype, eid, nkey)?;
        }

        tx.commit()
            .map_err(|e| FlipError::Storage(format!("import transaction commit failed: {e}")))?;
        Ok(())
    })();

    if let Err(err) = result {
        for p in staged_files {
            let _ = fs::remove_file(p);
        }
        return Err(err);
    }

    Ok(ImportExecutionResult {
        preview: plan.report,
        applied: true,
    })
}
