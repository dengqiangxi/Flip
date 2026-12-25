use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use data_encoding::BASE64;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use ssh_key::known_hosts::{Entry, HostPatterns, KnownHosts, Marker};
use ssh_key::{HashAlg, PublicKey};

use crate::error::{FlipError, FlipResult};
use crate::paths::set_mode_0600;
use crate::store::Store;
use crate::store::entities::{KnownHostRecord, compute_pubkey_fingerprint};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayeredHostKeyDecision {
    Match {
        source: String,
        overrides_system: bool,
    },
    CertAuthorityMatch {
        source: String,
    },
    NotFound {
        imported_candidate_match: bool,
    },
    Changed {
        old_fingerprint: String,
        source: String,
    },
    Revoked {
        source: String,
    },
}

pub fn format_host_port(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    }
}

pub fn default_system_known_hosts_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".ssh").join("known_hosts"))
}

pub fn hash_hostname_openssh(host: &str, port: u16, salt: &[u8; 20]) -> String {
    let target = format_host_port(host, port);
    let mut mac = Hmac::<Sha1>::new_from_slice(salt).unwrap();
    mac.update(target.as_bytes());
    let digest = mac.finalize().into_bytes();
    format!("|1|{}|{}", BASE64.encode(salt), BASE64.encode(&digest))
}

fn match_wildcard(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut m) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            m = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            m += 1;
            ti = m;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn hostnames_match_target(hostnames_field: &str, target: &str) -> bool {
    if hostnames_field.starts_with("|1|") {
        // Parse `|1|<base64_salt>|<base64_hash>`
        let parts: Vec<&str> = hostnames_field.split('|').collect();
        if parts.len() == 4
            && parts[1] == "1"
            && let (Ok(salt), Ok(hash)) = (
                BASE64.decode(parts[2].as_bytes()),
                BASE64.decode(parts[3].as_bytes()),
            )
            && let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(&salt)
        {
            mac.update(target.as_bytes());
            return mac.verify_slice(&hash).is_ok();
        }
        return false;
    }

    let mut matched = false;
    for raw in hostnames_field.split(',') {
        let pat = raw.trim();
        if pat.is_empty() {
            continue;
        }
        if let Some(neg) = pat.strip_prefix('!') {
            if match_wildcard(neg, target) {
                return false;
            }
        } else if match_wildcard(pat, target) {
            matched = true;
        }
    }
    matched
}

fn entry_matches_host(entry: &Entry, logical_host_port: &str) -> bool {
    match entry.host_patterns() {
        HostPatterns::Patterns(patterns) => {
            let mut matched = false;
            for pat in patterns {
                if let Some(neg) = pat.strip_prefix('!') {
                    if match_wildcard(neg, logical_host_port) {
                        return false;
                    }
                } else if match_wildcard(pat, logical_host_port) {
                    matched = true;
                }
            }
            matched
        }
        HostPatterns::HashedName { salt, hash } => {
            if let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(salt) {
                mac.update(logical_host_port.as_bytes());
                mac.verify_slice(hash).is_ok()
            } else {
                false
            }
        }
    }
}

struct ParsedSystemEntry {
    entry: Entry,
    hostnames_raw: String,
    marker_raw: String,
}

fn load_system_entries(path: Option<&Path>) -> FlipResult<Vec<ParsedSystemEntry>> {
    let Some(p) = path else {
        return Ok(Vec::new());
    };
    if !p.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(p).map_err(|e| {
        FlipError::HostKeyQueryError(format!(
            "failed to read system known_hosts at {}: {e}",
            p.display()
        ))
    })?;

    let mut parsed = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match KnownHosts::new(trimmed).next() {
            Some(Ok(entry)) => {
                let mut tokens = trimmed.split_whitespace();
                let first = tokens.next().unwrap_or("");
                let (marker_raw, hostnames_raw) = if first.starts_with('@') {
                    (first.to_string(), tokens.next().unwrap_or("").to_string())
                } else {
                    (String::new(), first.to_string())
                };
                parsed.push(ParsedSystemEntry {
                    entry,
                    hostnames_raw,
                    marker_raw,
                });
            }
            Some(Err(e)) => {
                tracing::warn!(
                    path = %p.display(),
                    line = idx + 1,
                    error = %e,
                    "skipping malformed known_hosts line"
                );
            }
            None => {}
        }
    }
    Ok(parsed)
}

#[derive(Debug)]
enum SingleLayerResult {
    Revoked,
    CertAuthorityMatch,
    Match,
    Changed(String),
    NotFound,
}

fn eval_db_records(
    records: &[&KnownHostRecord],
    target: &str,
    presented: &PublicKey,
) -> SingleLayerResult {
    for rec in records {
        if rec.marker == "@revoked"
            && hostnames_match_target(&rec.hostnames, target)
            && let Ok(pk) = rec.public_key.parse::<PublicKey>()
            && pk.key_data() == presented.key_data()
        {
            return SingleLayerResult::Revoked;
        }
    }

    let mut mismatch: Option<String> = None;
    for rec in records {
        if !hostnames_match_target(&rec.hostnames, target) {
            continue;
        }
        let Ok(pk) = rec.public_key.parse::<PublicKey>() else {
            continue;
        };
        match rec.marker.as_str() {
            "@revoked" => {}
            "@cert-authority" => {
                if pk.key_data() == presented.key_data() {
                    return SingleLayerResult::CertAuthorityMatch;
                }
            }
            _ => {
                if pk.key_data() == presented.key_data() {
                    return SingleLayerResult::Match;
                }
                if pk.algorithm() == presented.algorithm() {
                    mismatch = Some(pk.fingerprint(HashAlg::Sha256).to_string());
                }
            }
        }
    }
    match mismatch {
        Some(fp) => SingleLayerResult::Changed(fp),
        None => SingleLayerResult::NotFound,
    }
}

fn eval_system_entries(
    entries: &[ParsedSystemEntry],
    target: &str,
    presented: &PublicKey,
) -> SingleLayerResult {
    for pe in entries {
        if matches!(pe.entry.marker(), Some(Marker::Revoked))
            && entry_matches_host(&pe.entry, target)
            && pe.entry.public_key().key_data() == presented.key_data()
        {
            return SingleLayerResult::Revoked;
        }
    }
    let mut mismatch: Option<String> = None;
    for pe in entries {
        if !entry_matches_host(&pe.entry, target) {
            continue;
        }
        match pe.entry.marker() {
            Some(Marker::Revoked) => {}
            Some(Marker::CertAuthority) => {
                if pe.entry.public_key().key_data() == presented.key_data() {
                    return SingleLayerResult::CertAuthorityMatch;
                }
            }
            None => {
                if pe.entry.public_key().key_data() == presented.key_data() {
                    return SingleLayerResult::Match;
                }
                if pe.entry.public_key().algorithm() == presented.algorithm() {
                    mismatch = Some(
                        pe.entry
                            .public_key()
                            .fingerprint(HashAlg::Sha256)
                            .to_string(),
                    );
                }
            }
        }
    }
    match mismatch {
        Some(fp) => SingleLayerResult::Changed(fp),
        None => SingleLayerResult::NotFound,
    }
}

/// Layered OpenSSH-compliant host key verification (§6.3 v1.6):
/// Precedence: `@revoked` (any source, hard reject) > `app` (overrides `system` silently with conflict flag)
/// > `system` (read-only `~/.ssh/known_hosts`) > `import` (candidate only, never auto-trusted).
/// > Always compares `PublicKey::key_data()` and always uses logical target `(host, port)`.
pub fn verify_host_key_layered(
    store: &Store,
    system_path: Option<&Path>,
    logical_host: &str,
    logical_port: u16,
    presented: &PublicKey,
) -> FlipResult<LayeredHostKeyDecision> {
    let target = format_host_port(logical_host, logical_port);
    let db_records = store.list_app_known_hosts()?;
    let sys_entries = load_system_entries(system_path)?;

    let app_recs: Vec<&KnownHostRecord> = db_records.iter().filter(|r| r.source == "app").collect();
    let sys_db_recs: Vec<&KnownHostRecord> =
        db_records.iter().filter(|r| r.source == "system").collect();
    let import_recs: Vec<&KnownHostRecord> =
        db_records.iter().filter(|r| r.source == "import").collect();

    let app_res = eval_db_records(&app_recs, &target, presented);
    let sys_file_res = eval_system_entries(&sys_entries, &target, presented);
    let sys_db_res = eval_db_records(&sys_db_recs, &target, presented);
    let sys_res = match (&sys_file_res, &sys_db_res) {
        (SingleLayerResult::Revoked, _) | (_, SingleLayerResult::Revoked) => {
            SingleLayerResult::Revoked
        }
        (SingleLayerResult::Match, _) | (_, SingleLayerResult::Match) => SingleLayerResult::Match,
        (SingleLayerResult::CertAuthorityMatch, _) | (_, SingleLayerResult::CertAuthorityMatch) => {
            SingleLayerResult::CertAuthorityMatch
        }
        (SingleLayerResult::Changed(fp), _) => SingleLayerResult::Changed(fp.clone()),
        (_, SingleLayerResult::Changed(fp)) => SingleLayerResult::Changed(fp.clone()),
        _ => SingleLayerResult::NotFound,
    };
    let import_res = eval_db_records(&import_recs, &target, presented);

    // 1. `@revoked` in ANY source ALWAYS wins — hard reject!
    if matches!(app_res, SingleLayerResult::Revoked) {
        return Ok(LayeredHostKeyDecision::Revoked {
            source: "app".into(),
        });
    }
    if matches!(sys_res, SingleLayerResult::Revoked) {
        return Ok(LayeredHostKeyDecision::Revoked {
            source: "system".into(),
        });
    }
    if matches!(import_res, SingleLayerResult::Revoked) {
        return Ok(LayeredHostKeyDecision::Revoked {
            source: "import".into(),
        });
    }

    // 2. `app` layer (overrides `system` silently on match, flagging conflict when system differs)
    match app_res {
        SingleLayerResult::Match => {
            let overrides_system = matches!(sys_res, SingleLayerResult::Changed(_));
            return Ok(LayeredHostKeyDecision::Match {
                source: "app".into(),
                overrides_system,
            });
        }
        SingleLayerResult::CertAuthorityMatch => {
            return Ok(LayeredHostKeyDecision::CertAuthorityMatch {
                source: "app".into(),
            });
        }
        SingleLayerResult::Changed(old_fp) => {
            return Ok(LayeredHostKeyDecision::Changed {
                old_fingerprint: old_fp,
                source: "app".into(),
            });
        }
        SingleLayerResult::NotFound | SingleLayerResult::Revoked => {}
    }

    // 3. `system` layer (read-only `~/.ssh/known_hosts`)
    match sys_res {
        SingleLayerResult::Match => {
            return Ok(LayeredHostKeyDecision::Match {
                source: "system".into(),
                overrides_system: false,
            });
        }
        SingleLayerResult::CertAuthorityMatch => {
            return Ok(LayeredHostKeyDecision::CertAuthorityMatch {
                source: "system".into(),
            });
        }
        SingleLayerResult::Changed(old_fp) => {
            return Ok(LayeredHostKeyDecision::Changed {
                old_fingerprint: old_fp,
                source: "system".into(),
            });
        }
        SingleLayerResult::NotFound | SingleLayerResult::Revoked => {}
    }

    // 4. `import` layer is candidate-only (NEVER auto-trusted!)
    let imported_candidate_match = matches!(import_res, SingleLayerResult::Match);
    Ok(LayeredHostKeyDecision::NotFound {
        imported_candidate_match,
    })
}

/// List combined `app` + `import` + read-only `system` entries for the Known Hosts UI,
/// marking `app` entries that override a differing `system` entry.
pub fn list_combined_known_hosts(
    store: &Store,
    system_path: Option<&Path>,
) -> FlipResult<Vec<KnownHostRecord>> {
    let mut records = store.list_app_known_hosts()?;
    let sys_entries = load_system_entries(system_path).unwrap_or_default();

    for rec in &mut records {
        if rec.source == "app"
            && rec.marker.is_empty()
            && let Ok(pk) = rec.public_key.parse::<PublicKey>()
            && matches!(
                eval_system_entries(&sys_entries, &rec.hostnames, &pk),
                SingleLayerResult::Changed(_)
            )
        {
            rec.overrides_system = true;
        }
    }

    let existing_keys: HashSet<(String, String, String)> = records
        .iter()
        .map(|r| (r.hostnames.clone(), r.marker.clone(), r.public_key.clone()))
        .collect();

    for (idx, pe) in sys_entries.iter().enumerate() {
        let pub_str = pe.entry.public_key().to_openssh().unwrap_or_default();
        if existing_keys.contains(&(
            pe.hostnames_raw.clone(),
            pe.marker_raw.clone(),
            pub_str.clone(),
        )) {
            continue;
        }
        records.push(KnownHostRecord {
            id: format!("system-{idx}"),
            hostnames: pe.hostnames_raw.clone(),
            marker: pe.marker_raw.clone(),
            key_type: pe.entry.public_key().algorithm().as_str().to_string(),
            fingerprint: compute_pubkey_fingerprint(&pub_str),
            public_key: pub_str,
            added_at: String::new(),
            source: "system".into(),
            overrides_system: false,
        });
    }
    Ok(records)
}

/// Persist user-accepted host key to SQLite (`source=app`) and optionally atomically sync
/// to `~/.ssh/known_hosts` with backup when enabled in Settings (§6.2/§6.3).
pub fn persist_accepted_host_key(
    store: &Store,
    sync_system: bool,
    system_path: Option<&Path>,
    logical_host: &str,
    logical_port: u16,
    presented: &PublicKey,
    replace_existing: bool,
) -> FlipResult<KnownHostRecord> {
    let host_port = format_host_port(logical_host, logical_port);
    let key_type = presented.algorithm().as_str().to_string();
    let pub_openssh = presented
        .to_openssh()
        .map_err(|e| FlipError::HostKeyQueryError(format!("failed to serialize host key: {e}")))?;

    let saved = store.upsert_app_known_host(
        &host_port,
        "",
        &key_type,
        &pub_openssh,
        "app",
        replace_existing,
    )?;

    if sync_system && let Some(sys_path) = system_path {
        sync_entry_to_system_known_hosts(
            sys_path,
            &host_port,
            &key_type,
            &pub_openssh,
            replace_existing,
        )?;
    }

    Ok(saved)
}

fn sync_entry_to_system_known_hosts(
    path: &Path,
    host_port: &str,
    key_type: &str,
    pub_openssh: &str,
    replace_existing: bool,
) -> FlipResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let existing = if path.exists() {
        let content = fs::read_to_string(path)?;
        let bak_path = path.with_extension("flip.bak");
        let _ = fs::write(&bak_path, &content);
        let _ = set_mode_0600(&bak_path);
        content
    } else {
        String::new()
    };

    let mut lines: Vec<String> = Vec::new();
    for line in existing.lines() {
        if replace_existing {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                let mut parts = trimmed.split_whitespace();
                let h = parts.next().unwrap_or("");
                let kt = parts.next().unwrap_or("");
                if h == host_port && kt == key_type {
                    continue;
                }
            }
        }
        lines.push(line.to_string());
    }
    lines.push(format!("{host_port} {pub_openssh}"));
    let mut new_content = lines.join("\n");
    new_content.push('\n');

    let tmp_path = path.with_extension(format!("flip.tmp.{}", std::process::id()));
    fs::write(&tmp_path, new_content)?;
    set_mode_0600(&tmp_path)?;
    fs::rename(&tmp_path, path)?;
    set_mode_0600(path)?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownHostsImportEntryPreview {
    pub hostnames: String,
    pub marker: String,
    pub key_type: String,
    pub fingerprint: String,
    pub public_key: String,
    pub duplicate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownHostsImportPreview {
    pub source_path: String,
    pub total_entries: usize,
    pub new_entries: usize,
    pub duplicate_entries: usize,
    pub entries: Vec<KnownHostsImportEntryPreview>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownHostsImportResult {
    pub source_path: String,
    pub imported: usize,
    pub skipped: usize,
    pub source: String,
}

fn expand_tilde_path(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

/// Preview explicit batch import from `~/.ssh/known_hosts` or a custom OpenSSH known_hosts file (§6.19 V1).
pub fn preview_known_hosts_file_import(
    store: &Store,
    custom_path: Option<&str>,
) -> FlipResult<KnownHostsImportPreview> {
    let path = match custom_path.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => expand_tilde_path(p),
        None => default_system_known_hosts_path()
            .ok_or_else(|| FlipError::NotFound("cannot resolve ~/.ssh/known_hosts".into()))?,
    };
    if !path.exists() {
        return Err(FlipError::NotFound(format!(
            "known_hosts file not found: {}",
            path.display()
        )));
    }
    let parsed = load_system_entries(Some(&path))?;
    let existing = store.list_app_known_hosts()?;
    let existing_set: HashSet<(String, String, String)> = existing
        .into_iter()
        .map(|r| (r.hostnames, r.marker, r.public_key))
        .collect();

    let mut entries = Vec::with_capacity(parsed.len());
    let mut new_entries = 0usize;
    let mut duplicate_entries = 0usize;
    for pe in parsed {
        let pub_str = pe.entry.public_key().to_openssh().unwrap_or_default();
        if pub_str.is_empty() {
            continue;
        }
        let dup = existing_set.contains(&(
            pe.hostnames_raw.clone(),
            pe.marker_raw.clone(),
            pub_str.clone(),
        ));
        if dup {
            duplicate_entries += 1;
        } else {
            new_entries += 1;
        }
        entries.push(KnownHostsImportEntryPreview {
            hostnames: pe.hostnames_raw,
            marker: pe.marker_raw,
            key_type: pe.entry.public_key().algorithm().as_str().to_string(),
            fingerprint: compute_pubkey_fingerprint(&pub_str),
            public_key: pub_str,
            duplicate: dup,
        });
    }

    Ok(KnownHostsImportPreview {
        source_path: path.display().to_string(),
        total_entries: entries.len(),
        new_entries,
        duplicate_entries,
        entries,
    })
}

/// Apply explicit batch import from a known_hosts file into SQLite (`source='system'` for system file, `'import'` otherwise).
pub fn apply_known_hosts_file_import(
    store: &Store,
    custom_path: Option<&str>,
    as_system_source: bool,
) -> FlipResult<KnownHostsImportResult> {
    let preview = preview_known_hosts_file_import(store, custom_path)?;
    let source = if as_system_source { "system" } else { "import" };
    let mut imported = 0usize;
    let mut skipped = 0usize;
    for e in preview.entries {
        if e.duplicate {
            skipped += 1;
            continue;
        }
        store.upsert_app_known_host(
            &e.hostnames,
            &e.marker,
            &e.key_type,
            &e.public_key,
            source,
            false,
        )?;
        imported += 1;
    }
    Ok(KnownHostsImportResult {
        source_path: preview.source_path,
        imported,
        skipped,
        source: source.into(),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;
    use crate::store::entities::SshKeyGenerateInput;
    use crate::store::new_uuid_v7;

    #[test]
    fn layered_precedence_revoked_beats_app_and_app_overrides_system() {
        let dir = std::env::temp_dir().join(format!("flip-kh-test-{}", new_uuid_v7()));
        let paths = FlipPaths::from_data_dir(dir.clone());
        let store = Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap();

        let k1 = store
            .generate_ssh_key(&SshKeyGenerateInput {
                label: "k1".into(),
                key_type: "ed25519".into(),
                passphrase: None,
            })
            .unwrap();
        let k2 = store
            .generate_ssh_key(&SshKeyGenerateInput {
                label: "k2".into(),
                key_type: "ed25519".into(),
                passphrase: None,
            })
            .unwrap();
        let pk1: PublicKey = k1.public_key.parse().unwrap();
        let pk2: PublicKey = k2.public_key.parse().unwrap();

        // System known_hosts has hashed prod.internal:2222 -> pk1
        let sys_file = dir.join("sys_known_hosts");
        let hashed = hash_hostname_openssh("prod.internal", 2222, &[0x11u8; 20]);
        fs::write(&sys_file, format!("{hashed} {}\n", k1.public_key)).unwrap();

        // 1. System match
        assert_eq!(
            verify_host_key_layered(&store, Some(&sys_file), "prod.internal", 2222, &pk1).unwrap(),
            LayeredHostKeyDecision::Match {
                source: "system".into(),
                overrides_system: false
            }
        );

        // 2. System changed when pk2 presented
        assert!(matches!(
            verify_host_key_layered(&store, Some(&sys_file), "prod.internal", 2222, &pk2).unwrap(),
            LayeredHostKeyDecision::Changed { ref source, .. } if source == "system"
        ));

        // 3. Accepting pk2 in app overrides system silently & marks conflict
        persist_accepted_host_key(
            &store,
            false,
            Some(&sys_file),
            "prod.internal",
            2222,
            &pk2,
            true,
        )
        .unwrap();
        assert_eq!(
            verify_host_key_layered(&store, Some(&sys_file), "prod.internal", 2222, &pk2).unwrap(),
            LayeredHostKeyDecision::Match {
                source: "app".into(),
                overrides_system: true
            }
        );

        // 4. Adding `@revoked` in system hard-rejects pk2 even though app accepted it!
        fs::write(
            &sys_file,
            format!(
                "{hashed} {}\n@revoked [prod.internal]:2222 {}\n",
                k1.public_key, k2.public_key
            ),
        )
        .unwrap();
        assert_eq!(
            verify_host_key_layered(&store, Some(&sys_file), "prod.internal", 2222, &pk2).unwrap(),
            LayeredHostKeyDecision::Revoked {
                source: "system".into()
            }
        );

        // 5. `import` source is candidate-only (never auto-trusted)
        store
            .upsert_app_known_host(
                "imported.local",
                "",
                &k1.key_type,
                &k1.public_key,
                "import",
                false,
            )
            .unwrap();
        assert_eq!(
            verify_host_key_layered(&store, None, "imported.local", 22, &pk1).unwrap(),
            LayeredHostKeyDecision::NotFound {
                imported_candidate_match: true
            }
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
