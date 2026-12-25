use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use ssh2_config::{ForwardAgent, ForwardDestination, ForwardListen, ParseRule, SshConfig};

use crate::error::{FlipError, FlipResult};
use crate::store::entities::{
    HostInput, HostRecord, KeyStorageMode, PortForwardRuleRecord, SshConfigData, SshKeyImportInput,
};
use crate::store::{Store, new_uuid_v7};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportForwardCandidate {
    pub rule_type: String, // "local" | "remote"
    pub bind_address: String,
    pub bind_port: u16,
    pub target_host: String,
    pub target_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshImportDuplicateStrategy {
    #[default]
    Skip,
    Merge,
    Overwrite,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportDuplicateMatch {
    pub existing_host_id: String,
    pub existing_label: String,
    pub match_kind: String, // "label" | "endpoint"
    pub existing_address: String,
    pub existing_port: u16,
    pub existing_username: Option<String>,
    pub diff_fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportHostCandidate {
    pub alias: String,
    pub address: String,
    pub port: u16,
    pub username: Option<String>,
    pub identity_files: Vec<String>,
    pub identities_only: bool,
    pub agent_forwarding: bool,
    pub strict_host_key_checking: Option<bool>,
    pub keepalive_interval_secs: Option<u32>,
    pub proxy_jump: Vec<String>,
    #[serde(default)]
    pub proxy_command: Option<String>,
    pub forwards: Vec<ImportForwardCandidate>,
    pub skipped_proxy_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_match: Option<ImportDuplicateMatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportWarning {
    pub host: Option<String>,
    pub directive: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshConfigImportPreview {
    pub source_path: String,
    pub hosts: Vec<ImportHostCandidate>,
    pub detected_key_paths: Vec<String>,
    pub warnings: Vec<ImportWarning>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshConfigImportResult {
    pub hosts_imported: usize,
    #[serde(default)]
    pub hosts_merged: usize,
    #[serde(default)]
    pub hosts_overwritten: usize,
    #[serde(default)]
    pub hosts_skipped: usize,
    pub keys_imported: usize,
    pub chains_created: usize,
    pub forwards_created: usize,
    pub warnings: Vec<ImportWarning>,
}

pub fn default_ssh_config_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".ssh").join("config"))
}

fn is_wildcard_pattern(pat: &str) -> bool {
    pat.contains('*') || pat.contains('?') || pat.starts_with('!')
}

fn resolve_key_path(p: &Path, home_dir: &Path) -> String {
    let s = p.display().to_string();
    if let Some(rest) = s.strip_prefix("~/") {
        home_dir.join(rest).display().to_string()
    } else {
        s
    }
}

/// Read-only `~/.ssh/config` preview powered by `ssh2-config 0.10`.
/// Covers `Include`, wildcards/first-match, `IdentityFile`, `IdentitiesOnly`, `ProxyJump`,
/// `ProxyCommand`, `LocalForward`/`RemoteForward`, and warns & skips `Match`.
pub fn preview_ssh_config(
    config_path: Option<&Path>,
    home_override: Option<&Path>,
) -> FlipResult<SshConfigImportPreview> {
    let path = match config_path {
        Some(p) => p.to_path_buf(),
        None => default_ssh_config_path()
            .ok_or_else(|| FlipError::NotFound("cannot locate ~/.ssh/config".into()))?,
    };
    if !path.is_file() {
        return Err(FlipError::NotFound(format!(
            "SSH config file not found: {}",
            path.display()
        )));
    }
    let home = home_override
        .map(Path::to_path_buf)
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("/"));

    let raw = fs::read_to_string(&path)?;
    let mut reader = BufReader::new(raw.as_bytes());
    let parsed = SshConfig::default()
        .home_dir(&home)
        .parse(&mut reader, ParseRule::STRICT)
        .map_err(|e| FlipError::InvalidArgument(format!("failed to parse ssh_config: {e}")))?;

    let mut warnings = Vec::new();
    let mut concrete_aliases = Vec::new();
    let mut seen_aliases = BTreeSet::new();

    for host_entry in parsed.get_hosts() {
        if host_entry.criteria.as_ref().is_some_and(|c| !c.is_empty()) {
            warnings.push(ImportWarning {
                host: None,
                directive: "Match".into(),
                message: "Unsupported `Match` block skipped during import".into(),
            });
            continue;
        }
        for clause in &host_entry.pattern {
            if clause.negated || is_wildcard_pattern(&clause.pattern) {
                continue;
            }
            if seen_aliases.insert(clause.pattern.clone()) {
                concrete_aliases.push(clause.pattern.clone());
            }
        }
    }

    let mut hosts = Vec::new();
    let mut detected_keys = BTreeSet::new();

    for alias in concrete_aliases {
        let params = parsed.query(&alias);
        let address = params.host_name.clone().unwrap_or_else(|| alias.clone());
        let port = params.port.unwrap_or(22);

        let mut identity_files = Vec::new();
        if let Some(ref files) = params.identity_file {
            for f in files {
                let resolved = resolve_key_path(f, &home);
                if Path::new(&resolved).is_file() {
                    detected_keys.insert(resolved.clone());
                } else {
                    warnings.push(ImportWarning {
                        host: Some(alias.clone()),
                        directive: "IdentityFile".into(),
                        message: format!("Key file not found on disk: {resolved}"),
                    });
                }
                identity_files.push(resolved);
            }
        }

        let proxy_command = params
            .proxy_command
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
            .map(|s| s.to_string());
        let skipped_proxy_command = None;

        let mut forwards = Vec::new();
        for lf in &params.local_forward {
            let (bind_address, bind_port) = match &lf.listen {
                ForwardListen::Port(p) => ("127.0.0.1".to_string(), *p),
                ForwardListen::Host { host, port } => (
                    if host.is_empty() {
                        "127.0.0.1".to_string()
                    } else {
                        host.clone()
                    },
                    *port,
                ),
                ForwardListen::UnixSocket(_) => continue,
            };
            if let ForwardDestination::Host { host, port } = &lf.destination {
                forwards.push(ImportForwardCandidate {
                    rule_type: "local".into(),
                    bind_address,
                    bind_port,
                    target_host: host.clone(),
                    target_port: *port,
                });
            }
        }
        for rf in &params.remote_forward {
            let (bind_address, bind_port) = match &rf.listen {
                ForwardListen::Port(p) => ("127.0.0.1".to_string(), *p),
                ForwardListen::Host { host, port } => (
                    if host.is_empty() {
                        "127.0.0.1".to_string()
                    } else {
                        host.clone()
                    },
                    *port,
                ),
                ForwardListen::UnixSocket(_) => continue,
            };
            if let Some(ForwardDestination::Host { host, port }) = &rf.destination {
                forwards.push(ImportForwardCandidate {
                    rule_type: "remote".into(),
                    bind_address,
                    bind_port,
                    target_host: host.clone(),
                    target_port: *port,
                });
            }
        }

        let strict_host_key_checking = params
            .strict_host_key_checking
            .map(|mode| !matches!(mode, ssh2_config::StrictHostKeyChecking::No));

        let keepalive_interval_secs = params
            .server_alive_interval
            .map(|d| d.as_secs().min(u32::MAX as u64) as u32);

        let agent_forwarding = matches!(
            params.forward_agent,
            Some(ForwardAgent::Yes) | Some(ForwardAgent::Socket(_))
        );

        hosts.push(ImportHostCandidate {
            alias,
            address,
            port,
            username: params.user.clone(),
            identity_files,
            identities_only: params.identities_only.unwrap_or(false),
            agent_forwarding,
            strict_host_key_checking,
            keepalive_interval_secs,
            proxy_jump: params.proxy_jump.clone().unwrap_or_default(),
            proxy_command,
            forwards,
            skipped_proxy_command,
            duplicate_match: None,
        });
    }

    Ok(SshConfigImportPreview {
        source_path: path.display().to_string(),
        hosts,
        detected_key_paths: detected_keys.into_iter().collect(),
        warnings,
    })
}

fn find_duplicate_match(
    candidate: &ImportHostCandidate,
    existing_hosts: &[HostRecord],
    identity_usernames: &BTreeMap<String, String>,
) -> Option<ImportDuplicateMatch> {
    let norm_user = |u: Option<&str>| {
        u.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
    };
    let resolve_host_user = |e: &HostRecord| -> Option<String> {
        norm_user(e.ssh_config.username.as_deref()).or_else(|| {
            e.ssh_config
                .identity_id
                .as_deref()
                .and_then(|iid| identity_usernames.get(iid))
                .and_then(|u| norm_user(Some(u.as_str())))
        })
    };
    let cand_user = norm_user(candidate.username.as_deref());

    let matched = existing_hosts
        .iter()
        .find(|e| e.label == candidate.alias)
        .map(|e| (e, "label"))
        .or_else(|| {
            existing_hosts
                .iter()
                .find(|e| {
                    e.address.eq_ignore_ascii_case(&candidate.address)
                        && e.port == candidate.port
                        && resolve_host_user(e) == cand_user
                })
                .map(|e| (e, "endpoint"))
        });

    let (ex, kind) = matched?;
    let ex_user = resolve_host_user(ex);
    let mut diff_fields = Vec::new();
    if !ex.address.eq_ignore_ascii_case(&candidate.address) {
        diff_fields.push("address".into());
    }
    if ex.port != candidate.port {
        diff_fields.push("port".into());
    }
    if ex_user != cand_user {
        diff_fields.push("username".into());
    }
    if !candidate.identity_files.is_empty() && ex.ssh_config.ssh_key_id.is_none() {
        diff_fields.push("identityFile".into());
    }
    if candidate.keepalive_interval_secs != ex.ssh_config.keepalive_interval_secs
        && candidate.keepalive_interval_secs.is_some()
    {
        diff_fields.push("keepalive".into());
    }
    if candidate.proxy_command != ex.ssh_config.proxy_command && candidate.proxy_command.is_some() {
        diff_fields.push("proxyCommand".into());
    }
    if !candidate.proxy_jump.is_empty() && ex.ssh_config.host_chain_id.is_none() {
        diff_fields.push("proxyJump".into());
    }
    if !candidate.forwards.is_empty() {
        diff_fields.push("forwards".into());
    }

    Some(ImportDuplicateMatch {
        existing_host_id: ex.id.clone(),
        existing_label: ex.label.clone(),
        match_kind: kind.to_string(),
        existing_address: ex.address.clone(),
        existing_port: ex.port,
        existing_username: ex.ssh_config.username.clone().or_else(|| {
            ex.ssh_config
                .identity_id
                .as_deref()
                .and_then(|iid| identity_usernames.get(iid).cloned())
        }),
        diff_fields,
    })
}

/// Preview `~/.ssh/config` and annotate every host candidate with duplicate matches against
/// existing hosts in `store` (matching by label first, then normalized `(address, port, username)`).
pub fn preview_ssh_config_with_store(
    store: &Store,
    config_path: Option<&Path>,
    home_override: Option<&Path>,
) -> FlipResult<SshConfigImportPreview> {
    let mut preview = preview_ssh_config(config_path, home_override)?;
    let existing = store.list_hosts()?;
    let identity_usernames: BTreeMap<String, String> = store
        .list_identities()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| !i.username.trim().is_empty())
        .map(|i| (i.id, i.username))
        .collect();
    for cand in &mut preview.hosts {
        cand.duplicate_match = find_duplicate_match(cand, &existing, &identity_usernames);
    }
    Ok(preview)
}

/// Apply user-confirmed `~/.ssh/config` import into SQLite, preserving `file_ref` vs `embedded` choice
/// for private keys (NEVER auto-copying private keys when `file_ref` is selected, §6.1).
pub fn apply_ssh_config_import(
    store: &Store,
    config_path: Option<&Path>,
    home_override: Option<&Path>,
    selected_aliases: Option<&[String]>,
    key_storage_mode: KeyStorageMode,
) -> FlipResult<SshConfigImportResult> {
    apply_ssh_config_import_with_options(
        store,
        config_path,
        home_override,
        selected_aliases,
        key_storage_mode,
        SshImportDuplicateStrategy::Skip,
        None,
    )
}

/// Apply user-confirmed `~/.ssh/config` import with explicit duplicate handling (`skip` | `merge` | `overwrite`)
/// and optional per-alias overrides. Governance attributes (`environment`, `protection_mode`) and host asset
/// metadata (`is_favorite`, `notes`, `owner`, `purpose`) on existing hosts are ALWAYS preserved.
pub fn apply_ssh_config_import_with_options(
    store: &Store,
    config_path: Option<&Path>,
    home_override: Option<&Path>,
    selected_aliases: Option<&[String]>,
    key_storage_mode: KeyStorageMode,
    duplicate_strategy: SshImportDuplicateStrategy,
    per_alias_strategy: Option<&BTreeMap<String, SshImportDuplicateStrategy>>,
) -> FlipResult<SshConfigImportResult> {
    let preview = preview_ssh_config_with_store(store, config_path, home_override)?;
    let selected_set: Option<BTreeSet<&str>> =
        selected_aliases.map(|list| list.iter().map(String::as_str).collect());

    let chosen_hosts: Vec<ImportHostCandidate> = preview
        .hosts
        .into_iter()
        .filter(|h| match selected_set {
            Some(ref set) => set.contains(h.alias.as_str()),
            None => true,
        })
        .collect();

    let mut warnings = preview.warnings;
    let mut keys_imported = 0usize;
    let mut key_path_to_id: BTreeMap<String, String> = BTreeMap::new();

    // Reuse existing keys if already registered by path
    for existing in store.list_ssh_keys()? {
        if let Some(p) = existing.private_key_path {
            key_path_to_id.insert(p, existing.id);
        }
    }

    for host in &chosen_hosts {
        for kp in &host.identity_files {
            if key_path_to_id.contains_key(kp) || !Path::new(kp).is_file() {
                continue;
            }
            let label = Path::new(kp)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("imported-key")
                .to_string();
            match store.import_ssh_key(&SshKeyImportInput {
                label,
                storage_mode: key_storage_mode,
                private_key_path: Some(kp.clone()),
                private_key_pem: None,
                passphrase: None,
            }) {
                Ok(rec) => {
                    key_path_to_id.insert(kp.clone(), rec.id);
                    keys_imported += 1;
                }
                Err(e) => {
                    warnings.push(ImportWarning {
                        host: Some(host.alias.clone()),
                        directive: "IdentityFile".into(),
                        message: format!("Could not import key {kp}: {e}"),
                    });
                }
            }
        }
    }

    // First pass: create / merge / overwrite / skip hosts
    let mut alias_to_host_id: BTreeMap<String, String> = BTreeMap::new();
    for existing in store.list_hosts()? {
        alias_to_host_id.insert(existing.label.clone(), existing.id);
    }

    let mut hosts_imported = 0usize;
    let mut hosts_merged = 0usize;
    let mut hosts_overwritten = 0usize;
    let mut hosts_skipped = 0usize;
    let mut forwards_created = 0usize;
    let mut skipped_aliases: BTreeSet<String> = BTreeSet::new();
    let mut merged_aliases: BTreeSet<String> = BTreeSet::new();
    let mut existing_forwards: BTreeSet<(
        String,
        String,
        String,
        u16,
        Option<String>,
        Option<u16>,
    )> = store
        .list_port_forward_rules()
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            (
                r.host_id,
                r.rule_type,
                r.bind_address,
                r.local_port,
                r.target_host,
                r.target_port,
            )
        })
        .collect();

    for h in &chosen_hosts {
        let ssh_key_id = h
            .identity_files
            .iter()
            .find_map(|p| key_path_to_id.get(p).cloned());

        let existing_host = h
            .duplicate_match
            .as_ref()
            .and_then(|dm| store.get_host(&dm.existing_host_id).ok())
            .or_else(|| {
                alias_to_host_id
                    .get(&h.alias)
                    .and_then(|eid| store.get_host(eid).ok())
            });

        let saved = if let Some(ex) = existing_host {
            let eff_strategy = per_alias_strategy
                .and_then(|m| m.get(&h.alias).copied())
                .unwrap_or(duplicate_strategy);
            match eff_strategy {
                SshImportDuplicateStrategy::Skip => {
                    hosts_skipped += 1;
                    skipped_aliases.insert(h.alias.clone());
                    alias_to_host_id.insert(h.alias.clone(), ex.id.clone());
                    continue;
                }
                SshImportDuplicateStrategy::Merge => {
                    let mut merged_cfg = ex.ssh_config.clone();
                    if merged_cfg.username.is_none() {
                        merged_cfg.username = h.username.clone();
                    }
                    if merged_cfg.ssh_key_id.is_none() {
                        merged_cfg.ssh_key_id = ssh_key_id;
                    }
                    if merged_cfg.identities_only.is_none() && h.identities_only {
                        merged_cfg.identities_only = Some(true);
                    }
                    if merged_cfg.agent_forwarding.is_none() && h.agent_forwarding {
                        merged_cfg.agent_forwarding = Some(true);
                    }
                    if merged_cfg.strict_host_key_checking.is_none() {
                        merged_cfg.strict_host_key_checking = h.strict_host_key_checking;
                    }
                    if merged_cfg.keepalive_interval_secs.is_none() {
                        merged_cfg.keepalive_interval_secs = h.keepalive_interval_secs;
                    }
                    if merged_cfg.proxy_command.is_none() {
                        merged_cfg.proxy_command = h.proxy_command.clone();
                    }
                    let mut tags = ex.tags.clone();
                    if !tags.iter().any(|t| t == "ssh-config") {
                        tags.push("ssh-config".into());
                    }
                    let rec = store.save_host(&HostInput {
                        id: Some(ex.id.clone()),
                        label: ex.label.clone(),
                        address: ex.address.clone(),
                        port: ex.port,
                        group_id: ex.group_id.clone(),
                        environment: ex.environment,
                        protection_mode: ex.protection_mode,
                        ip_version: ex.ip_version.clone(),
                        os_name: ex.os_name.clone(),
                        is_favorite: ex.is_favorite,
                        notes: ex.notes.clone(),
                        owner: ex.owner.clone(),
                        purpose: ex.purpose.clone(),
                        ssh_config: merged_cfg,
                        tags,
                        ..Default::default()
                    })?;
                    hosts_merged += 1;
                    merged_aliases.insert(h.alias.clone());
                    rec
                }
                SshImportDuplicateStrategy::Overwrite => {
                    let mut tags = ex.tags.clone();
                    if !tags.iter().any(|t| t == "ssh-config") {
                        tags.push("ssh-config".into());
                    }
                    let mut over_cfg = ex.ssh_config.clone();
                    if h.username.is_some() {
                        over_cfg.username = h.username.clone();
                    }
                    if ssh_key_id.is_some() {
                        over_cfg.ssh_key_id = ssh_key_id;
                    }
                    over_cfg.identities_only = Some(h.identities_only);
                    over_cfg.agent_forwarding = Some(h.agent_forwarding);
                    if h.strict_host_key_checking.is_some() {
                        over_cfg.strict_host_key_checking = h.strict_host_key_checking;
                    }
                    if h.keepalive_interval_secs.is_some() {
                        over_cfg.keepalive_interval_secs = h.keepalive_interval_secs;
                    }
                    if h.proxy_command.is_some() {
                        over_cfg.proxy_command = h.proxy_command.clone();
                    }
                    let rec = store.save_host(&HostInput {
                        id: Some(ex.id.clone()),
                        label: ex.label.clone(),
                        address: h.address.clone(),
                        port: h.port,
                        group_id: ex.group_id.clone(),
                        environment: ex.environment,
                        protection_mode: ex.protection_mode,
                        ip_version: ex.ip_version.clone(),
                        os_name: ex.os_name.clone(),
                        is_favorite: ex.is_favorite,
                        notes: ex.notes.clone(),
                        owner: ex.owner.clone(),
                        purpose: ex.purpose.clone(),
                        ssh_config: over_cfg,
                        tags,
                        ..Default::default()
                    })?;
                    hosts_overwritten += 1;
                    rec
                }
            }
        } else {
            let rec = store.save_host(&HostInput {
                id: None,
                label: h.alias.clone(),
                address: h.address.clone(),
                port: h.port,
                group_id: None,
                environment: None,
                protection_mode: None,
                ip_version: None,
                os_name: None,
                ssh_config: SshConfigData {
                    username: h.username.clone(),
                    ssh_key_id,
                    identities_only: Some(h.identities_only),
                    agent_forwarding: Some(h.agent_forwarding),
                    strict_host_key_checking: h.strict_host_key_checking,
                    keepalive_interval_secs: h.keepalive_interval_secs,
                    proxy_command: h.proxy_command.clone(),
                    ..Default::default()
                },
                tags: vec!["ssh-config".into()],
                ..Default::default()
            })?;
            hosts_imported += 1;
            rec
        };
        alias_to_host_id.insert(h.alias.clone(), saved.id.clone());

        for f in &h.forwards {
            let key = (
                saved.id.clone(),
                f.rule_type.clone(),
                f.bind_address.clone(),
                f.bind_port,
                Some(f.target_host.clone()),
                Some(f.target_port),
            );
            if !existing_forwards.insert(key) {
                continue;
            }
            store.save_port_forward_rule(&PortForwardRuleRecord {
                id: new_uuid_v7(),
                host_id: saved.id.clone(),
                rule_type: f.rule_type.clone(),
                bind_address: f.bind_address.clone(),
                local_port: f.bind_port,
                target_host: Some(f.target_host.clone()),
                target_port: Some(f.target_port),
                enabled: true,
                auto_start: false,
            })?;
            forwards_created += 1;
        }
    }

    // Second pass: resolve `ProxyJump` into `host_chains` + `host_chain_hops`
    let mut chains_created = 0usize;
    for h in &chosen_hosts {
        if h.proxy_jump.is_empty() || skipped_aliases.contains(&h.alias) {
            continue;
        }
        let mut hop_ids = Vec::new();
        let mut missing = Vec::new();
        for jump_spec in &h.proxy_jump {
            // Strip optional `user@` and `:port` to look up matching alias
            let cleaned = jump_spec
                .rsplit('@')
                .next()
                .unwrap_or(jump_spec)
                .split(':')
                .next()
                .unwrap_or(jump_spec)
                .trim();
            if let Some(hid) = alias_to_host_id.get(cleaned) {
                hop_ids.push(hid.clone());
            } else {
                // Auto-create placeholder jump host so ProxyJump resolves cleanly
                let created = store.save_host(&HostInput {
                    id: None,
                    label: cleaned.to_string(),
                    address: cleaned.to_string(),
                    port: 22,
                    group_id: None,
                    ip_version: None,
                    os_name: None,
                    ssh_config: SshConfigData::default(),
                    proxy_password: None,
                    clear_proxy_password: false,
                    tags: vec!["ssh-config".into(), "jump".into()],
                    ..Default::default()
                })?;
                alias_to_host_id.insert(cleaned.to_string(), created.id.clone());
                hop_ids.push(created.id);
                missing.push(cleaned.to_string());
            }
        }
        if !missing.is_empty() {
            warnings.push(ImportWarning {
                host: Some(h.alias.clone()),
                directive: "ProxyJump".into(),
                message: format!(
                    "Created jump host entry for unreferenced ProxyJump target(s): {}",
                    missing.join(", ")
                ),
            });
        }
        if let Some(target_host_id) = alias_to_host_id.get(&h.alias)
            && !hop_ids.is_empty()
        {
            if merged_aliases.contains(&h.alias)
                && store
                    .get_host(target_host_id)
                    .ok()
                    .and_then(|hr| hr.ssh_config.host_chain_id)
                    .is_some()
            {
                continue;
            }
            if let Ok(chain) = store.save_host_chain(
                None,
                &format!("{} via {}", h.alias, h.proxy_jump.join(" → ")),
                &hop_ids,
            ) {
                if let Ok(mut host_rec) = store.get_host(target_host_id) {
                    host_rec.ssh_config.host_chain_id = Some(chain.id);
                    let _ = store.save_host(&HostInput {
                        id: Some(host_rec.id),
                        label: host_rec.label,
                        address: host_rec.address,
                        port: host_rec.port,
                        group_id: host_rec.group_id,
                        environment: host_rec.environment,
                        protection_mode: host_rec.protection_mode,
                        ip_version: host_rec.ip_version,
                        os_name: host_rec.os_name,
                        is_favorite: host_rec.is_favorite,
                        notes: host_rec.notes,
                        owner: host_rec.owner,
                        purpose: host_rec.purpose,
                        ssh_config: host_rec.ssh_config,
                        proxy_password: None,
                        clear_proxy_password: false,
                        tags: host_rec.tags,
                        ..Default::default()
                    });
                }
                chains_created += 1;
            }
        }
    }

    Ok(SshConfigImportResult {
        hosts_imported,
        hosts_merged,
        hosts_overwritten,
        hosts_skipped,
        keys_imported,
        chains_created,
        forwards_created,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;

    #[test]
    fn ssh_config_import_covers_include_wildcard_proxyjump_forwards_and_match_warnings() {
        let dir = std::env::temp_dir().join(format!("flip-sshcfg-test-{}", new_uuid_v7()));
        let paths = FlipPaths::from_data_dir(dir.join("data"));
        let store = Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap();

        let home = dir.join("home");
        fs::create_dir_all(home.join(".ssh/conf.d")).unwrap();

        // Create a real temp key so IdentityFile detection succeeds
        let key_path = home.join(".ssh/id_prod");
        let status = std::process::Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .unwrap();
        assert!(status.success());

        fs::write(
            home.join(".ssh/conf.d/prod.conf"),
            "Host prod-*\n  User deploy\n  Port 2222\n  ProxyJump bastion-1\n  IdentitiesOnly yes\n  IdentityFile ~/.ssh/id_prod\n  LocalForward 127.0.0.1:8080 10.0.0.5:80\n",
        )
        .unwrap();

        let main_cfg = home.join(".ssh/config");
        fs::write(
            &main_cfg,
            format!(
                "Include {}/.ssh/conf.d/*.conf\n\nHost bastion-1\n  HostName 198.51.100.1\n  User jump\n\nHost prod-web\n  HostName 10.0.1.10\n  User later_ignored_first_match\n\nHost legacy\n  HostName 10.0.2.20\n  ProxyCommand nc %h %p\n\nMatch host *.internal\n  User match_user\n",
                home.display()
            ),
        )
        .unwrap();

        let preview = preview_ssh_config(Some(&main_cfg), Some(&home)).unwrap();
        assert!(preview.warnings.iter().any(|w| w.directive == "Match"));
        assert!(
            !preview
                .warnings
                .iter()
                .any(|w| w.directive == "ProxyCommand")
        );

        let legacy = preview.hosts.iter().find(|h| h.alias == "legacy").unwrap();
        assert_eq!(legacy.proxy_command.as_deref(), Some("nc %h %p"));

        let prod = preview
            .hosts
            .iter()
            .find(|h| h.alias == "prod-web")
            .unwrap();
        assert_eq!(prod.address, "10.0.1.10");
        assert_eq!(prod.username.as_deref(), Some("deploy")); // Include first-match won!
        assert_eq!(prod.port, 2222);
        assert!(prod.identities_only);
        assert_eq!(prod.proxy_jump, vec!["bastion-1"]);
        assert_eq!(prod.forwards.len(), 1);

        let res = apply_ssh_config_import(
            &store,
            Some(&main_cfg),
            Some(&home),
            None,
            KeyStorageMode::FileRef,
        )
        .unwrap();
        assert_eq!(res.hosts_imported, 3);
        assert_eq!(res.keys_imported, 1);
        assert_eq!(res.chains_created, 1);
        assert_eq!(res.forwards_created, 1);

        // Verify ProxyCommand was persisted onto the imported host
        let saved_legacy = store
            .list_hosts()
            .unwrap()
            .into_iter()
            .find(|h| h.label == "legacy")
            .unwrap();
        assert_eq!(
            saved_legacy.ssh_config.proxy_command.as_deref(),
            Some("nc %h %p")
        );

        // Verify file_ref mode did NOT embed private key bytes into SQLite
        let keys = store.list_ssh_keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].storage_mode, KeyStorageMode::FileRef);
        assert!(!keys[0].has_private_key);

        let _ = fs::remove_dir_all(&dir);
    }
}
