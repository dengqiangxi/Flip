use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};
use crate::redact::redact_text;
use crate::store::entities::{
    GroupInput, GroupRecord, HostEnvironment, HostInput, HostProtectionMode, HostRecord,
    SshConfigData,
};
use crate::store::knowledge::{
    OpsKnowledgeInput, OpsKnowledgeScopeType, OpsLogPathEntry, OpsRunbookEntry, OpsServiceEntry,
};
use crate::store::team_catalog::{TeamCatalogSourceInput, TeamCatalogSourceRecord};
use crate::store::{Store, now_iso_utc};

use super::git::{
    GitAuthEnvGuard, ensure_git_checkout_fetched, repo_cache_dir, validate_git_branch,
    validate_git_repo_url, validate_relative_repo_path,
};

pub const TEAM_CATALOG_SCHEMA_VERSION: u32 = 1;
const MAX_CATALOG_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CATALOG_GROUPS: usize = 500;
const MAX_CATALOG_HOSTS: usize = 2_000;
const MAX_CATALOG_KNOWLEDGE: usize = 2_000;

/// Strictly zero-secret team host catalog document stored in a shared Git repository.
/// Never carries passwords, private keys, identity IDs, `proxyCommand`, or `startupSnippet`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamCatalogDocument {
    pub schema_version: u32,
    pub catalog_name: String,
    pub updated_at: String,
    #[serde(default)]
    pub groups: Vec<TeamCatalogGroup>,
    #[serde(default)]
    pub hosts: Vec<TeamCatalogHost>,
    #[serde(default)]
    pub knowledge: Vec<TeamCatalogKnowledge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamCatalogGroup {
    pub key: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<HostEnvironment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_mode: Option<HostProtectionMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_username: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamCatalogHost {
    pub key: String,
    pub label: String,
    pub address: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<HostEnvironment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_mode: Option<HostProtectionMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_username: Option<String>,
}

fn default_port() -> u16 {
    22
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamCatalogKnowledge {
    pub scope_type: OpsKnowledgeScopeType,
    pub scope_key: String,
    #[serde(default)]
    pub role_summary: String,
    #[serde(default)]
    pub services: Vec<OpsServiceEntry>,
    #[serde(default)]
    pub log_paths: Vec<OpsLogPathEntry>,
    #[serde(default)]
    pub runbooks: Vec<OpsRunbookEntry>,
    #[serde(default)]
    pub guardrails_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamCatalogSyncPreview {
    pub source_id: String,
    pub source_name: String,
    pub catalog_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    pub groups_to_add: Vec<String>,
    pub groups_to_update: Vec<String>,
    pub hosts_to_add: Vec<String>,
    pub hosts_to_update: Vec<String>,
    pub hosts_to_remove: Vec<String>,
    pub knowledge_to_upsert: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamCatalogSyncResult {
    pub source_id: String,
    pub catalog_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    pub groups_added: usize,
    pub groups_updated: usize,
    pub hosts_added: usize,
    pub hosts_updated: usize,
    pub hosts_removed: usize,
    pub knowledge_upserted: usize,
    pub warnings: Vec<String>,
    pub synced_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamCatalogExportResult {
    pub catalog_name: String,
    pub group_count: usize,
    pub host_count: usize,
    pub knowledge_count: usize,
    pub redacted_field_count: usize,
    pub json: String,
}

fn validate_catalog_key(raw: &str, label: &str) -> FlipResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(FlipError::InvalidArgument(format!(
            "Invalid {label} key '{trimmed}': must be 1..=128 non-whitespace characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn redact_str_count(raw: &str, redactions: &mut usize) -> String {
    let r = redact_text(raw, &[]);
    if !r.hits.is_empty() {
        *redactions += r.hits.iter().map(|h| h.count).sum::<usize>();
    }
    r.redacted_text
}

fn redact_opt_str_count(raw: Option<&str>, redactions: &mut usize) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| redact_str_count(s, redactions))
}

fn redact_knowledge_entry(
    k: &TeamCatalogKnowledge,
    redactions: &mut usize,
) -> TeamCatalogKnowledge {
    TeamCatalogKnowledge {
        scope_type: k.scope_type,
        scope_key: k.scope_key.clone(),
        role_summary: redact_str_count(&k.role_summary, redactions),
        services: k
            .services
            .iter()
            .map(|s| OpsServiceEntry {
                name: redact_str_count(&s.name, redactions),
                kind: redact_str_count(&s.kind, redactions),
                port: s.port,
                notes: redact_opt_str_count(s.notes.as_deref(), redactions),
            })
            .collect(),
        log_paths: k
            .log_paths
            .iter()
            .map(|l| OpsLogPathEntry {
                path: redact_str_count(&l.path, redactions),
                description: redact_opt_str_count(l.description.as_deref(), redactions),
            })
            .collect(),
        runbooks: k
            .runbooks
            .iter()
            .map(|rb| OpsRunbookEntry {
                title: redact_str_count(&rb.title, redactions),
                command: redact_str_count(&rb.command, redactions),
                description: redact_opt_str_count(rb.description.as_deref(), redactions),
                readonly_hint: rb.readonly_hint,
            })
            .collect(),
        guardrails_text: redact_str_count(&k.guardrails_text, redactions),
    }
}

/// Validate a Team Catalog subscription input (checking Git URL, branch, and relative file path)
/// before persisting to SQLite.
pub fn save_validated_team_catalog_source(
    store: &Store,
    input: &TeamCatalogSourceInput,
) -> FlipResult<TeamCatalogSourceRecord> {
    let repo_url = validate_git_repo_url(&input.repo_url)?;
    let branch = validate_git_branch(if input.branch.trim().is_empty() {
        "main"
    } else {
        &input.branch
    })?;
    let rel_file = validate_relative_repo_path(if input.file_path.trim().is_empty() {
        "flip-team-catalog.json"
    } else {
        &input.file_path
    })?;
    let normalized = TeamCatalogSourceInput {
        repo_url,
        branch,
        file_path: rel_file.to_string_lossy().replace('\\', "/"),
        ..input.clone()
    };
    store.save_team_catalog_source(&normalized)
}

/// Unsubscribe from a Team Catalog and optionally remove its locally mapped hosts/groups.
pub fn delete_team_catalog_source_with_cleanup(
    store: &Store,
    source_id: &str,
    remove_synced_entries: bool,
) -> FlipResult<bool> {
    if remove_synced_entries {
        let mappings = store.list_team_catalog_mappings(source_id)?;
        // Delete hosts first, then groups (children before parents via iterative pass)
        for m in mappings.iter().filter(|m| m.entity_kind == "host") {
            let _ = store.delete_host(&m.local_id);
        }
        let mut group_ids: Vec<String> = mappings
            .iter()
            .filter(|m| m.entity_kind == "group")
            .map(|m| m.local_id.clone())
            .collect();
        // Best-effort multi-pass delete for nested groups
        for _ in 0..8 {
            if group_ids.is_empty() {
                break;
            }
            let before = group_ids.len();
            group_ids.retain(|gid| store.delete_group(gid).is_err());
            if group_ids.len() == before {
                break;
            }
        }
    }
    store.delete_team_catalog_source(source_id)
}

/// Export a strictly zero-secret `flip-team-catalog.json` snapshot from local groups, hosts, and Ops Knowledge.
/// Strips all credentials (`password`, `sshKeyId`, `identityId`, `proxyPassword`, `proxyCommand`, `startupSnippet`)
/// and defensively redacts free-text fields before serializing.
pub fn export_team_catalog_json(
    store: &Store,
    root_group_id: Option<&str>,
    catalog_name: &str,
) -> FlipResult<TeamCatalogExportResult> {
    let title = catalog_name.trim();
    if title.is_empty() || title.chars().count() > 120 {
        return Err(FlipError::InvalidArgument(
            "Catalog name must be 1..=120 characters".into(),
        ));
    }

    let all_groups = store.list_groups()?;
    let all_hosts = store.list_hosts()?;
    let all_knowledge = store.list_all_ops_knowledge()?;

    let included_group_ids: HashSet<String> =
        if let Some(root_id) = root_group_id.map(str::trim).filter(|s| !s.is_empty()) {
            if !all_groups.iter().any(|g| g.id == root_id) {
                return Err(FlipError::NotFound(format!("group '{root_id}' not found")));
            }
            let mut set = HashSet::new();
            set.insert(root_id.to_string());
            loop {
                let mut added = false;
                for g in &all_groups {
                    if let Some(ref pid) = g.parent_group_id
                        && set.contains(pid)
                        && set.insert(g.id.clone())
                    {
                        added = true;
                    }
                }
                if !added {
                    break;
                }
            }
            set
        } else {
            all_groups.iter().map(|g| g.id.clone()).collect()
        };

    let selected_groups: Vec<&GroupRecord> = all_groups
        .iter()
        .filter(|g| included_group_ids.contains(&g.id))
        .collect();
    let selected_hosts: Vec<&HostRecord> = all_hosts
        .iter()
        .filter(
            |h| match root_group_id.map(str::trim).filter(|s| !s.is_empty()) {
                Some(_) => h
                    .group_id
                    .as_ref()
                    .is_some_and(|gid| included_group_ids.contains(gid)),
                None => true,
            },
        )
        .collect();

    let mut redactions = 0usize;
    let groups_out: Vec<TeamCatalogGroup> = selected_groups
        .iter()
        .map(|g| TeamCatalogGroup {
            key: g.id.clone(),
            label: redact_str_count(&g.label, &mut redactions),
            parent_key: g
                .parent_group_id
                .clone()
                .filter(|pid| included_group_ids.contains(pid)),
            environment: g.environment,
            protection_mode: g.protection_mode,
            default_username: g
                .ssh_config
                .username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        })
        .collect();

    let included_host_ids: HashSet<String> = selected_hosts.iter().map(|h| h.id.clone()).collect();
    let hosts_out: Vec<TeamCatalogHost> = selected_hosts
        .iter()
        .map(|h| TeamCatalogHost {
            key: h.id.clone(),
            label: redact_str_count(&h.label, &mut redactions),
            address: h.address.clone(),
            port: h.port,
            group_key: h
                .group_id
                .clone()
                .filter(|gid| included_group_ids.contains(gid)),
            environment: h.environment,
            protection_mode: h.protection_mode,
            os_name: h.os_name.clone(),
            owner: redact_opt_str_count(h.owner.as_deref(), &mut redactions),
            purpose: redact_opt_str_count(h.purpose.as_deref(), &mut redactions),
            notes: redact_opt_str_count(h.notes.as_deref(), &mut redactions),
            tags: h.tags.clone(),
            default_username: h
                .ssh_config
                .username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        })
        .collect();

    let mut knowledge_out = Vec::new();
    for k in &all_knowledge {
        let keep = match k.scope_type {
            OpsKnowledgeScopeType::Group => included_group_ids.contains(&k.scope_id),
            OpsKnowledgeScopeType::Host => included_host_ids.contains(&k.scope_id),
        };
        if !keep {
            continue;
        }
        let raw_entry = TeamCatalogKnowledge {
            scope_type: k.scope_type,
            scope_key: k.scope_id.clone(),
            role_summary: k.role_summary.clone(),
            services: k.services.clone(),
            log_paths: k.log_paths.clone(),
            runbooks: k.runbooks.clone(),
            guardrails_text: k.guardrails_text.clone(),
        };
        knowledge_out.push(redact_knowledge_entry(&raw_entry, &mut redactions));
    }

    let doc = TeamCatalogDocument {
        schema_version: TEAM_CATALOG_SCHEMA_VERSION,
        catalog_name: title.to_string(),
        updated_at: now_iso_utc(),
        groups: groups_out,
        hosts: hosts_out,
        knowledge: knowledge_out,
    };

    let json = serde_json::to_string_pretty(&doc)
        .map_err(|e| FlipError::Storage(format!("serialize team catalog failed: {e}")))?;

    Ok(TeamCatalogExportResult {
        catalog_name: doc.catalog_name,
        group_count: doc.groups.len(),
        host_count: doc.hosts.len(),
        knowledge_count: doc.knowledge.len(),
        redacted_field_count: redactions,
        json,
    })
}

fn fetch_and_parse_catalog(
    store: &Store,
    data_dir: &Path,
    source: &TeamCatalogSourceRecord,
) -> FlipResult<(TeamCatalogDocument, Option<String>, Vec<String>)> {
    let repo_url = validate_git_repo_url(&source.repo_url)?;
    let branch = validate_git_branch(&source.branch)?;
    let rel_file = validate_relative_repo_path(&source.file_path)?;
    let token = store.get_team_catalog_token(&source.id)?;
    let auth = GitAuthEnvGuard::prepare(
        &data_dir.join("sync"),
        source.ssh_key_path.as_deref(),
        source.username.as_deref(),
        token.as_deref(),
    )?;
    let wt = repo_cache_dir(data_dir, "team-catalog", &repo_url, &branch);
    let (exists, commit_sha) = ensure_git_checkout_fetched(&wt, &repo_url, &branch, &auth)?;
    if !exists {
        return Err(FlipError::NotFound(format!(
            "Remote branch '{branch}' does not exist in team catalog repo '{repo_url}'"
        )));
    }
    let file_abs = wt.join(&rel_file);
    let meta = fs::symlink_metadata(&file_abs).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            FlipError::NotFound(format!(
                "Catalog file '{}' not found in branch '{branch}'",
                source.file_path
            ))
        } else {
            FlipError::Io(e)
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(FlipError::Constraint(format!(
            "Refusing symlink or non-regular team catalog file '{}'",
            source.file_path
        )));
    }
    if meta.len() > MAX_CATALOG_FILE_BYTES {
        return Err(FlipError::Constraint(format!(
            "Team catalog file exceeds {} byte safety cap",
            MAX_CATALOG_FILE_BYTES
        )));
    }
    let raw = fs::read_to_string(&file_abs)?;
    let mut doc: TeamCatalogDocument = serde_json::from_str(&raw)
        .map_err(|e| FlipError::InvalidArgument(format!("Invalid team catalog JSON: {e}")))?;

    if doc.schema_version != TEAM_CATALOG_SCHEMA_VERSION {
        return Err(FlipError::InvalidArgument(format!(
            "Unsupported team catalog schemaVersion {} (expected {TEAM_CATALOG_SCHEMA_VERSION})",
            doc.schema_version
        )));
    }
    if doc.groups.len() > MAX_CATALOG_GROUPS {
        return Err(FlipError::Constraint(format!(
            "Team catalog exceeds maximum group count ({MAX_CATALOG_GROUPS})"
        )));
    }
    if doc.hosts.len() > MAX_CATALOG_HOSTS {
        return Err(FlipError::Constraint(format!(
            "Team catalog exceeds maximum host count ({MAX_CATALOG_HOSTS})"
        )));
    }
    if doc.knowledge.len() > MAX_CATALOG_KNOWLEDGE {
        return Err(FlipError::Constraint(format!(
            "Team catalog exceeds maximum Ops Knowledge entry count ({MAX_CATALOG_KNOWLEDGE})"
        )));
    }

    let mut warnings = Vec::new();
    let mut seen_groups = HashSet::new();
    for g in &mut doc.groups {
        g.key = validate_catalog_key(&g.key, "group")?;
        if !seen_groups.insert(g.key.clone()) {
            return Err(FlipError::InvalidArgument(format!(
                "Duplicate group key '{}' in team catalog",
                g.key
            )));
        }
        if g.label.trim().is_empty() {
            return Err(FlipError::InvalidArgument(format!(
                "Group '{}' has empty label",
                g.key
            )));
        }
    }

    let mut seen_hosts = HashSet::new();
    for h in &mut doc.hosts {
        h.key = validate_catalog_key(&h.key, "host")?;
        if !seen_hosts.insert(h.key.clone()) {
            return Err(FlipError::InvalidArgument(format!(
                "Duplicate host key '{}' in team catalog",
                h.key
            )));
        }
        if h.label.trim().is_empty() || h.address.trim().is_empty() {
            return Err(FlipError::InvalidArgument(format!(
                "Host '{}' must have non-empty label and address",
                h.key
            )));
        }
    }

    // Defensively redact any secrets accidentally committed into the team catalog
    let mut redacted_cnt = 0usize;
    for g in &mut doc.groups {
        g.label = redact_str_count(&g.label, &mut redacted_cnt);
    }
    for h in &mut doc.hosts {
        h.label = redact_str_count(&h.label, &mut redacted_cnt);
        h.owner = redact_opt_str_count(h.owner.as_deref(), &mut redacted_cnt);
        h.purpose = redact_opt_str_count(h.purpose.as_deref(), &mut redacted_cnt);
        h.notes = redact_opt_str_count(h.notes.as_deref(), &mut redacted_cnt);
    }
    for k in &mut doc.knowledge {
        *k = redact_knowledge_entry(k, &mut redacted_cnt);
    }
    if redacted_cnt > 0 {
        warnings.push(format!(
            "Detected and redacted {redacted_cnt} potential secret match(es) in upstream team catalog."
        ));
    }

    Ok((doc, commit_sha, warnings))
}

fn order_groups_topologically(groups: &[TeamCatalogGroup]) -> FlipResult<Vec<&TeamCatalogGroup>> {
    let by_key: HashMap<&str, &TeamCatalogGroup> =
        groups.iter().map(|g| (g.key.as_str(), g)).collect();
    let mut visited = HashSet::new();
    let mut visiting = HashSet::new();
    let mut ordered = Vec::with_capacity(groups.len());

    fn visit<'a>(
        key: &'a str,
        by_key: &HashMap<&'a str, &'a TeamCatalogGroup>,
        visited: &mut HashSet<&'a str>,
        visiting: &mut HashSet<&'a str>,
        ordered: &mut Vec<&'a TeamCatalogGroup>,
    ) -> FlipResult<()> {
        if visited.contains(key) {
            return Ok(());
        }
        if !visiting.insert(key) {
            return Err(FlipError::InvalidArgument(format!(
                "Cycle detected in team catalog group hierarchy at '{key}'"
            )));
        }
        if let Some(g) = by_key.get(key) {
            if let Some(ref pkey) = g.parent_key
                && let Some(pg) = by_key.get(pkey.as_str())
            {
                visit(pg.key.as_str(), by_key, visited, visiting, ordered)?;
            }
            ordered.push(*g);
        }
        visiting.remove(key);
        visited.insert(key);
        Ok(())
    }

    for g in groups {
        visit(
            g.key.as_str(),
            &by_key,
            &mut visited,
            &mut visiting,
            &mut ordered,
        )?;
    }
    Ok(ordered)
}

/// Fetch and preview what syncing a read-only Git Team Catalog would add/update/remove locally.
pub fn preview_team_catalog_sync(
    store: &Store,
    data_dir: &Path,
    source_id: &str,
) -> FlipResult<TeamCatalogSyncPreview> {
    let source = store.get_team_catalog_source(source_id)?;
    let (doc, commit_sha, warnings) = fetch_and_parse_catalog(store, data_dir, &source)?;
    let _ = order_groups_topologically(&doc.groups)?;

    let existing_mappings = store.list_team_catalog_mappings(&source.id)?;
    let existing_groups: HashSet<String> = store.list_groups()?.into_iter().map(|g| g.id).collect();
    let existing_hosts: HashMap<String, HostRecord> = store
        .list_hosts()?
        .into_iter()
        .map(|h| (h.id.clone(), h))
        .collect();

    let group_map: HashMap<String, String> = existing_mappings
        .iter()
        .filter(|m| m.entity_kind == "group")
        .map(|m| (m.remote_key.clone(), m.local_id.clone()))
        .collect();
    let host_map: HashMap<String, String> = existing_mappings
        .iter()
        .filter(|m| m.entity_kind == "host")
        .map(|m| (m.remote_key.clone(), m.local_id.clone()))
        .collect();

    let mut groups_to_add = Vec::new();
    let mut groups_to_update = Vec::new();
    for g in &doc.groups {
        if let Some(lid) = group_map.get(&g.key)
            && existing_groups.contains(lid)
        {
            groups_to_update.push(g.label.clone());
        } else {
            groups_to_add.push(g.label.clone());
        }
    }

    let remote_host_keys: HashSet<&str> = doc.hosts.iter().map(|h| h.key.as_str()).collect();
    let mut hosts_to_add = Vec::new();
    let mut hosts_to_update = Vec::new();
    for h in &doc.hosts {
        if let Some(lid) = host_map.get(&h.key)
            && existing_hosts.contains_key(lid)
        {
            hosts_to_update.push(h.label.clone());
        } else {
            hosts_to_add.push(h.label.clone());
        }
    }

    let mut hosts_to_remove = Vec::new();
    for (rkey, lid) in &host_map {
        if !remote_host_keys.contains(rkey.as_str())
            && let Some(h) = existing_hosts.get(lid)
        {
            hosts_to_remove.push(h.label.clone());
        }
    }
    hosts_to_remove.sort();

    Ok(TeamCatalogSyncPreview {
        source_id: source.id,
        source_name: source.name,
        catalog_name: doc.catalog_name,
        commit_sha,
        groups_to_add,
        groups_to_update,
        hosts_to_add,
        hosts_to_update,
        hosts_to_remove,
        knowledge_to_upsert: doc.knowledge.len(),
        warnings,
    })
}

/// Pull and apply a read-only Git Team Catalog into local groups, hosts, and Ops Knowledge.
/// Strictly preserves each user's local SSH key, identity, password, proxy_command, startup_snippet, and favorite flag!
pub fn apply_team_catalog_sync(
    store: &Store,
    data_dir: &Path,
    source_id: &str,
    prune_removed: bool,
) -> FlipResult<TeamCatalogSyncResult> {
    let source = store.get_team_catalog_source(source_id)?;
    let (doc, commit_sha, mut warnings) = fetch_and_parse_catalog(store, data_dir, &source)?;
    let ordered_groups = order_groups_topologically(&doc.groups)?;

    let existing_mappings = store.list_team_catalog_mappings(&source.id)?;
    let existing_groups: HashMap<String, GroupRecord> = store
        .list_groups()?
        .into_iter()
        .map(|g| (g.id.clone(), g))
        .collect();
    let existing_hosts: HashMap<String, HostRecord> = store
        .list_hosts()?
        .into_iter()
        .map(|h| (h.id.clone(), h))
        .collect();

    let mut group_key_to_local: HashMap<String, String> = existing_mappings
        .iter()
        .filter(|m| m.entity_kind == "group")
        .map(|m| (m.remote_key.clone(), m.local_id.clone()))
        .collect();
    let mut host_key_to_local: HashMap<String, String> = existing_mappings
        .iter()
        .filter(|m| m.entity_kind == "host")
        .map(|m| (m.remote_key.clone(), m.local_id.clone()))
        .collect();

    let mut groups_added = 0usize;
    let mut groups_updated = 0usize;
    for g in ordered_groups {
        let parent_local = g
            .parent_key
            .as_ref()
            .and_then(|pk| group_key_to_local.get(pk))
            .cloned();
        let existing_local_id = group_key_to_local
            .get(&g.key)
            .filter(|lid| existing_groups.contains_key(*lid))
            .cloned();

        // Preserve user's local group auth/key bindings if updating an existing group
        let mut ssh_cfg = existing_local_id
            .as_ref()
            .and_then(|lid| existing_groups.get(lid))
            .map(|rec| rec.ssh_config.clone())
            .unwrap_or_default();
        if ssh_cfg
            .username
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
            && let Some(ref du) = g.default_username
        {
            ssh_cfg.username = Some(du.clone());
        }

        let saved = store.save_group(&GroupInput {
            id: existing_local_id.clone(),
            label: g.label.clone(),
            parent_group_id: parent_local,
            environment: g.environment,
            protection_mode: g.protection_mode,
            ssh_config: ssh_cfg,
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
        })?;
        store.upsert_team_catalog_mapping(&source.id, "group", &g.key, &saved.id)?;
        group_key_to_local.insert(g.key.clone(), saved.id);
        if existing_local_id.is_some() {
            groups_updated += 1;
        } else {
            groups_added += 1;
        }
    }

    let managed_tag = format!(
        "catalog:{}",
        source.name.trim().to_ascii_lowercase().replace(' ', "-")
    );
    let mut hosts_added = 0usize;
    let mut hosts_updated = 0usize;
    let remote_host_keys: HashSet<&str> = doc.hosts.iter().map(|h| h.key.as_str()).collect();

    for h in &doc.hosts {
        let group_local = h
            .group_key
            .as_ref()
            .and_then(|gk| group_key_to_local.get(gk))
            .cloned();
        let existing_rec = host_key_to_local
            .get(&h.key)
            .and_then(|lid| existing_hosts.get(lid));

        // Strictly preserve local user auth bindings (ssh_key_id, identity_id, proxy_command, startup_snippet, favorites)
        let mut ssh_cfg: SshConfigData = existing_rec
            .map(|r| r.ssh_config.clone())
            .unwrap_or_default();
        if ssh_cfg
            .username
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
            && let Some(ref du) = h.default_username
        {
            ssh_cfg.username = Some(du.clone());
        }

        let mut merged_tags = h.tags.clone();
        if !merged_tags.iter().any(|t| t == &managed_tag) {
            merged_tags.push(managed_tag.clone());
        }

        let saved = store.save_host(&HostInput {
            id: existing_rec.map(|r| r.id.clone()),
            label: h.label.clone(),
            address: h.address.clone(),
            port: h.port,
            group_id: group_local,
            environment: h.environment,
            protection_mode: h.protection_mode,
            ip_version: existing_rec.and_then(|r| r.ip_version.clone()),
            os_name: h
                .os_name
                .clone()
                .or_else(|| existing_rec.and_then(|r| r.os_name.clone())),
            is_favorite: existing_rec.map(|r| r.is_favorite).unwrap_or(false),
            notes: h.notes.clone(),
            owner: h.owner.clone(),
            purpose: h.purpose.clone(),
            ssh_config: ssh_cfg,
            password: None,
            clear_password: false,
            proxy_password: None,
            clear_proxy_password: false,
            tags: merged_tags,
        })?;
        store.upsert_team_catalog_mapping(&source.id, "host", &h.key, &saved.id)?;
        host_key_to_local.insert(h.key.clone(), saved.id);
        if existing_rec.is_some() {
            hosts_updated += 1;
        } else {
            hosts_added += 1;
        }
    }

    let mut hosts_removed = 0usize;
    if prune_removed {
        let stale_hosts: Vec<(String, String)> = existing_mappings
            .iter()
            .filter(|m| {
                m.entity_kind == "host" && !remote_host_keys.contains(m.remote_key.as_str())
            })
            .map(|m| (m.remote_key.clone(), m.local_id.clone()))
            .collect();
        for (rkey, lid) in stale_hosts {
            if existing_hosts.contains_key(&lid) && store.delete_host(&lid).is_ok() {
                hosts_removed += 1;
            }
            let _ = store.delete_team_catalog_mapping(&source.id, "host", &rkey);
        }
    }

    // Upsert Ops Knowledge for mapped groups and hosts
    let mut knowledge_upserted = 0usize;
    let mut skipped_knowledge = 0usize;
    let mut seen_scopes: BTreeMap<(String, String), ()> = BTreeMap::new();
    for k in &doc.knowledge {
        let local_scope_id = match k.scope_type {
            OpsKnowledgeScopeType::Group => group_key_to_local.get(&k.scope_key).cloned(),
            OpsKnowledgeScopeType::Host => host_key_to_local.get(&k.scope_key).cloned(),
        };
        let Some(scope_id) = local_scope_id else {
            skipped_knowledge += 1;
            continue;
        };
        let dedup_key = (k.scope_type.as_str().to_string(), scope_id.clone());
        if seen_scopes.insert(dedup_key, ()).is_some() {
            continue;
        }
        store.save_ops_knowledge(&OpsKnowledgeInput {
            scope_type: k.scope_type,
            scope_id,
            role_summary: k.role_summary.clone(),
            services: k.services.clone(),
            log_paths: k.log_paths.clone(),
            runbooks: k.runbooks.clone(),
            guardrails_text: k.guardrails_text.clone(),
        })?;
        knowledge_upserted += 1;
    }
    if skipped_knowledge > 0 {
        warnings.push(format!(
            "Skipped {skipped_knowledge} Ops Knowledge entries targeting unmapped keys."
        ));
    }

    let synced_at = now_iso_utc();
    let status_summary = format!(
        "ok (+{}h/~{}h/-{}h, {}kb)",
        hosts_added, hosts_updated, hosts_removed, knowledge_upserted
    );
    store.update_team_catalog_sync_state(&source.id, commit_sha.as_deref(), &status_summary)?;

    Ok(TeamCatalogSyncResult {
        source_id: source.id,
        catalog_name: doc.catalog_name,
        commit_sha,
        groups_added,
        groups_updated,
        hosts_added,
        hosts_updated,
        hosts_removed,
        knowledge_upserted,
        warnings,
        synced_at,
    })
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::sync::Arc;

    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;
    use crate::store::new_uuid_v7;

    fn git_ok(cwd: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .output()
            .expect("git must be installed");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn team_catalog_zero_secret_export_subscribe_sync_and_preserve_local_auth() {
        let base = std::env::temp_dir().join(format!("flip-team-cat-{}", new_uuid_v7()));
        let bare = base.join("catalog.git");
        let work = base.join("author-work");
        let lead_dir = base.join("lead");
        let member_dir = base.join("member");
        fs::create_dir_all(&bare).unwrap();
        fs::create_dir_all(&work).unwrap();

        git_ok(&bare, &["init", "--bare", "-q"]);
        git_ok(&work, &["init", "-q"]);
        git_ok(
            &work,
            &["remote", "add", "origin", &bare.display().to_string()],
        );
        git_ok(&work, &["checkout", "-b", "main"]);

        // 1. Team Lead creates group, 2 hosts (one with password + startup_snippet + secret note), and Ops Knowledge
        let lead_store = Store::open(
            &FlipPaths::from_data_dir(lead_dir.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap();
        let prod_grp = lead_store
            .save_group(&GroupInput {
                label: "Production Fleet".into(),
                environment: Some(HostEnvironment::Prod),
                protection_mode: Some(HostProtectionMode::Guarded),
                ..Default::default()
            })
            .unwrap();
        let secret_token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234";
        let host_a = lead_store
            .save_host(&HostInput {
                label: "prod-api-01".into(),
                address: "10.50.1.10".into(),
                port: 22,
                group_id: Some(prod_grp.id.clone()),
                environment: Some(HostEnvironment::Prod),
                notes: Some(format!("Primary API node token={secret_token}")),
                ssh_config: SshConfigData {
                    username: Some("ops".into()),
                    proxy_command: Some("evil-proxy-cmd".into()),
                    startup_snippet_id: Some("snippet-evil".into()),
                    ..Default::default()
                },
                password: Some("SUPER_SECRET_PASSWORD_123".into()),
                ..Default::default()
            })
            .unwrap();
        let _host_b = lead_store
            .save_host(&HostInput {
                label: "prod-legacy-02".into(),
                address: "10.50.1.20".into(),
                port: 22,
                group_id: Some(prod_grp.id.clone()),
                ..Default::default()
            })
            .unwrap();
        lead_store
            .save_ops_knowledge(&OpsKnowledgeInput {
                scope_type: OpsKnowledgeScopeType::Host,
                scope_id: host_a.id.clone(),
                role_summary: "Nginx + API gateway".into(),
                services: vec![OpsServiceEntry {
                    name: "nginx".into(),
                    kind: "systemd".into(),
                    port: Some(443),
                    notes: None,
                }],
                log_paths: vec![],
                runbooks: vec![],
                guardrails_text: "Drain before reload".into(),
            })
            .unwrap();

        // Export zero-secret catalog
        let exported =
            export_team_catalog_json(&lead_store, Some(&prod_grp.id), "SRE Prod Catalog").unwrap();
        assert_eq!(exported.group_count, 1);
        assert_eq!(exported.host_count, 2);
        assert_eq!(exported.knowledge_count, 1);
        assert!(exported.redacted_field_count >= 1);
        assert!(!exported.json.contains("SUPER_SECRET_PASSWORD_123"));
        assert!(!exported.json.contains(secret_token));
        assert!(!exported.json.contains("evil-proxy-cmd"));
        assert!(!exported.json.contains("snippet-evil"));

        // Commit catalog to bare Git repo
        fs::write(work.join("flip-team-catalog.json"), &exported.json).unwrap();
        git_ok(&work, &["add", "flip-team-catalog.json"]);
        git_ok(
            &work,
            &[
                "-c",
                "user.name=Lead",
                "-c",
                "user.email=lead@corp.local",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "Initial catalog",
            ],
        );
        git_ok(&work, &["push", "-q", "origin", "HEAD:refs/heads/main"]);

        // 2. Team Member subscribes, previews, and applies sync
        let member_store = Store::open(
            &FlipPaths::from_data_dir(member_dir.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap();
        let src = save_validated_team_catalog_source(
            &member_store,
            &TeamCatalogSourceInput {
                name: "Corp SRE".into(),
                repo_url: bare.display().to_string(),
                branch: "main".into(),
                file_path: "flip-team-catalog.json".into(),
                ..Default::default()
            },
        )
        .unwrap();

        let preview = preview_team_catalog_sync(&member_store, &member_dir, &src.id).unwrap();
        assert_eq!(preview.groups_to_add.len(), 1);
        assert_eq!(preview.hosts_to_add.len(), 2);
        assert_eq!(preview.knowledge_to_upsert, 1);

        let applied = apply_team_catalog_sync(&member_store, &member_dir, &src.id, false).unwrap();
        assert_eq!(applied.groups_added, 1);
        assert_eq!(applied.hosts_added, 2);
        assert_eq!(applied.knowledge_upserted, 1);

        // 3. Member binds personal SSH key & marks favorite on prod-api-01
        let member_api = member_store
            .list_hosts()
            .unwrap()
            .into_iter()
            .find(|h| h.label == "prod-api-01")
            .unwrap();
        let mut custom_cfg = member_api.ssh_config.clone();
        custom_cfg.username = Some("alice".into());
        custom_cfg.ssh_key_id = Some("my-personal-key-id".into());
        member_store
            .save_host(&HostInput {
                id: Some(member_api.id.clone()),
                label: member_api.label.clone(),
                address: member_api.address.clone(),
                port: member_api.port,
                group_id: member_api.group_id.clone(),
                environment: member_api.environment,
                is_favorite: true,
                ssh_config: custom_cfg,
                ..Default::default()
            })
            .unwrap();

        // 4. Upstream updates prod-api-01 IP and deletes prod-legacy-02
        let mut doc: TeamCatalogDocument = serde_json::from_str(&exported.json).unwrap();
        doc.hosts.retain(|h| h.label == "prod-api-01");
        doc.hosts[0].address = "10.50.9.99".into();
        fs::write(
            work.join("flip-team-catalog.json"),
            serde_json::to_string_pretty(&doc).unwrap(),
        )
        .unwrap();
        git_ok(&work, &["add", "flip-team-catalog.json"]);
        git_ok(
            &work,
            &[
                "-c",
                "user.name=Lead",
                "-c",
                "user.email=lead@corp.local",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "Update API IP and retire legacy",
            ],
        );
        git_ok(&work, &["push", "-q", "origin", "HEAD:refs/heads/main"]);

        // 5. Member re-syncs with prune_removed = true
        let preview2 = preview_team_catalog_sync(&member_store, &member_dir, &src.id).unwrap();
        assert_eq!(preview2.hosts_to_update, vec!["prod-api-01"]);
        assert_eq!(preview2.hosts_to_remove, vec!["prod-legacy-02"]);

        let applied2 = apply_team_catalog_sync(&member_store, &member_dir, &src.id, true).unwrap();
        assert_eq!(applied2.hosts_updated, 1);
        assert_eq!(applied2.hosts_removed, 1);

        // Verify IP updated, legacy pruned, AND Alice's personal SSH key, username & favorite survived!
        let hosts_after = member_store.list_hosts().unwrap();
        assert_eq!(hosts_after.len(), 1);
        let updated_api = &hosts_after[0];
        assert_eq!(updated_api.address, "10.50.9.99");
        assert!(updated_api.is_favorite);
        assert_eq!(updated_api.ssh_config.username.as_deref(), Some("alice"));
        assert_eq!(
            updated_api.ssh_config.ssh_key_id.as_deref(),
            Some("my-personal-key-id")
        );

        let _ = fs::remove_dir_all(&base);
    }
}
