use std::collections::{BTreeMap, BTreeSet, HashMap};

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};
use crate::redact::redact_text;
use crate::store::entities::GroupRecord;
use crate::store::{Store, new_uuid_v7, now_iso_utc};

/// Maximum serialized size of a single host/group ops knowledge document (P2-6).
pub const MAX_OPS_KNOWLEDGE_BYTES: usize = 32 * 1024;
/// Maximum item count per structured list (`services`, `log_paths`, `runbooks`; P2-6).
pub const MAX_OPS_KNOWLEDGE_ITEMS: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpsKnowledgeScopeType {
    Host,
    Group,
}

impl OpsKnowledgeScopeType {
    pub fn as_str(self) -> &'static str {
        match self {
            OpsKnowledgeScopeType::Host => "host",
            OpsKnowledgeScopeType::Group => "group",
        }
    }

    pub fn parse(raw: &str) -> FlipResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "host" => Ok(Self::Host),
            "group" => Ok(Self::Group),
            other => Err(FlipError::InvalidArgument(format!(
                "invalid ops knowledge scopeType '{other}'; expected 'host' or 'group'"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OpsKnowledgeSource {
    Host,
    Group {
        #[serde(rename = "groupId")]
        group_id: String,
        #[serde(rename = "groupPath")]
        group_path: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpsServiceEntry {
    pub name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpsLogPathEntry {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpsRunbookEntry {
    pub title: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// UI/documentation hint ONLY — NEVER grants any security or approval exemption!
    #[serde(default)]
    pub readonly_hint: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpsKnowledgeRecord {
    pub id: String,
    pub scope_type: OpsKnowledgeScopeType,
    pub scope_id: String,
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
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpsKnowledgeInput {
    pub scope_type: OpsKnowledgeScopeType,
    pub scope_id: String,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedOpsTextLayer {
    pub source: OpsKnowledgeSource,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedOpsServiceEntry {
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub source: OpsKnowledgeSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedOpsLogPathEntry {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub source: OpsKnowledgeSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedOpsRunbookEntry {
    pub title: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// UI/documentation hint ONLY — NEVER grants any security or approval exemption!
    pub readonly_hint: bool,
    pub source: OpsKnowledgeSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedHostOpsKnowledge {
    pub host_id: String,
    pub host_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_path: Option<String>,
    pub role_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_summary_source: Option<OpsKnowledgeSource>,
    #[serde(default)]
    pub ancestor_role_summaries: Vec<ResolvedOpsTextLayer>,
    pub guardrails_text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardrails_source: Option<OpsKnowledgeSource>,
    #[serde(default)]
    pub ancestor_guardrails: Vec<ResolvedOpsTextLayer>,
    #[serde(default)]
    pub services: Vec<ResolvedOpsServiceEntry>,
    #[serde(default)]
    pub log_paths: Vec<ResolvedOpsLogPathEntry>,
    #[serde(default)]
    pub runbooks: Vec<ResolvedOpsRunbookEntry>,
    pub has_own_knowledge: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

/// Normalize, validate capacity ceilings (32 KiB / 50 items per array), and block any suspected
/// credentials using `crate::redact::redact_text` BEFORE persistence (P2-6).
pub fn validate_and_normalize_ops_knowledge(
    input: &OpsKnowledgeInput,
) -> FlipResult<OpsKnowledgeInput> {
    let scope_id = input.scope_id.trim().to_string();
    if scope_id.is_empty() {
        return Err(FlipError::InvalidArgument(
            "ops knowledge scopeId cannot be empty".into(),
        ));
    }

    let services: Vec<OpsServiceEntry> = input
        .services
        .iter()
        .filter(|s| !s.name.trim().is_empty())
        .map(|s| OpsServiceEntry {
            name: s.name.trim().to_string(),
            kind: s.kind.trim().to_string(),
            port: s.port,
            notes: s
                .notes
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string),
        })
        .collect();
    if services.len() > MAX_OPS_KNOWLEDGE_ITEMS {
        return Err(FlipError::InvalidArgument(format!(
            "ops knowledge services exceeds limit ({} > {MAX_OPS_KNOWLEDGE_ITEMS})",
            services.len()
        )));
    }

    let log_paths: Vec<OpsLogPathEntry> = input
        .log_paths
        .iter()
        .filter(|l| !l.path.trim().is_empty())
        .map(|l| OpsLogPathEntry {
            path: l.path.trim().to_string(),
            description: l
                .description
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string),
        })
        .collect();
    if log_paths.len() > MAX_OPS_KNOWLEDGE_ITEMS {
        return Err(FlipError::InvalidArgument(format!(
            "ops knowledge logPaths exceeds limit ({} > {MAX_OPS_KNOWLEDGE_ITEMS})",
            log_paths.len()
        )));
    }

    let runbooks: Vec<OpsRunbookEntry> = input
        .runbooks
        .iter()
        .filter(|r| !r.title.trim().is_empty() && !r.command.trim().is_empty())
        .map(|r| OpsRunbookEntry {
            title: r.title.trim().to_string(),
            command: r.command.trim().to_string(),
            description: r
                .description
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string),
            readonly_hint: r.readonly_hint,
        })
        .collect();
    if runbooks.len() > MAX_OPS_KNOWLEDGE_ITEMS {
        return Err(FlipError::InvalidArgument(format!(
            "ops knowledge runbooks exceeds limit ({} > {MAX_OPS_KNOWLEDGE_ITEMS})",
            runbooks.len()
        )));
    }

    let normalized = OpsKnowledgeInput {
        scope_type: input.scope_type,
        scope_id,
        role_summary: input.role_summary.trim().to_string(),
        services,
        log_paths,
        runbooks,
        guardrails_text: input.guardrails_text.trim().to_string(),
    };

    let serialized = serde_json::to_vec(&normalized)
        .map_err(|e| FlipError::Storage(format!("serialize ops knowledge failed: {e}")))?;
    if serialized.len() > MAX_OPS_KNOWLEDGE_BYTES {
        return Err(FlipError::InvalidArgument(format!(
            "ops knowledge payload ({} bytes) exceeds maximum size ({MAX_OPS_KNOWLEDGE_BYTES} bytes)",
            serialized.len()
        )));
    }

    // Secret scan across all free-text fields via unified `crate::redact::redact_text`
    let mut scan_buf = String::new();
    scan_buf.push_str(&normalized.role_summary);
    scan_buf.push('\n');
    scan_buf.push_str(&normalized.guardrails_text);
    scan_buf.push('\n');
    for s in &normalized.services {
        scan_buf.push_str(&s.name);
        scan_buf.push(' ');
        scan_buf.push_str(&s.kind);
        if let Some(ref n) = s.notes {
            scan_buf.push(' ');
            scan_buf.push_str(n);
        }
        scan_buf.push('\n');
    }
    for l in &normalized.log_paths {
        scan_buf.push_str(&l.path);
        if let Some(ref d) = l.description {
            scan_buf.push(' ');
            scan_buf.push_str(d);
        }
        scan_buf.push('\n');
    }
    for r in &normalized.runbooks {
        scan_buf.push_str(&r.title);
        scan_buf.push('\n');
        scan_buf.push_str(&r.command);
        if let Some(ref d) = r.description {
            scan_buf.push('\n');
            scan_buf.push_str(d);
        }
        scan_buf.push('\n');
    }

    let redaction = redact_text(&scan_buf, &[]);
    if !redaction.hits.is_empty() {
        let mut categories: BTreeSet<String> = BTreeSet::new();
        for hit in &redaction.hits {
            categories.insert(hit.kind.clone());
        }
        let cats: Vec<String> = categories.into_iter().collect();
        return Err(FlipError::PolicyDenied {
            code: "OPS_KNOWLEDGE_SECRET_BLOCKED".into(),
            stage: "ops_knowledge_save".into(),
            message: format!(
                "Ops knowledge contains suspected secret(s) [{}]; remove plaintext credentials before saving",
                cats.join(", ")
            ),
        });
    }

    Ok(normalized)
}

/// Defensive redaction pass applied before returning resolved host knowledge to MCP clients or AI handoffs.
pub fn redact_resolved_host_knowledge(k: &mut ResolvedHostOpsKnowledge) {
    let clean = |s: &str| redact_text(s, &[]).redacted_text;
    k.role_summary = clean(&k.role_summary);
    k.guardrails_text = clean(&k.guardrails_text);
    for a in &mut k.ancestor_role_summaries {
        a.text = clean(&a.text);
    }
    for a in &mut k.ancestor_guardrails {
        a.text = clean(&a.text);
    }
    for s in &mut k.services {
        s.name = clean(&s.name);
        s.kind = clean(&s.kind);
        if let Some(ref mut n) = s.notes {
            *n = clean(n);
        }
    }
    for l in &mut k.log_paths {
        l.path = clean(&l.path);
        if let Some(ref mut d) = l.description {
            *d = clean(d);
        }
    }
    for r in &mut k.runbooks {
        r.title = clean(&r.title);
        r.command = clean(&r.command);
        if let Some(ref mut d) = r.description {
            *d = clean(d);
        }
    }
}

fn parse_knowledge_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<OpsKnowledgeRecord> {
    let scope_raw: String = r.get(1)?;
    let scope_type = match scope_raw.as_str() {
        "group" => OpsKnowledgeScopeType::Group,
        _ => OpsKnowledgeScopeType::Host,
    };
    let services_raw: String = r.get(4)?;
    let log_paths_raw: String = r.get(5)?;
    let runbooks_raw: String = r.get(6)?;
    Ok(OpsKnowledgeRecord {
        id: r.get(0)?,
        scope_type,
        scope_id: r.get(2)?,
        role_summary: r.get(3)?,
        services: serde_json::from_str(&services_raw).unwrap_or_default(),
        log_paths: serde_json::from_str(&log_paths_raw).unwrap_or_default(),
        runbooks: serde_json::from_str(&runbooks_raw).unwrap_or_default(),
        guardrails_text: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

impl Store {
    pub fn get_ops_knowledge(
        &self,
        scope_type: OpsKnowledgeScopeType,
        scope_id: &str,
    ) -> FlipResult<Option<OpsKnowledgeRecord>> {
        let conn = self.conn_lock();
        conn.query_row(
            "SELECT id, scope_type, scope_id, role_summary, services_json, log_paths_json, runbooks_json, guardrails_text, updated_at
             FROM ops_knowledge WHERE scope_type = ?1 AND scope_id = ?2",
            params![scope_type.as_str(), scope_id],
            parse_knowledge_row,
        )
        .optional()
        .map_err(|e| FlipError::Storage(e.to_string()))
    }

    pub fn list_all_ops_knowledge(&self) -> FlipResult<Vec<OpsKnowledgeRecord>> {
        let conn = self.conn_lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, scope_type, scope_id, role_summary, services_json, log_paths_json, runbooks_json, guardrails_text, updated_at
                 FROM ops_knowledge ORDER BY scope_type ASC, scope_id ASC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], parse_knowledge_row)
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn save_ops_knowledge(&self, input: &OpsKnowledgeInput) -> FlipResult<OpsKnowledgeRecord> {
        let norm = validate_and_normalize_ops_knowledge(input)?;
        // Verify referenced host/group exists
        match norm.scope_type {
            OpsKnowledgeScopeType::Host => {
                let _ = self.get_host(&norm.scope_id)?;
            }
            OpsKnowledgeScopeType::Group => {
                let exists = self.list_groups()?.iter().any(|g| g.id == norm.scope_id);
                if !exists {
                    return Err(FlipError::NotFound(format!(
                        "group not found: {}",
                        norm.scope_id
                    )));
                }
            }
        }

        let services_json =
            serde_json::to_string(&norm.services).map_err(|e| FlipError::Storage(e.to_string()))?;
        let log_paths_json = serde_json::to_string(&norm.log_paths)
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let runbooks_json =
            serde_json::to_string(&norm.runbooks).map_err(|e| FlipError::Storage(e.to_string()))?;
        let now = now_iso_utc();
        let new_id = new_uuid_v7();

        {
            let conn = self.conn_lock();
            conn.execute(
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
                    updated_at = excluded.updated_at",
                params![
                    new_id,
                    norm.scope_type.as_str(),
                    norm.scope_id,
                    norm.role_summary,
                    services_json,
                    log_paths_json,
                    runbooks_json,
                    norm.guardrails_text,
                    now,
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        self.get_ops_knowledge(norm.scope_type, &norm.scope_id)?
            .ok_or_else(|| FlipError::Storage("failed to reload saved ops knowledge".into()))
    }

    pub fn delete_ops_knowledge(
        &self,
        scope_type: OpsKnowledgeScopeType,
        scope_id: &str,
    ) -> FlipResult<()> {
        let conn = self.conn_lock();
        conn.execute(
            "DELETE FROM ops_knowledge WHERE scope_type = ?1 AND scope_id = ?2",
            params![scope_type.as_str(), scope_id],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Resolve merged host ops knowledge walking Root Group -> Child Group -> Host (P2-6):
    /// - `role_summary` / `guardrails_text`: closer non-empty layer overrides parent (ancestors preserved)
    /// - `services`: keyed by `(name.to_lowercase(), kind.to_lowercase())`
    /// - `log_paths`: keyed by `path`
    /// - `runbooks`: keyed by `title`
    pub fn resolve_host_ops_knowledge(
        &self,
        host_id: &str,
    ) -> FlipResult<ResolvedHostOpsKnowledge> {
        let host = self.get_host(host_id)?;
        let groups: BTreeMap<String, GroupRecord> = self
            .list_groups()?
            .into_iter()
            .map(|g| (g.id.clone(), g))
            .collect();

        // Build ancestor group chain from leaf up to root, with cycle protection
        let mut chain_rev: Vec<GroupRecord> = Vec::new();
        let mut cur_gid = host.group_id.clone();
        let mut seen = BTreeSet::new();
        while let Some(gid) = cur_gid {
            if !seen.insert(gid.clone()) {
                break;
            }
            if let Some(g) = groups.get(&gid) {
                chain_rev.push(g.clone());
                cur_gid = g.parent_group_id.clone();
            } else {
                break;
            }
        }
        chain_rev.reverse(); // Now Root -> ... -> Leaf group

        let mut layers: Vec<(OpsKnowledgeSource, OpsKnowledgeRecord)> = Vec::new();
        let mut path_parts: Vec<String> = Vec::new();
        for g in &chain_rev {
            path_parts.push(g.label.clone());
            let gpath = path_parts.join("/");
            if let Some(rec) = self.get_ops_knowledge(OpsKnowledgeScopeType::Group, &g.id)? {
                layers.push((
                    OpsKnowledgeSource::Group {
                        group_id: g.id.clone(),
                        group_path: gpath,
                    },
                    rec,
                ));
            }
        }
        let host_group_path = if path_parts.is_empty() {
            None
        } else {
            Some(path_parts.join("/"))
        };

        let host_rec = self.get_ops_knowledge(OpsKnowledgeScopeType::Host, &host.id)?;
        let has_own_knowledge = host_rec.is_some();
        let mut latest_updated: Option<String> = None;
        if let Some(rec) = host_rec {
            layers.push((OpsKnowledgeSource::Host, rec));
        }

        let mut role_summary = String::new();
        let mut role_summary_source: Option<OpsKnowledgeSource> = None;
        let mut ancestor_role_summaries: Vec<ResolvedOpsTextLayer> = Vec::new();

        let mut guardrails_text = String::new();
        let mut guardrails_source: Option<OpsKnowledgeSource> = None;
        let mut ancestor_guardrails: Vec<ResolvedOpsTextLayer> = Vec::new();

        let mut services_order: Vec<(String, String)> = Vec::new();
        let mut services_map: HashMap<(String, String), ResolvedOpsServiceEntry> = HashMap::new();

        let mut logs_order: Vec<String> = Vec::new();
        let mut logs_map: HashMap<String, ResolvedOpsLogPathEntry> = HashMap::new();

        let mut runbooks_order: Vec<String> = Vec::new();
        let mut runbooks_map: HashMap<String, ResolvedOpsRunbookEntry> = HashMap::new();

        for (source, rec) in layers {
            if latest_updated
                .as_ref()
                .is_none_or(|prev| rec.updated_at > *prev)
            {
                latest_updated = Some(rec.updated_at.clone());
            }

            if !rec.role_summary.trim().is_empty() {
                if !role_summary.is_empty()
                    && let Some(prev_src) = role_summary_source.take()
                {
                    ancestor_role_summaries.push(ResolvedOpsTextLayer {
                        source: prev_src,
                        text: std::mem::take(&mut role_summary),
                    });
                }
                role_summary = rec.role_summary.trim().to_string();
                role_summary_source = Some(source.clone());
            }

            if !rec.guardrails_text.trim().is_empty() {
                if !guardrails_text.is_empty()
                    && let Some(prev_src) = guardrails_source.take()
                {
                    ancestor_guardrails.push(ResolvedOpsTextLayer {
                        source: prev_src,
                        text: std::mem::take(&mut guardrails_text),
                    });
                }
                guardrails_text = rec.guardrails_text.trim().to_string();
                guardrails_source = Some(source.clone());
            }

            for s in rec.services {
                let key = (
                    s.name.trim().to_ascii_lowercase(),
                    s.kind.trim().to_ascii_lowercase(),
                );
                if !services_map.contains_key(&key) {
                    services_order.push(key.clone());
                }
                services_map.insert(
                    key,
                    ResolvedOpsServiceEntry {
                        name: s.name,
                        kind: s.kind,
                        port: s.port,
                        notes: s.notes,
                        source: source.clone(),
                    },
                );
            }

            for l in rec.log_paths {
                let key = l.path.trim().to_string();
                if !logs_map.contains_key(&key) {
                    logs_order.push(key.clone());
                }
                logs_map.insert(
                    key,
                    ResolvedOpsLogPathEntry {
                        path: l.path,
                        description: l.description,
                        source: source.clone(),
                    },
                );
            }

            for r in rec.runbooks {
                let key = r.title.trim().to_string();
                if !runbooks_map.contains_key(&key) {
                    runbooks_order.push(key.clone());
                }
                runbooks_map.insert(
                    key,
                    ResolvedOpsRunbookEntry {
                        title: r.title,
                        command: r.command,
                        description: r.description,
                        readonly_hint: r.readonly_hint,
                        source: source.clone(),
                    },
                );
            }
        }

        let services = services_order
            .into_iter()
            .filter_map(|k| services_map.remove(&k))
            .collect();
        let log_paths = logs_order
            .into_iter()
            .filter_map(|k| logs_map.remove(&k))
            .collect();
        let runbooks = runbooks_order
            .into_iter()
            .filter_map(|k| runbooks_map.remove(&k))
            .collect();

        Ok(ResolvedHostOpsKnowledge {
            host_id: host.id,
            host_label: host.label,
            group_path: host_group_path,
            role_summary,
            role_summary_source,
            ancestor_role_summaries,
            guardrails_text,
            guardrails_source,
            ancestor_guardrails,
            services,
            log_paths,
            runbooks,
            has_own_knowledge,
            updated_at: latest_updated,
        })
    }
}
