use std::collections::{BTreeMap, HashSet};

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};
use crate::store::{McpServerRecord, Store, new_uuid_v7, now_iso_utc};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProdAccessPolicy {
    /// Default: PROD read-only allowed; PROD writes/exec ALWAYS require explicit interactive UI approval.
    #[default]
    Approve,
    /// PROD explicit read-only tools allowed; PROD write/exec/session-control tools denied.
    Readonly,
    /// All PROD hosts, groups, sessions, SFTP, forwards, resources, and PROD/unverifiable histories denied/filtered.
    Deny,
}

impl ProdAccessPolicy {
    /// Strictness ordering: `Approve (1) < Readonly (2) < Deny (3)`.
    pub fn strictness_rank(self) -> u8 {
        match self {
            ProdAccessPolicy::Approve => 1,
            ProdAccessPolicy::Readonly => 2,
            ProdAccessPolicy::Deny => 3,
        }
    }

    pub fn strictest(self, other: Self) -> Self {
        if self.strictness_rank() >= other.strictness_rank() {
            self
        } else {
            other
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTargetScopeMode {
    /// Default (backwards-compatible): all targets accessible unless excluded by denylist or PROD policy.
    #[default]
    All,
    /// Restrict client strictly to `allowed_group_ids` (including subgroups) and `allowed_host_ids`.
    Allowlist,
}

fn default_true_policy() -> bool {
    true
}

fn clean_id_list(ids: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in ids {
        let t = raw.trim();
        if !t.is_empty() && seen.insert(t.to_string()) {
            out.push(t.to_string());
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpClientPolicy {
    #[serde(default)]
    pub prod_access: ProdAccessPolicy,
    #[serde(default)]
    pub target_scope_mode: McpTargetScopeMode,
    #[serde(default)]
    pub allowed_group_ids: Vec<String>,
    #[serde(default)]
    pub allowed_host_ids: Vec<String>,
    #[serde(default)]
    pub denied_group_ids: Vec<String>,
    #[serde(default)]
    pub denied_host_ids: Vec<String>,
    /// Per-group narrowing-only overrides (`Deny > Readonly > Approve`).
    #[serde(default)]
    pub group_overrides: BTreeMap<String, ProdAccessPolicy>,
    /// Per-host narrowing-only overrides (`Deny > Readonly > Approve`).
    #[serde(default)]
    pub host_overrides: BTreeMap<String, ProdAccessPolicy>,
    /// Per-group full auto-approve allowlist (including subgroups): skips ALL command approval prompts
    /// for this client when every target matches (still obeys explicit Deny/Readonly and protection modes).
    #[serde(default)]
    pub auto_approve_group_ids: Vec<String>,
    /// Per-host full auto-approve allowlist: skips ALL command approval prompts for this client
    /// when every target matches (still obeys explicit Deny/Readonly and protection modes).
    #[serde(default)]
    pub auto_approve_host_ids: Vec<String>,
    /// Whether this client may access/open local terminal sessions (default `true`).
    #[serde(default = "default_true_policy")]
    pub allow_local_sessions: bool,
}

impl Default for McpClientPolicy {
    fn default() -> Self {
        Self {
            prod_access: ProdAccessPolicy::Approve,
            target_scope_mode: McpTargetScopeMode::All,
            allowed_group_ids: Vec::new(),
            allowed_host_ids: Vec::new(),
            denied_group_ids: Vec::new(),
            denied_host_ids: Vec::new(),
            group_overrides: BTreeMap::new(),
            host_overrides: BTreeMap::new(),
            auto_approve_group_ids: Vec::new(),
            auto_approve_host_ids: Vec::new(),
            allow_local_sessions: true,
        }
    }
}

impl McpClientPolicy {
    /// True whenever any fine-grained target restriction is active on this client.
    pub fn has_target_restrictions(&self) -> bool {
        self.target_scope_mode == McpTargetScopeMode::Allowlist
            || !self.denied_group_ids.is_empty()
            || !self.denied_host_ids.is_empty()
            || !self.group_overrides.is_empty()
            || !self.host_overrides.is_empty()
            || !self.allow_local_sessions
    }

    pub fn normalize(&mut self) {
        self.allowed_group_ids = clean_id_list(std::mem::take(&mut self.allowed_group_ids));
        self.allowed_host_ids = clean_id_list(std::mem::take(&mut self.allowed_host_ids));
        self.denied_group_ids = clean_id_list(std::mem::take(&mut self.denied_group_ids));
        self.denied_host_ids = clean_id_list(std::mem::take(&mut self.denied_host_ids));
        self.group_overrides
            .retain(|k, _| !k.trim().is_empty());
        self.host_overrides
            .retain(|k, _| !k.trim().is_empty());
        self.auto_approve_group_ids =
            clean_id_list(std::mem::take(&mut self.auto_approve_group_ids));
        self.auto_approve_host_ids =
            clean_id_list(std::mem::take(&mut self.auto_approve_host_ids));
    }

    pub fn apply_patch(&mut self, patch: McpClientPolicyPatch) {
        if let Some(v) = patch.prod_access {
            self.prod_access = v;
        }
        if let Some(v) = patch.target_scope_mode {
            self.target_scope_mode = v;
        }
        if let Some(v) = patch.allowed_group_ids {
            self.allowed_group_ids = v;
        }
        if let Some(v) = patch.allowed_host_ids {
            self.allowed_host_ids = v;
        }
        if let Some(v) = patch.denied_group_ids {
            self.denied_group_ids = v;
        }
        if let Some(v) = patch.denied_host_ids {
            self.denied_host_ids = v;
        }
        if let Some(v) = patch.group_overrides {
            self.group_overrides = v;
        }
        if let Some(v) = patch.host_overrides {
            self.host_overrides = v;
        }
        if let Some(v) = patch.auto_approve_group_ids {
            self.auto_approve_group_ids = v;
        }
        if let Some(v) = patch.auto_approve_host_ids {
            self.auto_approve_host_ids = v;
        }
        if let Some(v) = patch.allow_local_sessions {
            self.allow_local_sessions = v;
        }
        self.normalize();
    }
}

/// Partial update contract for `McpClientPolicy` (Rev.2 P1-1): updating `{ prodAccess }`
/// preserves all existing host/group allowlists, denylists, and overrides.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpClientPolicyPatch {
    #[serde(default)]
    pub prod_access: Option<ProdAccessPolicy>,
    #[serde(default)]
    pub target_scope_mode: Option<McpTargetScopeMode>,
    #[serde(default)]
    pub allowed_group_ids: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_host_ids: Option<Vec<String>>,
    #[serde(default)]
    pub denied_group_ids: Option<Vec<String>>,
    #[serde(default)]
    pub denied_host_ids: Option<Vec<String>>,
    #[serde(default)]
    pub group_overrides: Option<BTreeMap<String, ProdAccessPolicy>>,
    #[serde(default)]
    pub host_overrides: Option<BTreeMap<String, ProdAccessPolicy>>,
    #[serde(default)]
    pub auto_approve_group_ids: Option<Vec<String>>,
    #[serde(default)]
    pub auto_approve_host_ids: Option<Vec<String>>,
    #[serde(default)]
    pub allow_local_sessions: Option<bool>,
    /// Explicit admin confirmation required to overwrite a previously corrupted `policy_json`.
    #[serde(default)]
    pub reset_corrupted: Option<bool>,
}

/// Distinguish legacy absent/empty JSON (`NULL` / `""` / `{}`) from corrupted policy JSON (fail-closed!).
fn parse_stored_client_policy(raw: Option<String>) -> (McpClientPolicy, bool) {
    let Some(s) = raw else {
        return (McpClientPolicy::default(), false);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return (McpClientPolicy::default(), false);
    }
    match serde_json::from_str::<McpClientPolicy>(trimmed) {
        Ok(mut p) => {
            p.normalize();
            (p, false)
        }
        Err(_) => (McpClientPolicy::default(), true),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpClientRecord {
    pub id: String,
    pub client_name: String,
    pub client_fingerprint: String,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub policy: McpClientPolicy,
    /// True if persisted `policy_json` failed to deserialize; policy engine fails closed until repaired.
    #[serde(default)]
    pub policy_corrupted: bool,
    pub granted_at: String,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
}

pub const MAX_AUDIT_LOG_ROWS: usize = 2000;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpAuditChangeStats {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_path: Option<String>,
    #[serde(default)]
    pub files_changed: usize,
    #[serde(default)]
    pub added_lines: usize,
    #[serde(default)]
    pub removed_lines: usize,
    #[serde(default)]
    pub replacements: usize,
    #[serde(default)]
    pub bytes_written: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpAuditLogRecord {
    pub id: String,
    pub ts: String,
    pub client_id: String,
    pub tool: String,
    pub params_summary: String,
    pub result_status: String,
    pub session_id: Option<String>,
    /// `"mcp"` | `"builtin_ai"` | `"human_takeover"` (Schema v8).
    #[serde(default = "default_actor_kind")]
    pub actor_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(default)]
    pub target_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_outcome: Option<String>,
    /// `"succeeded"` | `"partial_failure"` | `"outcome_unknown"` | `"pending_verify"` |
    /// `"rollback_failed"` | `"failed"` | `"denied"` | `"timed_out"` (Schema v8 / P2-4).
    #[serde(default = "default_execution_outcome")]
    pub execution_outcome: String,
    #[serde(default)]
    pub failed_host_count: usize,
    #[serde(default)]
    pub unknown_host_count: usize,
    #[serde(default)]
    pub pending_verify_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_stats: Option<McpAuditChangeStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_id: Option<String>,
    #[serde(default)]
    pub pending_verify_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default)]
    pub private_session: bool,
    /// Ephemeral UI hint populated from run-scoped `RuntimeDiffStore` (never persisted to SQLite).
    #[serde(default)]
    pub has_runtime_diff: bool,
}

fn default_actor_kind() -> String {
    "mcp".into()
}

fn default_execution_outcome() -> String {
    "succeeded".into()
}

#[derive(Debug, Clone, Default)]
pub struct McpAuditInsert {
    pub actor_kind: String,
    pub client_id: String,
    pub client_name: Option<String>,
    pub tool: String,
    pub params_summary: String,
    pub result_status: String,
    pub session_id: Option<String>,
    pub target_hosts: Vec<String>,
    pub max_env: Option<String>,
    pub approval_outcome: Option<String>,
    pub execution_outcome: Option<String>,
    pub failed_host_count: usize,
    pub unknown_host_count: usize,
    pub pending_verify_count: usize,
    pub duration_ms: Option<u64>,
    pub change_stats: Option<McpAuditChangeStats>,
    pub rollback_id: Option<String>,
    pub pending_verify_ids: Vec<String>,
    pub error_code: Option<String>,
    pub private_session: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpAuditQueryFilter {
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub actor_kind: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub execution_outcome: Option<String>,
    #[serde(default)]
    pub max_env: Option<String>,
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub search: Option<String>,
}

pub fn infer_execution_outcome(result_status: &str) -> String {
    if result_status == "ok" {
        "succeeded".into()
    } else if result_status.starts_with("denied:") {
        "denied".into()
    } else if result_status.contains("TIMEOUT") {
        "timed_out".into()
    } else {
        "failed".into()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerInput {
    pub id: Option<String>,
    pub name: String,
    pub transport: String, // "stdio" | "streamable_http"
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    /// Key-value map where sensitive values MUST be `${secret:NAME}` references (never plaintext!).
    #[serde(default)]
    pub env_refs: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub auth_ref: Option<String>,
    #[serde(default)]
    pub enabled: bool,
}

impl Store {
    // ---- MCP Clients (Authorized External AI Clients) ----

    pub fn list_mcp_clients(&self) -> FlipResult<Vec<McpClientRecord>> {
        let conn = self.conn_lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, client_name, client_fingerprint, scopes_json, policy_json, granted_at, last_used_at, revoked_at
                 FROM mcp_clients ORDER BY granted_at DESC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                let scopes_raw: String = r.get(3)?;
                let policy_raw: Option<String> = r.get(4)?;
                let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();
                let (policy, policy_corrupted) = parse_stored_client_policy(policy_raw);
                Ok(McpClientRecord {
                    id: r.get(0)?,
                    client_name: r.get(1)?,
                    client_fingerprint: r.get(2)?,
                    scopes,
                    policy,
                    policy_corrupted,
                    granted_at: r.get(5)?,
                    last_used_at: r.get(6)?,
                    revoked_at: r.get(7)?,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn get_mcp_client_by_id(&self, client_id: &str) -> FlipResult<Option<McpClientRecord>> {
        let conn = self.conn_lock();
        conn.query_row(
            "SELECT id, client_name, client_fingerprint, scopes_json, policy_json, granted_at, last_used_at, revoked_at
             FROM mcp_clients WHERE id = ?1",
            params![client_id],
            |r| {
                let scopes_raw: String = r.get(3)?;
                let policy_raw: Option<String> = r.get(4)?;
                let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();
                let (policy, policy_corrupted) = parse_stored_client_policy(policy_raw);
                Ok(McpClientRecord {
                    id: r.get(0)?,
                    client_name: r.get(1)?,
                    client_fingerprint: r.get(2)?,
                    scopes,
                    policy,
                    policy_corrupted,
                    granted_at: r.get(5)?,
                    last_used_at: r.get(6)?,
                    revoked_at: r.get(7)?,
                })
            },
        )
        .optional()
        .map_err(|e| FlipError::Storage(e.to_string()))
    }

    pub fn get_active_mcp_client_by_fingerprint(
        &self,
        fingerprint: &str,
    ) -> FlipResult<Option<McpClientRecord>> {
        let conn = self.conn_lock();
        conn.query_row(
            "SELECT id, client_name, client_fingerprint, scopes_json, policy_json, granted_at, last_used_at, revoked_at
             FROM mcp_clients WHERE client_fingerprint = ?1 AND revoked_at IS NULL
             ORDER BY granted_at DESC LIMIT 1",
            params![fingerprint],
            |r| {
                let scopes_raw: String = r.get(3)?;
                let policy_raw: Option<String> = r.get(4)?;
                let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();
                let (policy, policy_corrupted) = parse_stored_client_policy(policy_raw);
                Ok(McpClientRecord {
                    id: r.get(0)?,
                    client_name: r.get(1)?,
                    client_fingerprint: r.get(2)?,
                    scopes,
                    policy,
                    policy_corrupted,
                    granted_at: r.get(5)?,
                    last_used_at: r.get(6)?,
                    revoked_at: r.get(7)?,
                })
            },
        )
        .optional()
        .map_err(|e| FlipError::Storage(e.to_string()))
    }

    pub fn upsert_mcp_client(
        &self,
        client_name: &str,
        fingerprint: &str,
        scopes: &[String],
    ) -> FlipResult<McpClientRecord> {
        self.upsert_mcp_client_with_policy(client_name, fingerprint, scopes, None)
    }

    pub fn upsert_mcp_client_with_policy(
        &self,
        client_name: &str,
        fingerprint: &str,
        scopes: &[String],
        explicit_policy: Option<&McpClientPolicy>,
    ) -> FlipResult<McpClientRecord> {
        let now = now_iso_utc();
        let scopes_json = serde_json::to_string(scopes)
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let existing = self.get_active_mcp_client_by_fingerprint(fingerprint)?;
        let (final_policy, final_corrupted, update_policy_col) = match explicit_policy {
            Some(p) => {
                let mut cloned = p.clone();
                cloned.normalize();
                (cloned, false, true)
            }
            None => match existing.as_ref() {
                Some(ex) => (ex.policy.clone(), ex.policy_corrupted, false),
                None => (McpClientPolicy::default(), false, true),
            },
        };
        let policy_json = serde_json::to_string(&final_policy)
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let id = existing.map(|c| c.id).unwrap_or_else(new_uuid_v7);
        {
            let conn = self.conn_lock();
            if update_policy_col {
                conn.execute(
                    "INSERT INTO mcp_clients (id, client_name, client_fingerprint, scopes_json, policy_json, granted_at, last_used_at, revoked_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, NULL)
                     ON CONFLICT(id) DO UPDATE SET
                       client_name = excluded.client_name,
                       scopes_json = excluded.scopes_json,
                       policy_json = excluded.policy_json,
                       last_used_at = excluded.last_used_at,
                       revoked_at = NULL",
                    params![id, client_name.trim(), fingerprint, scopes_json, policy_json, now],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            } else {
                conn.execute(
                    "INSERT INTO mcp_clients (id, client_name, client_fingerprint, scopes_json, policy_json, granted_at, last_used_at, revoked_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, NULL)
                     ON CONFLICT(id) DO UPDATE SET
                       client_name = excluded.client_name,
                       scopes_json = excluded.scopes_json,
                       last_used_at = excluded.last_used_at,
                       revoked_at = NULL",
                    params![id, client_name.trim(), fingerprint, scopes_json, policy_json, now],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            }
        }
        Ok(McpClientRecord {
            id,
            client_name: client_name.trim().to_string(),
            client_fingerprint: fingerprint.to_string(),
            scopes: scopes.to_vec(),
            policy: final_policy,
            policy_corrupted: final_corrupted,
            granted_at: now.clone(),
            last_used_at: Some(now),
            revoked_at: None,
        })
    }

    pub fn update_mcp_client_policy(
        &self,
        client_id: &str,
        policy: &McpClientPolicy,
    ) -> FlipResult<McpClientRecord> {
        let mut normalized = policy.clone();
        normalized.normalize();
        let policy_json = serde_json::to_string(&normalized)
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        {
            let conn = self.conn_lock();
            let changed = conn
                .execute(
                    "UPDATE mcp_clients SET policy_json = ?1 WHERE id = ?2",
                    params![policy_json, client_id],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            if changed == 0 {
                return Err(FlipError::NotFound(format!(
                    "MCP client not found: {client_id}"
                )));
            }
        }
        self.get_mcp_client_by_id(client_id)?
            .ok_or_else(|| FlipError::NotFound(format!("MCP client not found: {client_id}")))
    }

    /// Merge a partial `McpClientPolicyPatch` onto the client's existing policy so updating one
    /// field (e.g. `prodAccess`) never silently erases host/group allowlists, denylists, or overrides.
    pub fn patch_mcp_client_policy(
        &self,
        client_id: &str,
        patch: McpClientPolicyPatch,
    ) -> FlipResult<McpClientRecord> {
        let existing = self
            .get_mcp_client_by_id(client_id)?
            .ok_or_else(|| FlipError::NotFound(format!("MCP client not found: {client_id}")))?;
        if existing.policy_corrupted && patch.reset_corrupted != Some(true) {
            return Err(FlipError::InvalidArgument(
                "MCP client policy JSON is corrupted; pass resetCorrupted=true to repair and overwrite".into(),
            ));
        }
        let mut next = if existing.policy_corrupted {
            McpClientPolicy::default()
        } else {
            existing.policy
        };
        next.apply_patch(patch);
        self.update_mcp_client_policy(client_id, &next)
    }

    pub fn update_mcp_client_scopes(&self, client_id: &str, scopes: &[String]) -> FlipResult<()> {
        let scopes_json = serde_json::to_string(scopes)
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let conn = self.conn_lock();
        conn.execute(
            "UPDATE mcp_clients SET scopes_json = ?1 WHERE id = ?2",
            params![scopes_json, client_id],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn revoke_mcp_client(&self, client_id: &str) -> FlipResult<()> {
        let conn = self.conn_lock();
        conn.execute(
            "UPDATE mcp_clients SET revoked_at = ?1 WHERE id = ?2",
            params![now_iso_utc(), client_id],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn touch_mcp_client_used(&self, client_id: &str) {
        let conn = self.conn_lock();
        let _ = conn.execute(
            "UPDATE mcp_clients SET last_used_at = ?1 WHERE id = ?2",
            params![now_iso_utc(), client_id],
        );
    }

    // ---- MCP Audit Log ----

    pub fn append_mcp_audit_log(
        &self,
        client_id: &str,
        tool: &str,
        params_summary: &str,
        result_status: &str,
        session_id: Option<&str>,
    ) -> FlipResult<McpAuditLogRecord> {
        let error_code = result_status
            .strip_prefix("error:")
            .or_else(|| result_status.strip_prefix("denied:"))
            .map(str::to_string);
        self.append_rich_mcp_audit_log(McpAuditInsert {
            actor_kind: "mcp".into(),
            client_id: client_id.to_string(),
            client_name: None,
            tool: tool.to_string(),
            params_summary: params_summary.to_string(),
            result_status: result_status.to_string(),
            session_id: session_id.map(str::to_string),
            error_code,
            ..Default::default()
        })
    }

    pub fn append_rich_mcp_audit_log(
        &self,
        mut entry: McpAuditInsert,
    ) -> FlipResult<McpAuditLogRecord> {
        let id = new_uuid_v7();
        let ts = now_iso_utc();
        if entry.actor_kind.trim().is_empty() {
            entry.actor_kind = "mcp".into();
        }
        let execution_outcome = entry
            .execution_outcome
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| infer_execution_outcome(&entry.result_status));

        // Enforce strict privacy skeleton (P1-5): zero target details, zero change stats, zero
        // rollback/verify pointers when private session is involved.
        let (safe_summary, target_hosts, change_stats, rollback_id, pending_verify_ids) =
            if entry.private_session {
                (
                    "[PRIVATE SESSION REDACTED]".to_string(),
                    Vec::new(),
                    None,
                    None,
                    Vec::new(),
                )
            } else {
                let summary = if entry.params_summary.len() <= super::MAX_AUDIT_ALLOWLIST_SUMMARY_BYTES
                    && entry.params_summary.starts_with('{')
                {
                    crate::redact::redact_text(&entry.params_summary, &[]).redacted_text
                } else {
                    super::redact_audit_summary(&entry.params_summary)
                };
                (
                    summary,
                    entry.target_hosts,
                    entry.change_stats,
                    entry.rollback_id,
                    entry.pending_verify_ids,
                )
            };

        let target_hosts_json = if target_hosts.is_empty() {
            None
        } else {
            Some(
                serde_json::to_string(&target_hosts)
                    .map_err(|e| FlipError::Storage(e.to_string()))?,
            )
        };
        let change_stats_json = match &change_stats {
            Some(cs) => Some(
                serde_json::to_string(cs).map_err(|e| FlipError::Storage(e.to_string()))?,
            ),
            None => None,
        };
        let pending_verify_ids_json = if pending_verify_ids.is_empty() {
            None
        } else {
            Some(
                serde_json::to_string(&pending_verify_ids)
                    .map_err(|e| FlipError::Storage(e.to_string()))?,
            )
        };

        let conn = self.conn_lock();
        conn.execute(
            "INSERT INTO mcp_audit_log (
                id, ts, client_id, tool, params_summary, result_status, session_id,
                actor_kind, client_name, target_hosts_json, max_env, approval_outcome,
                execution_outcome, failed_host_count, unknown_host_count, pending_verify_count,
                duration_ms, change_stats_json, rollback_id, pending_verify_ids_json,
                error_code, private_session
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                ?8, ?9, ?10, ?11, ?12,
                ?13, ?14, ?15, ?16,
                ?17, ?18, ?19, ?20,
                ?21, ?22
             )",
            params![
                id,
                ts,
                entry.client_id,
                entry.tool,
                safe_summary,
                entry.result_status,
                entry.session_id,
                entry.actor_kind,
                entry.client_name,
                target_hosts_json,
                entry.max_env,
                entry.approval_outcome,
                execution_outcome,
                entry.failed_host_count as i64,
                entry.unknown_host_count as i64,
                entry.pending_verify_count as i64,
                entry.duration_ms.map(|d| d as i64),
                change_stats_json,
                rollback_id,
                pending_verify_ids_json,
                entry.error_code,
                if entry.private_session { 1i64 } else { 0i64 },
            ],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;

        // Rolling GC keeping newest `MAX_AUDIT_LOG_ROWS` (2,000) rows (D2)
        let _ = conn.execute(
            "DELETE FROM mcp_audit_log
             WHERE rowid NOT IN (
                 SELECT rowid FROM mcp_audit_log ORDER BY rowid DESC LIMIT ?1
             )",
            params![MAX_AUDIT_LOG_ROWS as i64],
        );

        Ok(McpAuditLogRecord {
            id,
            ts,
            client_id: entry.client_id,
            tool: entry.tool,
            params_summary: safe_summary,
            result_status: entry.result_status,
            session_id: entry.session_id,
            actor_kind: entry.actor_kind,
            client_name: entry.client_name,
            target_hosts,
            max_env: entry.max_env,
            approval_outcome: entry.approval_outcome,
            execution_outcome,
            failed_host_count: entry.failed_host_count,
            unknown_host_count: entry.unknown_host_count,
            pending_verify_count: entry.pending_verify_count,
            duration_ms: entry.duration_ms,
            change_stats,
            rollback_id,
            pending_verify_ids,
            error_code: entry.error_code,
            private_session: entry.private_session,
            has_runtime_diff: false,
        })
    }

    pub fn list_mcp_audit_logs(&self, limit: usize) -> FlipResult<Vec<McpAuditLogRecord>> {
        self.list_mcp_audit_logs_filtered(&McpAuditQueryFilter {
            limit: Some(limit),
            ..Default::default()
        })
    }

    pub fn list_mcp_audit_logs_filtered(
        &self,
        filter: &McpAuditQueryFilter,
    ) -> FlipResult<Vec<McpAuditLogRecord>> {
        let cap = filter.limit.unwrap_or(200).clamp(1, 500) as i64;
        let conn = self.conn_lock();
        let mut sql = String::from(
            "SELECT id, ts, client_id, tool, params_summary, result_status, session_id,
                    actor_kind, client_name, target_hosts_json, max_env, approval_outcome,
                    execution_outcome, failed_host_count, unknown_host_count, pending_verify_count,
                    duration_ms, change_stats_json, rollback_id, pending_verify_ids_json,
                    error_code, private_session
             FROM mcp_audit_log WHERE 1=1",
        );
        let mut bind_vals: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(ref ak) = filter.actor_kind
            && !ak.trim().is_empty()
            && ak != "all"
        {
            bind_vals.push(rusqlite::types::Value::Text(ak.trim().to_string()));
            sql.push_str(&format!(" AND actor_kind = ?{}", bind_vals.len()));
        }
        if let Some(ref cid) = filter.client_id
            && !cid.trim().is_empty()
            && cid != "all"
        {
            bind_vals.push(rusqlite::types::Value::Text(cid.trim().to_string()));
            sql.push_str(&format!(" AND client_id = ?{}", bind_vals.len()));
        }
        if let Some(ref eo) = filter.execution_outcome
            && !eo.trim().is_empty()
            && eo != "all"
        {
            bind_vals.push(rusqlite::types::Value::Text(eo.trim().to_string()));
            sql.push_str(&format!(" AND execution_outcome = ?{}", bind_vals.len()));
        }
        if let Some(ref env) = filter.max_env
            && !env.trim().is_empty()
            && env != "all"
        {
            bind_vals.push(rusqlite::types::Value::Text(env.trim().to_string()));
            sql.push_str(&format!(" AND max_env = ?{}", bind_vals.len()));
        }
        if let Some(ref tool) = filter.tool
            && !tool.trim().is_empty()
        {
            bind_vals.push(rusqlite::types::Value::Text(tool.trim().to_string()));
            sql.push_str(&format!(" AND tool = ?{}", bind_vals.len()));
        }
        if let Some(ref q) = filter.search
            && !q.trim().is_empty()
        {
            let like = format!("%{}%", q.trim());
            let idx = bind_vals.len() + 1;
            bind_vals.push(rusqlite::types::Value::Text(like));
            sql.push_str(&format!(
                " AND (tool LIKE ?{idx} OR COALESCE(client_name, client_id) LIKE ?{idx} OR params_summary LIKE ?{idx} OR COALESCE(target_hosts_json, '') LIKE ?{idx} OR COALESCE(error_code, '') LIKE ?{idx})"
            ));
        }
        bind_vals.push(rusqlite::types::Value::Integer(cap));
        sql.push_str(&format!(" ORDER BY rowid DESC LIMIT ?{}", bind_vals.len()));

        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(bind_vals.iter()), |r| {
                let result_status: String = r.get(5)?;
                let target_hosts_raw: Option<String> = r.get(9)?;
                let target_hosts: Vec<String> = target_hosts_raw
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or_default();
                let change_stats_raw: Option<String> = r.get(17)?;
                let change_stats: Option<McpAuditChangeStats> = change_stats_raw
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok());
                let pending_verify_ids_raw: Option<String> = r.get(19)?;
                let pending_verify_ids: Vec<String> = pending_verify_ids_raw
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or_default();
                let execution_outcome: String = r
                    .get::<_, Option<String>>(12)?
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| infer_execution_outcome(&result_status));
                let duration_raw: Option<i64> = r.get(16)?;
                Ok(McpAuditLogRecord {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    client_id: r.get(2)?,
                    tool: r.get(3)?,
                    params_summary: r.get(4)?,
                    result_status,
                    session_id: r.get(6)?,
                    actor_kind: r
                        .get::<_, Option<String>>(7)?
                        .unwrap_or_else(default_actor_kind),
                    client_name: r.get(8)?,
                    target_hosts,
                    max_env: r.get(10)?,
                    approval_outcome: r.get(11)?,
                    execution_outcome,
                    failed_host_count: r.get::<_, i64>(13)?.max(0) as usize,
                    unknown_host_count: r.get::<_, i64>(14)?.max(0) as usize,
                    pending_verify_count: r.get::<_, i64>(15)?.max(0) as usize,
                    duration_ms: duration_raw.and_then(|d| u64::try_from(d).ok()),
                    change_stats,
                    rollback_id: r.get(18)?,
                    pending_verify_ids,
                    error_code: r.get(20)?,
                    private_session: r.get::<_, i64>(21)? != 0,
                    has_runtime_diff: false,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn clear_mcp_audit_logs(&self) -> FlipResult<()> {
        let conn = self.conn_lock();
        conn.execute("DELETE FROM mcp_audit_log", [])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    // ---- External MCP Servers (flip as MCP Client, §6.16B) ----

    pub fn save_mcp_server(&self, input: &McpServerInput) -> FlipResult<McpServerRecord> {
        let name = input.name.trim();
        if name.is_empty() {
            return Err(FlipError::InvalidArgument(
                "MCP server name cannot be empty".into(),
            ));
        }
        let transport = input.transport.trim();
        match transport {
            "stdio" => {
                if input
                    .command
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    return Err(FlipError::InvalidArgument(
                        "stdio MCP server requires a command".into(),
                    ));
                }
            }
            "streamable_http" => {
                let raw_url = input.url.as_deref().unwrap_or("");
                if raw_url.chars().any(char::is_control) {
                    return Err(FlipError::InvalidArgument(
                        "Streamable HTTP MCP server URL must not contain control characters or line breaks"
                            .into(),
                    ));
                }
                let url = raw_url.trim();
                let lower = url.to_ascii_lowercase();
                let https_ok = lower.starts_with("https://")
                    && url.len() > "https://".len()
                    && !url
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control());
                let ok = https_ok || super::is_strict_loopback_http_url(url);
                if !ok {
                    return Err(FlipError::InvalidArgument(
                        "Streamable HTTP MCP server URL must use https:// or strict loopback http://127.0.0.1 / http://localhost / http://[::1]"
                            .into(),
                    ));
                }
            }
            other => {
                return Err(FlipError::InvalidArgument(format!(
                    "unsupported MCP server transport '{other}'; expected 'stdio' or 'streamable_http'"
                )));
            }
        }

        if let Some(ref aref) = input.auth_ref
            && aref.chars().any(char::is_control)
        {
            return Err(FlipError::InvalidArgument(
                "MCP server auth_ref must not contain control characters or line breaks".into(),
            ));
        }

        let id = input
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(new_uuid_v7);
        let now = now_iso_utc();
        let args_json = if input.args.is_empty() {
            None
        } else {
            Some(
                serde_json::to_string(&input.args)
                    .map_err(|e| FlipError::Storage(e.to_string()))?,
            )
        };
        let env_refs_json = if input.env_refs.is_empty() {
            None
        } else {
            Some(
                serde_json::to_string(&input.env_refs)
                    .map_err(|e| FlipError::Storage(e.to_string()))?,
            )
        };

        {
            let conn = self.conn_lock();
            conn.execute(
                "INSERT INTO mcp_servers (id, name, transport, command, args_json, env_refs_json, url, auth_ref, enabled, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)
                 ON CONFLICT(id) DO UPDATE SET
                   name = excluded.name,
                   transport = excluded.transport,
                   command = excluded.command,
                   args_json = excluded.args_json,
                   env_refs_json = excluded.env_refs_json,
                   url = excluded.url,
                   auth_ref = excluded.auth_ref,
                   enabled = excluded.enabled,
                   updated_at = excluded.updated_at",
                params![
                    id,
                    name,
                    transport,
                    input.command.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                    args_json,
                    env_refs_json,
                    input.url.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                    input.auth_ref.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                    if input.enabled { 1i64 } else { 0i64 },
                    now,
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            let _ = crate::store::clear_tombstone_conn(&conn, "mcp_servers", &id, name);
        }

        self.list_mcp_servers()?
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| FlipError::Storage("failed to reload saved MCP server".into()))
    }

    pub fn delete_mcp_server(&self, id: &str) -> FlipResult<()> {
        let conn = self.conn_lock();
        let name: Option<String> = conn
            .query_row("SELECT name FROM mcp_servers WHERE id = ?1", params![id], |r| r.get(0))
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let deleted = conn
            .execute("DELETE FROM mcp_servers WHERE id = ?1", params![id])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if deleted > 0 {
            let nkey = name.as_deref().map(str::trim).unwrap_or("");
            crate::store::record_tombstone_conn(
                &conn,
                "mcp_servers",
                id,
                nkey,
                &crate::store::now_iso_utc(),
            )?;
        }
        Ok(())
    }
}
