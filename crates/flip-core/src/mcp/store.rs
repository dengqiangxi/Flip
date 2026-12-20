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
        let id = new_uuid_v7();
        let ts = now_iso_utc();
        let safe_summary = super::redact_audit_summary(params_summary);
        let conn = self.conn_lock();
        conn.execute(
            "INSERT INTO mcp_audit_log (id, ts, client_id, tool, params_summary, result_status, session_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, ts, client_id, tool, safe_summary, result_status, session_id],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(McpAuditLogRecord {
            id,
            ts,
            client_id: client_id.to_string(),
            tool: tool.to_string(),
            params_summary: safe_summary,
            result_status: result_status.to_string(),
            session_id: session_id.map(str::to_string),
        })
    }

    pub fn list_mcp_audit_logs(&self, limit: usize) -> FlipResult<Vec<McpAuditLogRecord>> {
        let cap = limit.clamp(1, 500) as i64;
        let conn = self.conn_lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, ts, client_id, tool, params_summary, result_status, session_id
                 FROM mcp_audit_log ORDER BY rowid DESC LIMIT ?1",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![cap], |r| {
                Ok(McpAuditLogRecord {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    client_id: r.get(2)?,
                    tool: r.get(3)?,
                    params_summary: r.get(4)?,
                    result_status: r.get(5)?,
                    session_id: r.get(6)?,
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
                let url = input.url.as_deref().map(str::trim).unwrap_or("");
                let lower = url.to_ascii_lowercase();
                let https_ok = lower.starts_with("https://")
                    && url.len() > "https://".len()
                    && !lower.contains(char::is_whitespace);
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
        }

        self.list_mcp_servers()?
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| FlipError::Storage("failed to reload saved MCP server".into()))
    }

    pub fn delete_mcp_server(&self, id: &str) -> FlipResult<()> {
        let conn = self.conn_lock();
        conn.execute("DELETE FROM mcp_servers WHERE id = ?1", params![id])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }
}
