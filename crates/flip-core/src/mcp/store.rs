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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpClientPolicy {
    #[serde(default)]
    pub prod_access: ProdAccessPolicy,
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
                let policy_raw: String = r.get::<_, Option<String>>(4)?.unwrap_or_else(|| "{}".into());
                let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();
                let policy: McpClientPolicy = serde_json::from_str(&policy_raw).unwrap_or_default();
                Ok(McpClientRecord {
                    id: r.get(0)?,
                    client_name: r.get(1)?,
                    client_fingerprint: r.get(2)?,
                    scopes,
                    policy,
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
                let policy_raw: String = r.get::<_, Option<String>>(4)?.unwrap_or_else(|| "{}".into());
                let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();
                let policy: McpClientPolicy = serde_json::from_str(&policy_raw).unwrap_or_default();
                Ok(McpClientRecord {
                    id: r.get(0)?,
                    client_name: r.get(1)?,
                    client_fingerprint: r.get(2)?,
                    scopes,
                    policy,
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
                let policy_raw: String = r.get::<_, Option<String>>(4)?.unwrap_or_else(|| "{}".into());
                let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();
                let policy: McpClientPolicy = serde_json::from_str(&policy_raw).unwrap_or_default();
                Ok(McpClientRecord {
                    id: r.get(0)?,
                    client_name: r.get(1)?,
                    client_fingerprint: r.get(2)?,
                    scopes,
                    policy,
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
        let now = now_iso_utc();
        let scopes_json = serde_json::to_string(scopes)
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let existing = self.get_active_mcp_client_by_fingerprint(fingerprint)?;
        let preserved_policy = existing
            .as_ref()
            .map(|c| c.policy.clone())
            .unwrap_or_default();
        let policy_json = serde_json::to_string(&preserved_policy)
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let id = existing.map(|c| c.id).unwrap_or_else(new_uuid_v7);
        {
            let conn = self.conn_lock();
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
        Ok(McpClientRecord {
            id,
            client_name: client_name.trim().to_string(),
            client_fingerprint: fingerprint.to_string(),
            scopes: scopes.to_vec(),
            policy: preserved_policy,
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
        let policy_json = serde_json::to_string(policy)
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
