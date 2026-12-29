use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};
use crate::store::{Store, new_uuid_v7, now_iso_utc};

pub const MAX_TEAM_CATALOG_SOURCES: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamCatalogSourceRecord {
    pub id: String,
    pub name: String,
    pub repo_url: String,
    pub branch: String,
    pub file_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub has_token: bool,
    pub auto_refresh: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<String>,
    pub synced_group_count: usize,
    pub synced_host_count: usize,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamCatalogSourceInput {
    pub id: Option<String>,
    pub name: String,
    pub repo_url: String,
    #[serde(default = "default_catalog_branch")]
    pub branch: String,
    #[serde(default = "default_catalog_file")]
    pub file_path: String,
    #[serde(default)]
    pub ssh_key_path: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub clear_token: bool,
    #[serde(default)]
    pub auto_refresh: bool,
}

fn default_catalog_branch() -> String {
    "main".into()
}

fn default_catalog_file() -> String {
    "flip-team-catalog.json".into()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamCatalogMapping {
    pub source_id: String,
    /// `"group"` | `"host"`
    pub entity_kind: String,
    pub remote_key: String,
    pub local_id: String,
}

pub fn team_catalog_token_secret_name(source_id: &str) -> String {
    format!("__flip_team_catalog_token_{source_id}__")
}

impl Store {
    fn hydrate_catalog_source(
        &self,
        id: String,
        name: String,
        repo_url: String,
        branch: String,
        file_path: String,
        ssh_key_path: Option<String>,
        username: Option<String>,
        auto_refresh: bool,
        last_commit_sha: Option<String>,
        last_synced_at: Option<String>,
        last_status: Option<String>,
        created_at: String,
        updated_at: String,
        secret_names: &[String],
        group_count: usize,
        host_count: usize,
    ) -> TeamCatalogSourceRecord {
        let secret_key = team_catalog_token_secret_name(&id);
        let has_token = secret_names.iter().any(|n| n == &secret_key);
        TeamCatalogSourceRecord {
            id,
            name,
            repo_url,
            branch,
            file_path,
            ssh_key_path,
            username,
            has_token,
            auto_refresh,
            last_commit_sha,
            last_synced_at,
            last_status,
            synced_group_count: group_count,
            synced_host_count: host_count,
            created_at,
            updated_at,
        }
    }

    pub fn list_team_catalog_sources(&self) -> FlipResult<Vec<TeamCatalogSourceRecord>> {
        let secret_names = self.list_secret_names().unwrap_or_default();
        let conn = self.conn_lock();
        let mut stmt = conn
            .prepare(
                "SELECT s.id, s.name, s.repo_url, s.branch, s.file_path, s.ssh_key_path, s.username,
                        s.auto_refresh, s.last_commit_sha, s.last_synced_at, s.last_status,
                        s.created_at, s.updated_at,
                        (SELECT COUNT(*) FROM team_catalog_mappings m WHERE m.source_id = s.id AND m.entity_kind = 'group'),
                        (SELECT COUNT(*) FROM team_catalog_mappings m WHERE m.source_id = s.id AND m.entity_kind = 'host')
                 FROM team_catalog_sources s
                 ORDER BY s.created_at DESC, s.id DESC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                let g_cnt: i64 = r.get(13)?;
                let h_cnt: i64 = r.get(14)?;
                let ar: i64 = r.get(7)?;
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    ar != 0,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                    g_cnt.max(0) as usize,
                    h_cnt.max(0) as usize,
                ))
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let (
                id,
                name,
                repo_url,
                branch,
                file_path,
                ssh_key_path,
                username,
                auto_refresh,
                last_commit_sha,
                last_synced_at,
                last_status,
                created_at,
                updated_at,
                gc,
                hc,
            ) = row.map_err(|e| FlipError::Storage(e.to_string()))?;
            out.push(self.hydrate_catalog_source(
                id,
                name,
                repo_url,
                branch,
                file_path,
                ssh_key_path,
                username,
                auto_refresh,
                last_commit_sha,
                last_synced_at,
                last_status,
                created_at,
                updated_at,
                &secret_names,
                gc,
                hc,
            ));
        }
        Ok(out)
    }

    pub fn get_team_catalog_source(&self, id: &str) -> FlipResult<TeamCatalogSourceRecord> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(FlipError::InvalidArgument(
                "team catalog source id must not be empty".into(),
            ));
        }
        self.list_team_catalog_sources()?
            .into_iter()
            .find(|s| s.id == trimmed)
            .ok_or_else(|| {
                FlipError::NotFound(format!("team catalog source '{trimmed}' not found"))
            })
    }

    pub fn save_team_catalog_source(
        &self,
        input: &TeamCatalogSourceInput,
    ) -> FlipResult<TeamCatalogSourceRecord> {
        let name = input.name.trim();
        if name.is_empty() || name.chars().count() > 120 {
            return Err(FlipError::InvalidArgument(
                "Team catalog name must be 1..=120 characters".into(),
            ));
        }
        let repo_url = input.repo_url.trim();
        if repo_url.is_empty() || repo_url.len() > 1024 {
            return Err(FlipError::InvalidArgument(
                "Team catalog Git repository URL must be 1..=1024 characters".into(),
            ));
        }
        let branch = if input.branch.trim().is_empty() {
            "main".to_string()
        } else {
            input.branch.trim().to_string()
        };
        let file_path = if input.file_path.trim().is_empty() {
            "flip-team-catalog.json".to_string()
        } else {
            input.file_path.trim().to_string()
        };
        let ssh_key_path = input
            .ssh_key_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let username = input
            .username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let now = now_iso_utc();

        let id = if let Some(existing_id) =
            input.id.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            let conn = self.conn_lock();
            let updated = conn
                .execute(
                    "UPDATE team_catalog_sources
                     SET name = ?2, repo_url = ?3, branch = ?4, file_path = ?5,
                         ssh_key_path = ?6, username = ?7, auto_refresh = ?8, updated_at = ?9
                     WHERE id = ?1",
                    params![
                        existing_id,
                        name,
                        repo_url,
                        branch,
                        file_path,
                        ssh_key_path,
                        username,
                        i64::from(input.auto_refresh),
                        now
                    ],
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            if updated == 0 {
                return Err(FlipError::NotFound(format!(
                    "team catalog source '{existing_id}' not found"
                )));
            }
            existing_id.to_string()
        } else {
            let conn = self.conn_lock();
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM team_catalog_sources", [], |r| {
                    r.get(0)
                })
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            if count as usize >= MAX_TEAM_CATALOG_SOURCES {
                return Err(FlipError::Constraint(format!(
                    "Maximum of {MAX_TEAM_CATALOG_SOURCES} team catalog subscriptions reached"
                )));
            }
            let new_id = new_uuid_v7();
            conn.execute(
                "INSERT INTO team_catalog_sources
                    (id, name, repo_url, branch, file_path, ssh_key_path, username, auto_refresh, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                params![
                    new_id,
                    name,
                    repo_url,
                    branch,
                    file_path,
                    ssh_key_path,
                    username,
                    i64::from(input.auto_refresh),
                    now
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            new_id
        };

        let secret_key = team_catalog_token_secret_name(&id);
        if input.clear_token {
            let _ = self.delete_secret(&secret_key);
        } else if let Some(tok) = input
            .token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.set_secret(&secret_key, tok.as_bytes())?;
        }

        self.get_team_catalog_source(&id)
    }

    pub fn update_team_catalog_sync_state(
        &self,
        source_id: &str,
        commit_sha: Option<&str>,
        status: &str,
    ) -> FlipResult<()> {
        let now = now_iso_utc();
        let conn = self.conn_lock();
        conn.execute(
            "UPDATE team_catalog_sources
             SET last_commit_sha = COALESCE(?2, last_commit_sha),
                 last_synced_at = ?3,
                 last_status = ?4,
                 updated_at = ?3
             WHERE id = ?1",
            params![source_id, commit_sha, now, status],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn delete_team_catalog_source(&self, id: &str) -> FlipResult<bool> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(FlipError::InvalidArgument(
                "team catalog source id must not be empty".into(),
            ));
        }
        let secret_key = team_catalog_token_secret_name(trimmed);
        let _ = self.delete_secret(&secret_key);
        let conn = self.conn_lock();
        conn.execute(
            "DELETE FROM team_catalog_mappings WHERE source_id = ?1",
            params![trimmed],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        let affected = conn
            .execute(
                "DELETE FROM team_catalog_sources WHERE id = ?1",
                params![trimmed],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(affected > 0)
    }

    pub fn list_team_catalog_mappings(
        &self,
        source_id: &str,
    ) -> FlipResult<Vec<TeamCatalogMapping>> {
        let conn = self.conn_lock();
        let mut stmt = conn
            .prepare(
                "SELECT source_id, entity_kind, remote_key, local_id
                 FROM team_catalog_mappings
                 WHERE source_id = ?1",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![source_id], |r| {
                Ok(TeamCatalogMapping {
                    source_id: r.get(0)?,
                    entity_kind: r.get(1)?,
                    remote_key: r.get(2)?,
                    local_id: r.get(3)?,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn upsert_team_catalog_mapping(
        &self,
        source_id: &str,
        entity_kind: &str,
        remote_key: &str,
        local_id: &str,
    ) -> FlipResult<()> {
        let conn = self.conn_lock();
        conn.execute(
            "INSERT INTO team_catalog_mappings (source_id, entity_kind, remote_key, local_id)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(source_id, entity_kind, remote_key)
             DO UPDATE SET local_id = excluded.local_id",
            params![source_id, entity_kind, remote_key, local_id],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn delete_team_catalog_mapping(
        &self,
        source_id: &str,
        entity_kind: &str,
        remote_key: &str,
    ) -> FlipResult<()> {
        let conn = self.conn_lock();
        conn.execute(
            "DELETE FROM team_catalog_mappings
             WHERE source_id = ?1 AND entity_kind = ?2 AND remote_key = ?3",
            params![source_id, entity_kind, remote_key],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_team_catalog_token(&self, source_id: &str) -> FlipResult<Option<String>> {
        let secret_key = team_catalog_token_secret_name(source_id);
        let Some(raw) = self.get_secret(&secret_key)? else {
            return Ok(None);
        };
        let s = String::from_utf8(raw.to_vec()).map_err(|_| {
            FlipError::Crypto("stored team catalog token is not valid UTF-8".into())
        })?;
        Ok(Some(s))
    }

    pub fn find_team_catalog_local_id(
        &self,
        source_id: &str,
        entity_kind: &str,
        remote_key: &str,
    ) -> FlipResult<Option<String>> {
        let conn = self.conn_lock();
        conn.query_row(
            "SELECT local_id FROM team_catalog_mappings
             WHERE source_id = ?1 AND entity_kind = ?2 AND remote_key = ?3",
            params![source_id, entity_kind, remote_key],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| FlipError::Storage(e.to_string()))
    }
}
