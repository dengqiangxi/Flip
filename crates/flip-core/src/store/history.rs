use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};
use crate::shell_integration::osc::{CommandBlock, CommandSource, filter_secret_command};
use crate::store::{Store, new_uuid_v7, now_iso_utc};

pub const MAX_HISTORY_COMMAND_LEN: usize = 4095;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandHistoryRecord {
    pub id: String,
    pub command: String,
    pub host_id: Option<String>,
    pub cwd: Option<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: Option<i64>,
    pub started_at: String,
    pub source: String,
    pub session_id: Option<String>,
    pub shell: Option<String>,
}

fn sanitize_fts_query(raw: &str) -> String {
    let tokens: Vec<String> = raw
        .split_whitespace()
        .filter_map(|tok| {
            let cleaned: String = tok
                .chars()
                .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '.' || *c == '/' || *c == '-')
                .collect();
            if cleaned.is_empty() {
                None
            } else {
                Some(format!("\"{}\"*", cleaned.replace('"', "")))
            }
        })
        .collect();
    tokens.join(" ")
}

impl Store {
    /// Persist a finished `CommandBlock` into `command_history` + FTS5 index (§6.5).
    /// Enforces <= 4095 chars and secret redaction before touching SQLite.
    pub fn record_command_block(&self, block: &CommandBlock) -> FlipResult<Option<String>> {
        let trimmed = block.command.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_HISTORY_COMMAND_LEN {
            return Ok(None);
        }
        let (safe_cmd, filtered) = if block.secret_filtered {
            (block.command.clone(), true)
        } else {
            filter_secret_command(trimmed)
        };
        if filtered {
            // Skip storing redacted secrets in history index (or store redacted placeholder? §6.5 allows skip/redact;
            // we skip sensitive commands completely so history search never contains noisy redacted entries!)
            return Ok(None);
        }

        let id = new_uuid_v7();
        let src = match block.command_source {
            CommandSource::Osc1337 => "osc1337",
            CommandSource::InputFallback => "input_fallback",
        };
        let cwd_opt = if block.cwd.is_empty() {
            None
        } else {
            Some(block.cwd.as_str())
        };
        let started_at = if block.started_at.is_empty() {
            now_iso_utc()
        } else {
            block.started_at.clone()
        };

        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO command_history (id, command, host_id, cwd, exit_code, duration_ms, started_at, source, session_id, shell)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                id,
                safe_cmd,
                block.host_id,
                cwd_opt,
                block.exit_code,
                block.duration_ms as i64,
                started_at,
                src,
                block.session_id,
                block.shell,
            ],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;

        let rowid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO command_history_fts(rowid, command) VALUES (?1, ?2)",
            params![rowid, safe_cmd],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.commit()
            .map_err(|e| FlipError::Storage(e.to_string()))?;

        Ok(Some(id))
    }

    pub fn search_command_history(
        &self,
        query: Option<&str>,
        host_id: Option<&str>,
        limit: usize,
    ) -> FlipResult<Vec<CommandHistoryRecord>> {
        let cap = limit.clamp(1, 200) as i64;
        let q = query.map(str::trim).filter(|s| !s.is_empty());
        let fts_expr = q.map(sanitize_fts_query).filter(|s| !s.is_empty());
        let conn = self.conn.lock().unwrap();

        let mut out = Vec::new();
        if let Some(expr) = fts_expr {
            let mut stmt = if host_id.is_some() {
                conn.prepare(
                    "SELECT h.id, h.command, h.host_id, h.cwd, h.exit_code, h.duration_ms, h.started_at, h.source, h.session_id, h.shell
                     FROM command_history h
                     INNER JOIN command_history_fts f ON f.rowid = h.rowid
                     WHERE f.command MATCH ?1 AND h.host_id = ?2
                     ORDER BY h.rowid DESC LIMIT ?3",
                )
            } else {
                conn.prepare(
                    "SELECT h.id, h.command, h.host_id, h.cwd, h.exit_code, h.duration_ms, h.started_at, h.source, h.session_id, h.shell
                     FROM command_history h
                     INNER JOIN command_history_fts f ON f.rowid = h.rowid
                     WHERE f.command MATCH ?1
                     ORDER BY h.rowid DESC LIMIT ?2",
                )
            }
            .map_err(|e| FlipError::Storage(e.to_string()))?;

            let mapper = |r: &rusqlite::Row<'_>| -> rusqlite::Result<CommandHistoryRecord> {
                Ok(CommandHistoryRecord {
                    id: r.get(0)?,
                    command: r.get(1)?,
                    host_id: r.get(2)?,
                    cwd: r.get(3)?,
                    exit_code: r.get(4)?,
                    duration_ms: r.get(5)?,
                    started_at: r.get(6)?,
                    source: r.get(7)?,
                    session_id: r.get(8)?,
                    shell: r.get(9)?,
                })
            };

            let rows = if let Some(hid) = host_id {
                stmt.query_map(params![expr, hid, cap], mapper)
            } else {
                stmt.query_map(params![expr, cap], mapper)
            }
            .map_err(|e| FlipError::Storage(e.to_string()))?;

            for r in rows {
                out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
            }
        } else {
            let mut stmt = if host_id.is_some() {
                conn.prepare(
                    "SELECT id, command, host_id, cwd, exit_code, duration_ms, started_at, source, session_id, shell
                     FROM command_history WHERE host_id = ?1 ORDER BY rowid DESC LIMIT ?2",
                )
            } else {
                conn.prepare(
                    "SELECT id, command, host_id, cwd, exit_code, duration_ms, started_at, source, session_id, shell
                     FROM command_history ORDER BY rowid DESC LIMIT ?1",
                )
            }
            .map_err(|e| FlipError::Storage(e.to_string()))?;

            let mapper = |r: &rusqlite::Row<'_>| -> rusqlite::Result<CommandHistoryRecord> {
                Ok(CommandHistoryRecord {
                    id: r.get(0)?,
                    command: r.get(1)?,
                    host_id: r.get(2)?,
                    cwd: r.get(3)?,
                    exit_code: r.get(4)?,
                    duration_ms: r.get(5)?,
                    started_at: r.get(6)?,
                    source: r.get(7)?,
                    session_id: r.get(8)?,
                    shell: r.get(9)?,
                })
            };

            let rows = if let Some(hid) = host_id {
                stmt.query_map(params![hid, cap], mapper)
            } else {
                stmt.query_map(params![cap], mapper)
            }
            .map_err(|e| FlipError::Storage(e.to_string()))?;

            for r in rows {
                out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
            }
        }

        Ok(out)
    }

    pub fn list_all_command_history(&self, limit: usize) -> FlipResult<Vec<CommandHistoryRecord>> {
        let cap = limit.clamp(1, 50_000) as i64;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, command, host_id, cwd, exit_code, duration_ms, started_at, source, session_id, shell
                 FROM command_history ORDER BY rowid ASC LIMIT ?1",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![cap], |r| {
                Ok(CommandHistoryRecord {
                    id: r.get(0)?,
                    command: r.get(1)?,
                    host_id: r.get(2)?,
                    cwd: r.get(3)?,
                    exit_code: r.get(4)?,
                    duration_ms: r.get(5)?,
                    started_at: r.get(6)?,
                    source: r.get(7)?,
                    session_id: r.get(8)?,
                    shell: r.get(9)?,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn delete_command_history_entry(&self, id: &str) -> FlipResult<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if let Ok((rowid, cmd)) = tx.query_row(
            "SELECT rowid, command FROM command_history WHERE id = ?1",
            params![id],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        ) {
            tx.execute(
                "INSERT INTO command_history_fts(command_history_fts, rowid, command) VALUES ('delete', ?1, ?2)",
                params![rowid, cmd],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            tx.execute("DELETE FROM command_history WHERE id = ?1", params![id])
                .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;

    #[test]
    fn fts5_history_indexes_commands_and_skips_secrets() {
        let dir = std::env::temp_dir().join(format!("flip-hist-test-{}", new_uuid_v7()));
        let store = Store::open(&FlipPaths::from_data_dir(dir.clone()), Arc::new(InMemoryKeychain::default())).unwrap();

        let ok_blk = CommandBlock {
            id: new_uuid_v7(),
            block_seq: 1,
            session_id: "s1".into(),
            host_id: Some("h1".into()),
            command: "kubectl get pods -n production".into(),
            command_source: CommandSource::Osc1337,
            cwd: "/app".into(),
            exit_code: Some(0),
            started_at: now_iso_utc(),
            ended_at: Some(now_iso_utc()),
            duration_ms: 42,
            shell: Some("zsh".into()),
            secret_filtered: false,
        };
        assert!(store.record_command_block(&ok_blk).unwrap().is_some());

        let sec_blk = CommandBlock {
            id: new_uuid_v7(),
            block_seq: 2,
            session_id: "s1".into(),
            host_id: Some("h1".into()),
            command: "API_KEY=sk-live-999 curl https://api.example.com".into(),
            command_source: CommandSource::Osc1337,
            cwd: "/app".into(),
            exit_code: Some(0),
            started_at: now_iso_utc(),
            ended_at: Some(now_iso_utc()),
            duration_ms: 15,
            shell: Some("zsh".into()),
            secret_filtered: false,
        };
        assert!(store.record_command_block(&sec_blk).unwrap().is_none());

        let hits = store.search_command_history(Some("kubectl prod"), Some("h1"), 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].command, "kubectl get pods -n production");
        assert_eq!(hits[0].exit_code, Some(0));

        let all = store.search_command_history(None, None, 20).unwrap();
        assert_eq!(all.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
