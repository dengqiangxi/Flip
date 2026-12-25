use rusqlite::params;
use serde::{Deserialize, Serialize};

use flip_primitives::command_block::{CommandBlock, CommandSource};

use crate::error::{FlipError, FlipResult};
use crate::store::{Store, new_uuid_v7, now_iso_utc};

pub const MAX_HISTORY_COMMAND_LEN: usize = 4095;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryScope<'a> {
    /// All history across local terminals, saved hosts, and batch commands.
    All,
    /// Strictly commands recorded for a single saved host (`host_id = ?`).
    Host(&'a str),
    /// Strictly local terminal commands (excludes remote hosts, ad-hoc SSH, and batch history).
    LocalOnly,
    /// Strictly commands recorded within a single session (`session_id = ?`, for ad-hoc SSH/serial).
    Session(&'a str),
}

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
    #[serde(default)]
    pub environment: Option<String>,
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
        self.record_command_block_with_env(block, None)
    }

    pub fn record_command_block_with_env(
        &self,
        block: &CommandBlock,
        environment: Option<&str>,
    ) -> FlipResult<Option<String>> {
        let trimmed = block.command.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_HISTORY_COMMAND_LEN {
            return Ok(None);
        }
        let (safe_cmd, filtered) = if block.secret_filtered {
            (block.command.clone(), true)
        } else {
            let check = crate::redact::inspect_command(trimmed);
            if check.had_secrets {
                (check.redacted_text, true)
            } else {
                (trimmed.to_string(), false)
            }
        };
        if filtered {
            // Skip storing sensitive commands completely so history never retains secrets or noisy placeholders.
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
            "INSERT INTO command_history (id, command, host_id, cwd, exit_code, duration_ms, started_at, source, session_id, shell, environment)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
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
                environment,
            ],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;

        let rowid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO command_history_fts(rowid, command) VALUES (?1, ?2)",
            params![rowid, safe_cmd],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.commit().map_err(|e| FlipError::Storage(e.to_string()))?;

        Ok(Some(id))
    }

    /// Record a batch-dispatched command into `command_history` (`source = 'batch'`) after running
    /// unified secret inspection. Returns `(recorded_id, had_secrets)`. Sensitive commands are NEVER persisted.
    pub fn record_batch_command(
        &self,
        command: &str,
        environment: Option<&str>,
    ) -> FlipResult<(Option<String>, bool)> {
        let trimmed = command.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_HISTORY_COMMAND_LEN {
            return Ok((None, false));
        }
        let check = crate::redact::inspect_command(trimmed);
        if check.had_secrets {
            return Ok((None, true));
        }
        let id = new_uuid_v7();
        let started_at = now_iso_utc();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO command_history (id, command, host_id, cwd, exit_code, duration_ms, started_at, source, session_id, shell, environment)
             VALUES (?1, ?2, NULL, NULL, NULL, NULL, ?3, 'batch', NULL, NULL, ?4)",
            params![id, trimmed, started_at, environment],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rowid = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO command_history_fts(rowid, command) VALUES (?1, ?2)",
            params![rowid, trimmed],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.commit().map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok((Some(id), false))
    }

    /// Return the latest deduplicated batch commands (`source = 'batch'`), ordered newest first.
    pub fn list_batch_command_history(&self, limit: usize) -> FlipResult<Vec<String>> {
        let cap = limit.clamp(1, 200);
        // Fetch extra rows so deduplication still yields up to `cap` unique entries.
        let fetch_cap = (cap * 4).min(800) as i64;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT command FROM command_history WHERE source = 'batch' ORDER BY rowid DESC LIMIT ?1",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![fetch_cap], |r| r.get::<_, String>(0))
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::with_capacity(cap);
        for row in rows {
            let cmd = row.map_err(|e| FlipError::Storage(e.to_string()))?;
            if seen.insert(cmd.clone()) {
                out.push(cmd);
                if out.len() >= cap {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Clear command history rows by scope (`"all"` | `"batch"` | `"terminal"`) and rebuild FTS5 atomically.
    pub fn clear_command_history(&self, scope: &str) -> FlipResult<usize> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let deleted = match scope {
            "all" => tx
                .execute("DELETE FROM command_history", [])
                .map_err(|e| FlipError::Storage(e.to_string()))?,
            "batch" => tx
                .execute("DELETE FROM command_history WHERE source = 'batch'", [])
                .map_err(|e| FlipError::Storage(e.to_string()))?,
            "terminal" => tx
                .execute("DELETE FROM command_history WHERE source != 'batch'", [])
                .map_err(|e| FlipError::Storage(e.to_string()))?,
            other => {
                return Err(FlipError::InvalidArgument(format!(
                    "unsupported history clear scope '{other}' (expected all|batch|terminal)"
                )));
            }
        };
        tx.execute(
            "INSERT INTO command_history_fts(command_history_fts) VALUES ('rebuild')",
            [],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        tx.commit().map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(deleted)
    }

    pub fn search_command_history(
        &self,
        query: Option<&str>,
        host_id: Option<&str>,
        limit: usize,
    ) -> FlipResult<Vec<CommandHistoryRecord>> {
        let scope = match host_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(hid) => HistoryScope::Host(hid),
            None => HistoryScope::All,
        };
        self.search_command_history_scoped(query, scope, limit)
    }

    pub fn search_command_history_scoped(
        &self,
        query: Option<&str>,
        scope: HistoryScope<'_>,
        limit: usize,
    ) -> FlipResult<Vec<CommandHistoryRecord>> {
        let cap = limit.clamp(1, 200) as i64;
        let q = query.map(str::trim).filter(|s| !s.is_empty());
        let fts_expr = q.map(sanitize_fts_query).filter(|s| !s.is_empty());
        let conn = self.conn.lock().unwrap();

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
                environment: r.get(10)?,
            })
        };

        let mut out = Vec::new();
        if let Some(expr) = fts_expr {
            match scope {
                HistoryScope::Host(hid) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT h.id, h.command, h.host_id, h.cwd, h.exit_code, h.duration_ms, h.started_at, h.source, h.session_id, h.shell, h.environment
                             FROM command_history h
                             INNER JOIN command_history_fts f ON f.rowid = h.rowid
                             WHERE f.command MATCH ?1 AND h.host_id = ?2
                             ORDER BY h.rowid DESC LIMIT ?3",
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    let rows = stmt
                        .query_map(params![expr, hid, cap], mapper)
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    for r in rows {
                        out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
                    }
                }
                HistoryScope::LocalOnly => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT h.id, h.command, h.host_id, h.cwd, h.exit_code, h.duration_ms, h.started_at, h.source, h.session_id, h.shell, h.environment
                             FROM command_history h
                             INNER JOIN command_history_fts f ON f.rowid = h.rowid
                             WHERE f.command MATCH ?1
                               AND h.host_id IS NULL
                               AND h.source != 'batch'
                               AND (h.environment = 'local' OR h.environment IS NULL)
                             ORDER BY h.rowid DESC LIMIT ?2",
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    let rows = stmt
                        .query_map(params![expr, cap], mapper)
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    for r in rows {
                        out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
                    }
                }
                HistoryScope::Session(sid) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT h.id, h.command, h.host_id, h.cwd, h.exit_code, h.duration_ms, h.started_at, h.source, h.session_id, h.shell, h.environment
                             FROM command_history h
                             INNER JOIN command_history_fts f ON f.rowid = h.rowid
                             WHERE f.command MATCH ?1 AND h.session_id = ?2 AND h.source != 'batch'
                             ORDER BY h.rowid DESC LIMIT ?3",
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    let rows = stmt
                        .query_map(params![expr, sid, cap], mapper)
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    for r in rows {
                        out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
                    }
                }
                HistoryScope::All => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT h.id, h.command, h.host_id, h.cwd, h.exit_code, h.duration_ms, h.started_at, h.source, h.session_id, h.shell, h.environment
                             FROM command_history h
                             INNER JOIN command_history_fts f ON f.rowid = h.rowid
                             WHERE f.command MATCH ?1
                             ORDER BY h.rowid DESC LIMIT ?2",
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    let rows = stmt
                        .query_map(params![expr, cap], mapper)
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    for r in rows {
                        out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
                    }
                }
            }
        } else {
            match scope {
                HistoryScope::Host(hid) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, command, host_id, cwd, exit_code, duration_ms, started_at, source, session_id, shell, environment
                             FROM command_history WHERE host_id = ?1 ORDER BY rowid DESC LIMIT ?2",
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    let rows = stmt
                        .query_map(params![hid, cap], mapper)
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    for r in rows {
                        out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
                    }
                }
                HistoryScope::LocalOnly => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, command, host_id, cwd, exit_code, duration_ms, started_at, source, session_id, shell, environment
                             FROM command_history
                             WHERE host_id IS NULL
                               AND source != 'batch'
                               AND (environment = 'local' OR environment IS NULL)
                             ORDER BY rowid DESC LIMIT ?1",
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    let rows = stmt
                        .query_map(params![cap], mapper)
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    for r in rows {
                        out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
                    }
                }
                HistoryScope::Session(sid) => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, command, host_id, cwd, exit_code, duration_ms, started_at, source, session_id, shell, environment
                             FROM command_history
                             WHERE session_id = ?1 AND source != 'batch'
                             ORDER BY rowid DESC LIMIT ?2",
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    let rows = stmt
                        .query_map(params![sid, cap], mapper)
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    for r in rows {
                        out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
                    }
                }
                HistoryScope::All => {
                    let mut stmt = conn
                        .prepare(
                            "SELECT id, command, host_id, cwd, exit_code, duration_ms, started_at, source, session_id, shell, environment
                             FROM command_history ORDER BY rowid DESC LIMIT ?1",
                        )
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    let rows = stmt
                        .query_map(params![cap], mapper)
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    for r in rows {
                        out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
                    }
                }
            }
        }

        Ok(out)
    }

    pub fn list_all_command_history(&self, limit: usize) -> FlipResult<Vec<CommandHistoryRecord>> {
        let cap = limit.clamp(1, 50_000) as i64;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, command, host_id, cwd, exit_code, duration_ms, started_at, source, session_id, shell, environment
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
                    environment: r.get(10)?,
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
        tx.commit().map_err(|e| FlipError::Storage(e.to_string()))?;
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
        let store = Store::open(
            &FlipPaths::from_data_dir(dir.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap();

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
            ..Default::default()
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
            ..Default::default()
        };
        assert!(store.record_command_block(&sec_blk).unwrap().is_none());

        let hits = store
            .search_command_history(Some("kubectl prod"), Some("h1"), 10)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].command, "kubectl get pods -n production");
        assert_eq!(hits[0].exit_code, Some(0));

        let all = store.search_command_history(None, None, 20).unwrap();
        assert_eq!(all.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_history_dedup_redaction_and_scoped_clear_rebuilds_fts() {
        let dir = std::env::temp_dir().join(format!("flip-batch-hist-test-{}", new_uuid_v7()));
        let store = Store::open(
            &FlipPaths::from_data_dir(dir.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap();

        let term_blk = CommandBlock {
            id: new_uuid_v7(),
            block_seq: 1,
            session_id: "s1".into(),
            host_id: Some("h-prod".into()),
            command: "systemctl status nginx".into(),
            command_source: CommandSource::Osc1337,
            cwd: "/etc/nginx".into(),
            exit_code: Some(0),
            started_at: now_iso_utc(),
            ended_at: Some(now_iso_utc()),
            duration_ms: 12,
            shell: Some("bash".into()),
            secret_filtered: false,
            ..Default::default()
        };
        assert!(
            store
                .record_command_block_with_env(&term_blk, Some("prod"))
                .unwrap()
                .is_some()
        );

        // Batch commands: normal, duplicate, and secret (secret must be rejected)
        let (id1, sec1) = store.record_batch_command("df -h", Some("prod")).unwrap();
        assert!(id1.is_some() && !sec1);
        let (id2, sec2) = store
            .record_batch_command("uptime", Some("staging"))
            .unwrap();
        assert!(id2.is_some() && !sec2);
        let (id3, sec3) = store.record_batch_command("df -h", Some("prod")).unwrap();
        assert!(id3.is_some() && !sec3);
        let (id_sec, sec4) = store
            .record_batch_command(
                "curl -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig' https://api.example.com",
                Some("prod"),
            )
            .unwrap();
        assert!(id_sec.is_none() && sec4);

        // Deduplicated newest-first list excludes terminal commands and secrets
        let batch_list = store.list_batch_command_history(10).unwrap();
        assert_eq!(batch_list, vec!["df -h".to_string(), "uptime".to_string()]);

        // Verify environment snapshot persisted on records
        let all_rows = store.list_all_command_history(20).unwrap();
        assert_eq!(all_rows.len(), 4);
        assert_eq!(all_rows[0].environment.as_deref(), Some("prod"));
        assert_eq!(all_rows[2].environment.as_deref(), Some("staging"));

        // Scoped clear ("batch") removes only batch records and rebuilds FTS5 cleanly
        let deleted_batch = store.clear_command_history("batch").unwrap();
        assert_eq!(deleted_batch, 3);
        assert!(store.list_batch_command_history(10).unwrap().is_empty());
        assert!(
            store
                .search_command_history(Some("uptime"), None, 10)
                .unwrap()
                .is_empty()
        );
        let term_hits = store
            .search_command_history(Some("nginx"), None, 10)
            .unwrap();
        assert_eq!(term_hits.len(), 1);

        // Clear all wipes terminal records and FTS5 index completely
        let deleted_all = store.clear_command_history("all").unwrap();
        assert_eq!(deleted_all, 1);
        assert!(
            store
                .search_command_history(None, None, 10)
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .search_command_history(Some("nginx"), None, 10)
                .unwrap()
                .is_empty()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scoped_history_search_isolates_host_local_and_adhoc_session() {
        let dir = std::env::temp_dir().join(format!("flip-hist-scope-{}", new_uuid_v7()));
        let store = Store::open(
            &FlipPaths::from_data_dir(dir.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap();

        let make_blk = |sid: &str, hid: Option<&str>, cmd: &str, cwd: &str| CommandBlock {
            id: new_uuid_v7(),
            block_seq: 1,
            session_id: sid.into(),
            host_id: hid.map(str::to_string),
            command: cmd.into(),
            command_source: CommandSource::Osc1337,
            cwd: cwd.into(),
            exit_code: Some(0),
            started_at: now_iso_utc(),
            ended_at: Some(now_iso_utc()),
            duration_ms: 10,
            shell: Some("bash".into()),
            secret_filtered: false,
            ..Default::default()
        };

        store
            .record_command_block_with_env(
                &make_blk("s-es1", Some("host-es-1"), "cat setup-es.sh", "/root"),
                Some("prod"),
            )
            .unwrap();
        store
            .record_command_block_with_env(
                &make_blk(
                    "s-es2",
                    Some("host-es-2"),
                    "cat /data/project/tools-web/start.sh",
                    "/root",
                ),
                Some("prod"),
            )
            .unwrap();
        store
            .record_command_block_with_env(
                &make_blk("s-local", None, "cat /tmp/flip_v052_demo.md", "/Users/dev"),
                Some("local"),
            )
            .unwrap();
        store
            .record_command_block_with_env(
                &make_blk("s-adhoc", None, "cat /etc/redhat-release", "/root"),
                Some("unknown"),
            )
            .unwrap();
        store
            .record_batch_command("cat /etc/os-release", Some("prod"))
            .unwrap();

        // Host scope: strictly host-es-1 only
        let h1 = store
            .search_command_history_scoped(None, HistoryScope::Host("host-es-1"), 50)
            .unwrap();
        assert_eq!(h1.len(), 1);
        assert_eq!(h1[0].command, "cat setup-es.sh");

        let h1_fts = store
            .search_command_history_scoped(Some("cat"), HistoryScope::Host("host-es-1"), 50)
            .unwrap();
        assert_eq!(h1_fts.len(), 1);
        assert_eq!(h1_fts[0].command, "cat setup-es.sh");

        // Local scope: strictly local terminal only (excludes remote hosts, ad-hoc SSH, and batch)
        let loc = store
            .search_command_history_scoped(None, HistoryScope::LocalOnly, 50)
            .unwrap();
        assert_eq!(loc.len(), 1);
        assert_eq!(loc[0].command, "cat /tmp/flip_v052_demo.md");

        let loc_fts = store
            .search_command_history_scoped(Some("cat"), HistoryScope::LocalOnly, 50)
            .unwrap();
        assert_eq!(loc_fts.len(), 1);
        assert_eq!(loc_fts[0].command, "cat /tmp/flip_v052_demo.md");

        // Ad-hoc SSH session scope: strictly s-adhoc only
        let adhoc = store
            .search_command_history_scoped(None, HistoryScope::Session("s-adhoc"), 50)
            .unwrap();
        assert_eq!(adhoc.len(), 1);
        assert_eq!(adhoc[0].command, "cat /etc/redhat-release");

        // All scope: returns all 5 rows
        let all = store
            .search_command_history_scoped(None, HistoryScope::All, 50)
            .unwrap();
        assert_eq!(all.len(), 5);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
