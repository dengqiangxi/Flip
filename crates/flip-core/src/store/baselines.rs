use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::crypto::{decrypt_db_field, encrypt_db_field};
use crate::error::{FlipError, FlipResult};
use crate::redact::redact_text;
use crate::store::{Store, new_uuid_v7, now_iso_utc};

/// Maximum number of saved cluster baselines in the local vault DB.
pub const MAX_CLUSTER_BASELINES: usize = 50;
/// Maximum serialized UTF-8 byte size of a single encrypted baseline snapshot payload (2 MiB).
pub const MAX_CLUSTER_BASELINE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum length of a baseline display name.
pub const MAX_BASELINE_NAME_LEN: usize = 120;
/// Maximum JSON nesting depth allowed in a baseline payload (DoS guard).
const MAX_BASELINE_JSON_DEPTH: usize = 32;
/// Reasonable upper bounds on persisted summary counters.
const MAX_BASELINE_HOST_COUNT: usize = 10_000;
const MAX_BASELINE_ROW_COUNT: usize = 200_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterBaselineMeta {
    pub id: String,
    pub name: String,
    pub command: String,
    pub lens_kind: String,
    pub host_count: usize,
    pub row_count: usize,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterBaselineRecord {
    pub id: String,
    pub name: String,
    pub command: String,
    pub lens_kind: String,
    pub host_count: usize,
    pub row_count: usize,
    pub payload: Value,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterBaselineSaveInput {
    pub name: String,
    pub command: String,
    pub lens_kind: String,
    pub host_count: usize,
    pub row_count: usize,
    #[serde(default)]
    pub private_task: bool,
    pub payload: Value,
}

fn redact_json_value_in_place(val: &mut Value, depth: usize) -> FlipResult<()> {
    if depth > MAX_BASELINE_JSON_DEPTH {
        return Err(FlipError::InvalidArgument(format!(
            "Cluster baseline payload exceeds maximum JSON nesting depth ({MAX_BASELINE_JSON_DEPTH})"
        )));
    }
    match val {
        Value::String(s) => {
            let red = redact_text(s, &[]);
            if !red.hits.is_empty() {
                *s = red.redacted_text;
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value_in_place(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            let has_secret_key = map.keys().any(|k| !redact_text(k, &[]).hits.is_empty());
            if has_secret_key {
                let mut rebuilt = serde_json::Map::with_capacity(map.len());
                for (k, mut v) in std::mem::take(map) {
                    let red_k = redact_text(&k, &[]);
                    let safe_k = if red_k.hits.is_empty() {
                        k
                    } else {
                        red_k.redacted_text
                    };
                    redact_json_value_in_place(&mut v, depth + 1)?;
                    rebuilt.insert(safe_k, v);
                }
                *map = rebuilt;
            } else {
                for v in map.values_mut() {
                    redact_json_value_in_place(v, depth + 1)?;
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

fn validate_lens_kind(raw: &str) -> FlipResult<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(FlipError::InvalidArgument(
            "cluster baseline lensKind must be 1..=64 ASCII alphanumeric/'_'/'-' characters".into(),
        ));
    }
    Ok(trimmed)
}

fn parse_baseline_meta_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ClusterBaselineMeta> {
    let host_count_i64: i64 = r.get(4)?;
    let row_count_i64: i64 = r.get(5)?;
    Ok(ClusterBaselineMeta {
        id: r.get(0)?,
        name: r.get(1)?,
        command: r.get(2)?,
        lens_kind: r.get(3)?,
        host_count: host_count_i64.max(0) as usize,
        row_count: row_count_i64.max(0) as usize,
        created_at: r.get(6)?,
        updated_at: r.get(7)?,
    })
}

impl Store {
    /// Persist a new DEK-encrypted structured cluster lens baseline snapshot.
    /// Rejects private tasks, defensively redacts all string values before encrypting,
    /// and enforces size (2 MiB) and total count (50) bounds.
    pub fn save_cluster_baseline(
        &self,
        input: &ClusterBaselineSaveInput,
    ) -> FlipResult<ClusterBaselineMeta> {
        if input.private_task {
            return Err(FlipError::PolicyDenied {
                code: "CLUSTER_BASELINE_PRIVATE_TASK_BLOCKED".into(),
                stage: "cluster_baseline_save".into(),
                message: "Cannot persist a cluster baseline from a private task.".into(),
            });
        }

        let name_red = redact_text(input.name.trim(), &[]).redacted_text;
        let name = name_red.trim().to_string();
        if name.is_empty() || name.chars().count() > MAX_BASELINE_NAME_LEN {
            return Err(FlipError::InvalidArgument(format!(
                "Baseline name must be 1..={MAX_BASELINE_NAME_LEN} characters"
            )));
        }

        let command_red = redact_text(input.command.trim(), &[]).redacted_text;
        let command = command_red.trim().to_string();
        if command.is_empty() || command.len() > 4096 {
            return Err(FlipError::InvalidArgument(
                "Baseline command must be 1..=4096 bytes".into(),
            ));
        }

        let lens_kind = validate_lens_kind(&input.lens_kind)?;

        if input.host_count > MAX_BASELINE_HOST_COUNT {
            return Err(FlipError::InvalidArgument(format!(
                "Baseline hostCount exceeds maximum bound ({MAX_BASELINE_HOST_COUNT})"
            )));
        }
        if input.row_count > MAX_BASELINE_ROW_COUNT {
            return Err(FlipError::InvalidArgument(format!(
                "Baseline rowCount exceeds maximum bound ({MAX_BASELINE_ROW_COUNT})"
            )));
        }

        if !input.payload.is_object() {
            return Err(FlipError::InvalidArgument(
                "Baseline payload must be a JSON object".into(),
            ));
        }

        let dek = self.require_dek()?;

        // Defensively redact every string leaf & key BEFORE serialization & encryption
        let mut sanitized_payload = input.payload.clone();
        redact_json_value_in_place(&mut sanitized_payload, 0)?;

        let payload_bytes = serde_json::to_vec(&sanitized_payload).map_err(|e| {
            FlipError::Storage(format!("serialize cluster baseline payload failed: {e}"))
        })?;
        if payload_bytes.len() > MAX_CLUSTER_BASELINE_BYTES {
            return Err(FlipError::InvalidArgument(format!(
                "Cluster baseline payload ({} bytes) exceeds {} byte safety cap",
                payload_bytes.len(),
                MAX_CLUSTER_BASELINE_BYTES
            )));
        }

        let id = new_uuid_v7();
        let now = now_iso_utc();
        let payload_enc = encrypt_db_field(
            &dek,
            "cluster_baselines",
            &id,
            "payload_enc",
            &payload_bytes,
        )?;

        let conn = self.conn_lock();
        let existing_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM cluster_baselines", [], |r| r.get(0))
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if existing_count as usize >= MAX_CLUSTER_BASELINES {
            return Err(FlipError::Constraint(format!(
                "Maximum of {MAX_CLUSTER_BASELINES} cluster baselines reached; delete an older baseline before saving a new one."
            )));
        }

        conn.execute(
            "INSERT INTO cluster_baselines (id, name, command, lens_kind, host_count, row_count, payload_enc, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
            params![
                id,
                name,
                command,
                lens_kind,
                input.host_count as i64,
                input.row_count as i64,
                payload_enc,
                now
            ],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;

        Ok(ClusterBaselineMeta {
            id,
            name,
            command,
            lens_kind,
            host_count: input.host_count,
            row_count: input.row_count,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    /// List saved cluster baselines (metadata only, newest first), optionally filtered by `lens_kind`.
    pub fn list_cluster_baselines(
        &self,
        lens_kind: Option<&str>,
    ) -> FlipResult<Vec<ClusterBaselineMeta>> {
        let conn = self.conn_lock();
        let mut out = Vec::new();
        if let Some(lk) = lens_kind.map(str::trim).filter(|s| !s.is_empty()) {
            let mut stmt = conn
                .prepare(
                    "SELECT id, name, command, lens_kind, host_count, row_count, created_at, updated_at
                     FROM cluster_baselines
                     WHERE lens_kind = ?1
                     ORDER BY created_at DESC, id DESC",
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map(params![lk.to_ascii_lowercase()], parse_baseline_meta_row)
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            for row in rows {
                out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, name, command, lens_kind, host_count, row_count, created_at, updated_at
                     FROM cluster_baselines
                     ORDER BY created_at DESC, id DESC",
                )
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map([], parse_baseline_meta_row)
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            for row in rows {
                out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
            }
        }
        Ok(out)
    }

    /// Load and decrypt one saved cluster baseline by ID (requires unlocked Vault).
    pub fn get_cluster_baseline(&self, id: &str) -> FlipResult<ClusterBaselineRecord> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(FlipError::InvalidArgument(
                "baseline id must not be empty".into(),
            ));
        }
        let dek = self.require_dek()?;
        let conn = self.conn_lock();
        let row_opt: Option<(ClusterBaselineMeta, Vec<u8>)> = conn
            .query_row(
                "SELECT id, name, command, lens_kind, host_count, row_count, created_at, updated_at, payload_enc
                 FROM cluster_baselines
                 WHERE id = ?1",
                params![trimmed],
                |r| {
                    let meta = parse_baseline_meta_row(r)?;
                    let blob: Vec<u8> = r.get(8)?;
                    Ok((meta, blob))
                },
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;

        let Some((meta, blob)) = row_opt else {
            return Err(FlipError::NotFound(format!(
                "cluster baseline '{trimmed}' not found"
            )));
        };

        let pt = decrypt_db_field(&dek, "cluster_baselines", &meta.id, "payload_enc", &blob)?;
        let payload: Value = serde_json::from_slice(&pt)
            .map_err(|e| FlipError::Storage(format!("corrupt cluster baseline JSON: {e}")))?;

        Ok(ClusterBaselineRecord {
            id: meta.id,
            name: meta.name,
            command: meta.command,
            lens_kind: meta.lens_kind,
            host_count: meta.host_count,
            row_count: meta.row_count,
            payload,
            created_at: meta.created_at,
            updated_at: meta.updated_at,
        })
    }

    /// Delete one saved cluster baseline by ID.
    pub fn delete_cluster_baseline(&self, id: &str) -> FlipResult<bool> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(FlipError::InvalidArgument(
                "baseline id must not be empty".into(),
            ));
        }
        let conn = self.conn_lock();
        let affected = conn
            .execute(
                "DELETE FROM cluster_baselines WHERE id = ?1",
                params![trimmed],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(affected > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn open_test_store() -> (TempDirGuard, Store) {
        let dir = std::env::temp_dir().join(format!("flip-baselines-test-{}", new_uuid_v7()));
        fs::create_dir_all(&dir).unwrap();
        let paths = FlipPaths::from_data_dir(dir.clone());
        paths.ensure_dirs().unwrap();
        let kc = Arc::new(InMemoryKeychain::default());
        let store = Store::open(&paths, kc).unwrap();
        (TempDirGuard(dir), store)
    }

    #[test]
    fn baseline_crud_encryption_at_rest_and_secret_redaction() {
        let (_dir, store) = open_test_store();

        let secret_token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234";
        let meta = store
            .save_cluster_baseline(&ClusterBaselineSaveInput {
                name: "Prod Docker Golden".into(),
                command: "docker ps -a --format '{{json .}}'".into(),
                lens_kind: "docker_ps".into(),
                host_count: 2,
                row_count: 1,
                private_task: false,
                payload: serde_json::json!({
                    "structured": {
                        "lens": "docker_ps",
                        "rows": [
                            {
                                "hostLabel": "web-01",
                                "cells": ["api", "nginx:1.25", format!("TOKEN={secret_token}")]
                            }
                        ]
                    }
                }),
            })
            .unwrap();

        // Raw encrypted blob must not contain plaintext host or secret
        {
            let conn = store.conn_lock();
            let raw_blob: Vec<u8> = conn
                .query_row(
                    "SELECT payload_enc FROM cluster_baselines WHERE id = ?1",
                    params![&meta.id],
                    |r| r.get(0),
                )
                .unwrap();
            let raw_lossy = String::from_utf8_lossy(&raw_blob);
            assert!(!raw_lossy.contains("nginx:1.25"));
            assert!(!raw_lossy.contains(secret_token));
        }

        // Decrypted payload must have redacted secret before persistence
        let rec = store.get_cluster_baseline(&meta.id).unwrap();
        let dumped = serde_json::to_string(&rec.payload).unwrap();
        assert!(dumped.contains("nginx:1.25"));
        assert!(!dumped.contains(secret_token));
        assert!(dumped.contains("[REDACTED"));

        // List with filter & without filter
        assert_eq!(
            store
                .list_cluster_baselines(Some("docker_ps"))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .list_cluster_baselines(Some("disk_usage"))
                .unwrap()
                .len(),
            0
        );
        assert_eq!(store.list_cluster_baselines(None).unwrap().len(), 1);

        // Delete removes baseline
        assert!(store.delete_cluster_baseline(&meta.id).unwrap());
        assert!(store.get_cluster_baseline(&meta.id).is_err());
    }

    #[test]
    fn baseline_rejects_private_tasks_and_enforces_count_and_vault_lock() {
        let (_dir, store) = open_test_store();

        let priv_err = store
            .save_cluster_baseline(&ClusterBaselineSaveInput {
                name: "Private Run".into(),
                command: "ss -tlnp".into(),
                lens_kind: "listening_ports".into(),
                host_count: 1,
                row_count: 1,
                private_task: true,
                payload: serde_json::json!({ "structured": {} }),
            })
            .unwrap_err();
        assert_eq!(
            priv_err.to_payload().code,
            "CLUSTER_BASELINE_PRIVATE_TASK_BLOCKED"
        );

        // Vault lock prevents save and decrypt
        let saved = store
            .save_cluster_baseline(&ClusterBaselineSaveInput {
                name: "Baseline 1".into(),
                command: "df -Pk".into(),
                lens_kind: "disk_usage".into(),
                host_count: 1,
                row_count: 1,
                private_task: false,
                payload: serde_json::json!({ "structured": {} }),
            })
            .unwrap();

        store.lock_vault();
        assert!(store.get_cluster_baseline(&saved.id).is_err());
        assert!(
            store
                .save_cluster_baseline(&ClusterBaselineSaveInput {
                    name: "While Locked".into(),
                    command: "df -Pk".into(),
                    lens_kind: "disk_usage".into(),
                    host_count: 1,
                    row_count: 1,
                    private_task: false,
                    payload: serde_json::json!({ "structured": {} }),
                })
                .is_err()
        );
    }

    #[test]
    fn baseline_enforces_max_count_cap() {
        let (_dir, store) = open_test_store();
        for i in 0..MAX_CLUSTER_BASELINES {
            store
                .save_cluster_baseline(&ClusterBaselineSaveInput {
                    name: format!("Baseline #{i}"),
                    command: "df -Pk".into(),
                    lens_kind: "disk_usage".into(),
                    host_count: 1,
                    row_count: 1,
                    private_task: false,
                    payload: serde_json::json!({ "idx": i }),
                })
                .unwrap();
        }
        let err = store
            .save_cluster_baseline(&ClusterBaselineSaveInput {
                name: "Overflow".into(),
                command: "df -Pk".into(),
                lens_kind: "disk_usage".into(),
                host_count: 1,
                row_count: 1,
                private_task: false,
                payload: serde_json::json!({ "overflow": true }),
            })
            .unwrap_err();
        assert!(err.to_string().contains("Maximum"));
    }

    #[test]
    fn baseline_rejects_deep_json_and_redacts_secret_keys() {
        let (_dir, store) = open_test_store();

        // Build 40-level nested payload (> MAX_BASELINE_JSON_DEPTH = 32)
        let mut nested = serde_json::json!("leaf");
        for _ in 0..40 {
            nested = serde_json::json!([nested]);
        }
        let depth_err = store
            .save_cluster_baseline(&ClusterBaselineSaveInput {
                name: "Deep".into(),
                command: "df -Pk".into(),
                lens_kind: "disk_usage".into(),
                host_count: 1,
                row_count: 1,
                private_task: false,
                payload: serde_json::json!({ "deep": nested }),
            })
            .unwrap_err();
        assert!(depth_err.to_string().contains("nesting depth"));

        // Secret inside an object key must also be redacted
        let secret_token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234";
        let mut map = serde_json::Map::new();
        map.insert(format!("key:{secret_token}"), serde_json::json!("ok"));
        let saved = store
            .save_cluster_baseline(&ClusterBaselineSaveInput {
                name: "Secret Key".into(),
                command: "df -Pk".into(),
                lens_kind: "disk_usage".into(),
                host_count: 1,
                row_count: 1,
                private_task: false,
                payload: Value::Object(map),
            })
            .unwrap();
        let rec = store.get_cluster_baseline(&saved.id).unwrap();
        let dumped = serde_json::to_string(&rec.payload).unwrap();
        assert!(!dumped.contains(secret_token));
        assert!(dumped.contains("[REDACTED"));
    }
}
