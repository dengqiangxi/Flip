pub mod baselines;
pub mod entities;
pub mod history;
pub mod identity;
pub mod knowledge;
pub mod settings;
pub mod team_catalog;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{
    ARGON2_M_KIB, ARGON2_P_COST, ARGON2_T_COST, UnlockMode, VaultStatus, decrypt_db_field,
    derive_kek_from_passphrase, encrypt_db_field, random_bytes, random_key32, unwrap_dek, wrap_dek,
};
use crate::error::{FlipError, FlipResult};
use crate::keychain::KeychainBackend;
use crate::paths::{FlipPaths, set_mode_0600};
use crate::store::settings::{AppSettings, ThemeColors, ThemeDefinition, builtin_themes};

const SCHEMA_V1: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_meta (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS secrets (
    name TEXT PRIMARY KEY,
    value_enc BLOB NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    parent_group_id TEXT REFERENCES groups(id) ON DELETE SET NULL,
    ssh_config_json TEXT NOT NULL DEFAULT '{}',
    proxy_password_enc BLOB,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    address TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 22,
    group_id TEXT REFERENCES groups(id) ON DELETE SET NULL,
    ip_version TEXT,
    os_name TEXT,
    ssh_config_json TEXT NOT NULL DEFAULT '{}',
    proxy_password_enc BLOB,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_used_at TEXT
);

CREATE TABLE IF NOT EXISTS ssh_keys (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    key_type TEXT NOT NULL,
    storage_mode TEXT NOT NULL DEFAULT 'embedded',
    public_key TEXT NOT NULL,
    private_key_enc BLOB,
    private_key_path TEXT,
    passphrase_enc BLOB,
    is_encrypted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ssh_certificates (
    id TEXT PRIMARY KEY,
    ssh_key_id TEXT NOT NULL REFERENCES ssh_keys(id) ON DELETE CASCADE,
    certificate TEXT NOT NULL,
    label TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hardware_keys (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    public_key TEXT NOT NULL,
    storage TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS identities (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    username TEXT NOT NULL,
    password_enc BLOB,
    ssh_key_id TEXT REFERENCES ssh_keys(id) ON DELETE SET NULL,
    hardware_key_id TEXT REFERENCES hardware_keys(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS known_hosts (
    id TEXT PRIMARY KEY,
    hostnames TEXT NOT NULL,
    marker TEXT NOT NULL DEFAULT '',
    key_type TEXT NOT NULL,
    public_key TEXT NOT NULL,
    added_at TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'app'
);

CREATE TABLE IF NOT EXISTS port_forward_rules (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    bind_address TEXT NOT NULL DEFAULT '127.0.0.1',
    local_port INTEGER NOT NULL,
    target_host TEXT,
    target_port INTEGER,
    enabled INTEGER NOT NULL DEFAULT 1,
    auto_start INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS host_chains (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS host_chain_hops (
    chain_id TEXT NOT NULL REFERENCES host_chains(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE RESTRICT,
    PRIMARY KEY (chain_id, seq)
);

CREATE TABLE IF NOT EXISTS snippets (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    script TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tags (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    color TEXT
);

CREATE TABLE IF NOT EXISTS host_tags (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    tag_id TEXT NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    PRIMARY KEY (host_id, tag_id)
);

CREATE TABLE IF NOT EXISTS snippet_tags (
    snippet_id TEXT NOT NULL REFERENCES snippets(id) ON DELETE CASCADE,
    tag_id TEXT NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    PRIMARY KEY (snippet_id, tag_id)
);

CREATE TABLE IF NOT EXISTS command_history (
    id TEXT PRIMARY KEY,
    command TEXT NOT NULL,
    host_id TEXT,
    cwd TEXT,
    exit_code INTEGER,
    duration_ms INTEGER,
    started_at TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'osc1337',
    session_id TEXT,
    shell TEXT
);

CREATE VIRTUAL TABLE IF NOT EXISTS command_history_fts USING fts5(
    command,
    content='command_history',
    content_rowid='rowid'
);

CREATE TABLE IF NOT EXISTS session_logs (
    id TEXT PRIMARY KEY,
    connection_id TEXT NOT NULL,
    host_label TEXT NOT NULL,
    file_name TEXT NOT NULL,
    size INTEGER NOT NULL DEFAULT 0,
    encrypted INTEGER NOT NULL DEFAULT 1,
    key_enc BLOB,
    checksum TEXT,
    command_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'recording',
    started_at TEXT NOT NULL,
    ended_at TEXT
);

CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    layout_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS themes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    colors_json TEXT NOT NULL,
    is_builtin INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS mcp_servers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    transport TEXT NOT NULL,
    command TEXT,
    args_json TEXT,
    env_refs_json TEXT,
    url TEXT,
    auth_ref TEXT,
    enabled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_clients (
    id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL,
    client_fingerprint TEXT NOT NULL,
    scopes_json TEXT NOT NULL,
    granted_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS mcp_audit_log (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    client_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    params_summary TEXT NOT NULL,
    result_status TEXT NOT NULL,
    session_id TEXT
);
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceRecord {
    pub id: String,
    pub name: String,
    pub layout_json: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TagRecord {
    pub id: String,
    pub name: String,
    pub color: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncTombstoneRecord {
    pub entity_type: String,
    pub entity_id: String,
    #[serde(default)]
    pub natural_key: String,
    pub deleted_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerRecord {
    pub id: String,
    pub name: String,
    pub transport: String,
    pub command: Option<String>,
    pub args_json: Option<String>,
    pub env_refs_json: Option<String>,
    pub url: Option<String>,
    pub auth_ref: Option<String>,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultMetaRecord {
    mode: UnlockMode,
    key_version: u32,
    dek_wrapped: Vec<u8>,
    kdf_salt: Option<[u8; 16]>,
    kdf_m_kib: Option<u32>,
    kdf_t_cost: Option<u32>,
    kdf_p_cost: Option<u32>,
}

pub fn now_iso_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{secs}")
}

/// Parse a Unix-seconds timestamp string stored by `now_iso_utc()` for LWW comparison.
pub fn parse_ts_secs(raw: &str) -> u64 {
    raw.trim().parse::<u64>().unwrap_or(0)
}

/// Stable natural key helpers shared between tombstone recording and bundle sync merging.
pub fn host_sync_natural_key(address: &str, port: u16, label: &str) -> String {
    format!(
        "{}|{}|{}",
        address.trim().to_ascii_lowercase(),
        port,
        label.trim()
    )
}

pub fn pf_rule_sync_natural_key(
    rule_type: &str,
    bind_address: &str,
    local_port: u16,
    target_host: Option<&str>,
    target_port: Option<u16>,
) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        rule_type.trim(),
        bind_address.trim(),
        local_port,
        target_host.unwrap_or("").trim(),
        target_port.unwrap_or(0)
    )
}

pub fn known_host_sync_natural_key(hostnames: &str, marker: &str, public_key: &str) -> String {
    format!(
        "{}|{}|{}",
        hostnames.trim(),
        marker.trim(),
        public_key.trim()
    )
}

pub(crate) fn record_tombstone_conn(
    conn: &Connection,
    entity_type: &str,
    entity_id: &str,
    natural_key: &str,
    deleted_at: &str,
) -> FlipResult<()> {
    conn.execute(
        "INSERT INTO sync_tombstones (entity_type, entity_id, natural_key, deleted_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(entity_type, entity_id) DO UPDATE SET
           natural_key = CASE WHEN excluded.natural_key != '' THEN excluded.natural_key ELSE sync_tombstones.natural_key END,
           deleted_at = CASE WHEN CAST(excluded.deleted_at AS INTEGER) >= CAST(sync_tombstones.deleted_at AS INTEGER)
                             THEN excluded.deleted_at ELSE sync_tombstones.deleted_at END",
        params![entity_type, entity_id, natural_key, deleted_at],
    )
    .map_err(|e| FlipError::Storage(e.to_string()))?;
    Ok(())
}

pub(crate) fn clear_tombstone_conn(
    conn: &Connection,
    entity_type: &str,
    entity_id: &str,
    natural_key: &str,
) -> FlipResult<()> {
    if natural_key.is_empty() {
        conn.execute(
            "DELETE FROM sync_tombstones WHERE entity_type = ?1 AND entity_id = ?2",
            params![entity_type, entity_id],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    } else {
        conn.execute(
            "DELETE FROM sync_tombstones WHERE entity_type = ?1 AND (entity_id = ?2 OR natural_key = ?3)",
            params![entity_type, entity_id, natural_key],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    }
    Ok(())
}

pub fn new_uuid_v7() -> String {
    Uuid::now_v7().to_string()
}

pub struct Store {
    conn: Mutex<Connection>,
    keychain: Arc<dyn KeychainBackend>,
    dek: Mutex<Option<Zeroizing<[u8; 32]>>>,
    vault_meta: Mutex<Option<VaultMetaRecord>>,
    /// Monotonic counter bumped (via SQLite `update_hook`) on every INSERT/UPDATE/DELETE that
    /// touches `hosts` or `groups`. Lets hot paths (e.g. per-keystroke protection checks) cache
    /// resolved host governance and only re-query SQLite after a relevant write.
    governance_epoch: Arc<AtomicU64>,
}

impl Store {
    pub fn open(paths: &FlipPaths, keychain: Arc<dyn KeychainBackend>) -> FlipResult<Self> {
        let store = Self::open_deferred_vault(paths, keychain)?;
        store.init_or_unlock_vault()?;
        set_mode_0600(&paths.db_path)?;
        Ok(store)
    }

    /// Open SQLite store and load `vault_meta` without contacting OS Keychain yet.
    /// Used by the GUI app so `NSApplication` and the main window reveal in the foreground
    /// BEFORE any macOS `SecurityAgent` Keychain dialog can run.
    pub fn open_deferred_vault(
        paths: &FlipPaths,
        keychain: Arc<dyn KeychainBackend>,
    ) -> FlipResult<Self> {
        paths.ensure_dirs()?;
        let mut conn = Connection::open(&paths.db_path)
            .map_err(|e| FlipError::Storage(format!("failed to open SQLite: {e}")))?;
        set_mode_0600(&paths.db_path)?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| FlipError::Storage(format!("SQLite pragmas failed: {e}")))?;

        // The store owns the only connection to this DB, so every host/group write is observed
        // here. Bumping before commit is safe: readers serialize on `conn` and re-query afterwards.
        let governance_epoch = Arc::new(AtomicU64::new(0));
        {
            let epoch = Arc::clone(&governance_epoch);
            // Must not be ignored: without this hook the input-protection cache would never be
            // invalidated, so fail the open instead of silently serving stale protection modes.
            conn.update_hook(Some(
                move |_action: rusqlite::hooks::Action, _db: &str, table: &str, _rowid: i64| {
                    if table == "hosts" || table == "groups" {
                        epoch.fetch_add(1, Ordering::AcqRel);
                    }
                },
            ))
            .map_err(|e| FlipError::Storage(format!("SQLite update hook failed: {e}")))?;
        }

        let store = Self {
            conn: Mutex::new(conn),
            keychain,
            dek: Mutex::new(None),
            vault_meta: Mutex::new(None),
            governance_epoch,
        };
        let migrated = store.run_migrations()?;
        if migrated {
            store.seed_defaults()?;
        } else {
            store.sync_builtin_themes()?;
        }
        if let Some(meta) = store.load_vault_meta()? {
            *store.vault_meta.lock().unwrap() = Some(meta);
        }
        set_mode_0600(&paths.db_path)?;
        Ok(store)
    }

    /// Idempotently initialize or auto-unlock the Keychain vault after `open_deferred_vault`.
    pub fn ensure_vault_initialized_or_unlocked(&self) -> FlipResult<VaultStatus> {
        if self.dek.lock().unwrap().is_none() {
            self.init_or_unlock_vault()?;
        }
        Ok(self.vault_status())
    }

    /// Current host/group change counter (see `governance_epoch` field). Any change in value
    /// means cached `resolve_host_governance` results must be discarded.
    pub fn governance_epoch(&self) -> u64 {
        self.governance_epoch.load(Ordering::Acquire)
    }

    fn run_migrations(&self) -> FlipResult<bool> {
        let mut conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );",
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;

        let applied_v1: Option<i64> = conn
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;

        let mut fresh_install = false;
        if applied_v1.is_none() {
            conn.execute_batch(SCHEMA_V1)
                .map_err(|e| FlipError::Storage(format!("schema v1 migration failed: {e}")))?;
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?1)",
                params![now_iso_utc()],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            fresh_install = true;
        }

        let applied_v2: Option<i64> = conn
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = 2",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;

        if applied_v2.is_none() {
            // Safe idempotent column additions on `snippets`
            let mut stmt = conn
                .prepare("PRAGMA table_info(snippets)")
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            let cols: Vec<String> = stmt
                .query_map([], |r| r.get(1))
                .map_err(|e| FlipError::Storage(e.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            drop(stmt);
            if !cols.iter().any(|c| c == "folder") {
                conn.execute("ALTER TABLE snippets ADD COLUMN folder TEXT", [])
                    .map_err(|e| FlipError::Storage(format!("schema v2 folder failed: {e}")))?;
            }
            if !cols.iter().any(|c| c == "confirm_before_run") {
                conn.execute(
                    "ALTER TABLE snippets ADD COLUMN confirm_before_run INTEGER NOT NULL DEFAULT 0",
                    [],
                )
                .map_err(|e| FlipError::Storage(format!("schema v2 confirm failed: {e}")))?;
            }
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (2, ?1)",
                params![now_iso_utc()],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        let applied_v3: Option<i64> = conn
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = 3",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;

        if applied_v3.is_none() {
            for table in ["groups", "hosts"] {
                let pragma = format!("PRAGMA table_info({table})");
                let mut stmt = conn
                    .prepare(&pragma)
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                let cols: Vec<String> = stmt
                    .query_map([], |r| r.get::<_, String>(1))
                    .map_err(|e| FlipError::Storage(e.to_string()))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| FlipError::Storage(e.to_string()))?;
                drop(stmt);
                if !cols.iter().any(|c| c == "password_enc") {
                    let sql = format!("ALTER TABLE {table} ADD COLUMN password_enc BLOB");
                    conn.execute(&sql, []).map_err(|e| {
                        FlipError::Storage(format!("schema v3 {table}.password_enc failed: {e}"))
                    })?;
                }
            }
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (3, ?1)",
                params![now_iso_utc()],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        let applied_v4: Option<i64> = conn
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = 4",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;

        if applied_v4.is_none() {
            let mut stmt = conn
                .prepare("PRAGMA table_info(session_logs)")
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            let cols: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| FlipError::Storage(e.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            drop(stmt);
            if !cols.iter().any(|c| c == "session_kind") {
                conn.execute(
                    "ALTER TABLE session_logs ADD COLUMN session_kind TEXT NOT NULL DEFAULT 'local'",
                    [],
                )
                .map_err(|e| FlipError::Storage(format!("schema v4 session_kind failed: {e}")))?;
            }
            if !cols.iter().any(|c| c == "last_cwd") {
                conn.execute("ALTER TABLE session_logs ADD COLUMN last_cwd TEXT", [])
                    .map_err(|e| FlipError::Storage(format!("schema v4 last_cwd failed: {e}")))?;
            }
            if !cols.iter().any(|c| c == "command_preview") {
                conn.execute(
                    "ALTER TABLE session_logs ADD COLUMN command_preview TEXT",
                    [],
                )
                .map_err(|e| {
                    FlipError::Storage(format!("schema v4 command_preview failed: {e}"))
                })?;
            }
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (4, ?1)",
                params![now_iso_utc()],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        // Schema v5: split-screen recording groups & millisecond start timestamps
        let applied_v5: Option<i64> = conn
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = 5",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;

        if applied_v5.is_none() {
            let mut stmt = conn
                .prepare("PRAGMA table_info(session_logs)")
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            let cols: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| FlipError::Storage(e.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            drop(stmt);
            if !cols.iter().any(|c| c == "recording_group_id") {
                conn.execute(
                    "ALTER TABLE session_logs ADD COLUMN recording_group_id TEXT",
                    [],
                )
                .map_err(|e| {
                    FlipError::Storage(format!("schema v5 recording_group_id failed: {e}"))
                })?;
            }
            if !cols.iter().any(|c| c == "started_at_ms") {
                conn.execute(
                    "ALTER TABLE session_logs ADD COLUMN started_at_ms INTEGER NOT NULL DEFAULT 0",
                    [],
                )
                .map_err(|e| FlipError::Storage(format!("schema v5 started_at_ms failed: {e}")))?;
            }
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS recording_groups (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    layout_json TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    started_at_ms INTEGER NOT NULL DEFAULT 0,
                    ended_at TEXT,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_session_logs_group ON session_logs(recording_group_id);",
            )
            .map_err(|e| FlipError::Storage(format!("schema v5 recording_groups failed: {e}")))?;

            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (5, ?1)",
                params![now_iso_utc()],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        // Schema v6 (v0.2): formal environment & protection_mode columns, MCP policy_json,
        // historical environment snapshots on command_history & session_logs, and legal indexes.
        // Wrapped in a single SQLite transaction so interrupted migrations roll back atomically.
        let applied_v6: Option<i64> = conn
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = 6",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;

        if applied_v6.is_none() {
            let tx = conn
                .transaction()
                .map_err(|e| FlipError::Storage(format!("schema v6 begin tx failed: {e}")))?;

            let table_has_col =
                |tx: &rusqlite::Transaction<'_>, table: &str, col: &str| -> FlipResult<bool> {
                    let pragma = format!("PRAGMA table_info({table})");
                    let mut stmt = tx
                        .prepare(&pragma)
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    let cols: Vec<String> = stmt
                        .query_map([], |r| r.get::<_, String>(1))
                        .map_err(|e| FlipError::Storage(e.to_string()))?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    Ok(cols.iter().any(|c| c == col))
                };

            for table in ["groups", "hosts"] {
                if !table_has_col(&tx, table, "environment")? {
                    tx.execute(
                        &format!("ALTER TABLE {table} ADD COLUMN environment TEXT"),
                        [],
                    )
                    .map_err(|e| {
                        FlipError::Storage(format!("schema v6 {table}.environment failed: {e}"))
                    })?;
                }
                if !table_has_col(&tx, table, "protection_mode")? {
                    tx.execute(
                        &format!("ALTER TABLE {table} ADD COLUMN protection_mode TEXT"),
                        [],
                    )
                    .map_err(|e| {
                        FlipError::Storage(format!("schema v6 {table}.protection_mode failed: {e}"))
                    })?;
                }
            }

            if !table_has_col(&tx, "mcp_clients", "policy_json")? {
                tx.execute(
                    "ALTER TABLE mcp_clients ADD COLUMN policy_json TEXT NOT NULL DEFAULT '{}'",
                    [],
                )
                .map_err(|e| {
                    FlipError::Storage(format!("schema v6 mcp_clients.policy_json failed: {e}"))
                })?;
            }

            if !table_has_col(&tx, "command_history", "environment")? {
                tx.execute(
                    "ALTER TABLE command_history ADD COLUMN environment TEXT",
                    [],
                )
                .map_err(|e| {
                    FlipError::Storage(format!("schema v6 command_history.environment failed: {e}"))
                })?;
            }

            if !table_has_col(&tx, "session_logs", "host_id")? {
                tx.execute("ALTER TABLE session_logs ADD COLUMN host_id TEXT", [])
                    .map_err(|e| {
                        FlipError::Storage(format!("schema v6 session_logs.host_id failed: {e}"))
                    })?;
            }
            if !table_has_col(&tx, "session_logs", "environment")? {
                tx.execute("ALTER TABLE session_logs ADD COLUMN environment TEXT", [])
                    .map_err(|e| {
                        FlipError::Storage(format!(
                            "schema v6 session_logs.environment failed: {e}"
                        ))
                    })?;
            }

            tx.execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_command_history_source ON command_history(source);
                 CREATE INDEX IF NOT EXISTS idx_command_history_env ON command_history(environment);
                 CREATE INDEX IF NOT EXISTS idx_session_logs_host_id ON session_logs(host_id);",
            )
            .map_err(|e| FlipError::Storage(format!("schema v6 indexes failed: {e}")))?;

            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (6, ?1)",
                params![now_iso_utc()],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;

            tx.commit()
                .map_err(|e| FlipError::Storage(format!("schema v6 commit failed: {e}")))?;
        }

        // Schema v7 (v0.3): host asset metadata (is_favorite, notes, owner, purpose)
        // and local-only SFTP resumable transfer checkpoints table + indexes.
        // Wrapped in a single SQLite transaction with per-column idempotency checks.
        let applied_v7: Option<i64> = conn
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = 7",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;

        if applied_v7.is_none() {
            let tx = conn
                .transaction()
                .map_err(|e| FlipError::Storage(format!("schema v7 begin tx failed: {e}")))?;

            let table_has_col =
                |tx: &rusqlite::Transaction<'_>, table: &str, col: &str| -> FlipResult<bool> {
                    let pragma = format!("PRAGMA table_info({table})");
                    let mut stmt = tx
                        .prepare(&pragma)
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    let cols: Vec<String> = stmt
                        .query_map([], |r| r.get::<_, String>(1))
                        .map_err(|e| FlipError::Storage(e.to_string()))?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    Ok(cols.iter().any(|c| c == col))
                };

            if !table_has_col(&tx, "hosts", "is_favorite")? {
                tx.execute(
                    "ALTER TABLE hosts ADD COLUMN is_favorite INTEGER NOT NULL DEFAULT 0",
                    [],
                )
                .map_err(|e| {
                    FlipError::Storage(format!("schema v7 hosts.is_favorite failed: {e}"))
                })?;
            }
            for col in ["notes", "owner", "purpose"] {
                if !table_has_col(&tx, "hosts", col)? {
                    tx.execute(&format!("ALTER TABLE hosts ADD COLUMN {col} TEXT"), [])
                        .map_err(|e| {
                            FlipError::Storage(format!("schema v7 hosts.{col} failed: {e}"))
                        })?;
                }
            }

            tx.execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_hosts_favorite
                     ON hosts(is_favorite DESC, last_used_at DESC);

                 CREATE TABLE IF NOT EXISTS sftp_resume_checkpoints (
                     id TEXT PRIMARY KEY,
                     host_id TEXT,
                     direction TEXT NOT NULL,
                     local_path TEXT NOT NULL,
                     remote_path TEXT NOT NULL,
                     temp_path TEXT NOT NULL,
                     source_size INTEGER NOT NULL,
                     source_mtime INTEGER,
                     source_head_sha256 TEXT NOT NULL,
                     transferred_bytes INTEGER NOT NULL,
                     tail_window_offset INTEGER NOT NULL,
                     tail_window_sha256 TEXT NOT NULL,
                     conflict_policy TEXT NOT NULL DEFAULT 'overwrite',
                     created_at TEXT NOT NULL,
                     updated_at TEXT NOT NULL,
                     expires_at TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_sftp_resume_lookup
                     ON sftp_resume_checkpoints(host_id, direction, local_path, remote_path);
                 CREATE INDEX IF NOT EXISTS idx_sftp_resume_expires
                     ON sftp_resume_checkpoints(expires_at);",
            )
            .map_err(|e| FlipError::Storage(format!("schema v7 tables/indexes failed: {e}")))?;

            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (7, ?1)",
                params![now_iso_utc()],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;

            tx.commit()
                .map_err(|e| FlipError::Storage(format!("schema v7 commit failed: {e}")))?;
        }

        // Schema v8 (v0.5): atomic single-transaction migration covering BOTH:
        //  1. Extended `mcp_audit_log` columns & indexes for AI Ops Center timeline metadata
        //     (zero raw file bodies persisted; D2 / P2-4 / P2-5)
        //  2. `ops_knowledge` structured host/group operational knowledge table (M3 / P2-5)
        let applied_v8: Option<i64> = conn
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = 8",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;

        if applied_v8.is_none() {
            let tx = conn
                .transaction()
                .map_err(|e| FlipError::Storage(format!("schema v8 begin tx failed: {e}")))?;

            let table_has_col =
                |tx: &rusqlite::Transaction<'_>, table: &str, col: &str| -> FlipResult<bool> {
                    let pragma = format!("PRAGMA table_info({table})");
                    let mut stmt = tx
                        .prepare(&pragma)
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    let cols: Vec<String> = stmt
                        .query_map([], |r| r.get::<_, String>(1))
                        .map_err(|e| FlipError::Storage(e.to_string()))?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| FlipError::Storage(e.to_string()))?;
                    Ok(cols.iter().any(|c| c == col))
                };

            let audit_cols: &[(&str, &str)] = &[
                ("actor_kind", "TEXT NOT NULL DEFAULT 'mcp'"),
                ("client_name", "TEXT"),
                ("target_hosts_json", "TEXT"),
                ("max_env", "TEXT"),
                ("approval_outcome", "TEXT"),
                ("execution_outcome", "TEXT NOT NULL DEFAULT 'succeeded'"),
                ("failed_host_count", "INTEGER NOT NULL DEFAULT 0"),
                ("unknown_host_count", "INTEGER NOT NULL DEFAULT 0"),
                ("pending_verify_count", "INTEGER NOT NULL DEFAULT 0"),
                ("duration_ms", "INTEGER"),
                ("change_stats_json", "TEXT"),
                ("rollback_id", "TEXT"),
                ("pending_verify_ids_json", "TEXT"),
                ("error_code", "TEXT"),
                ("private_session", "INTEGER NOT NULL DEFAULT 0"),
            ];
            for (col, ddl) in audit_cols {
                if !table_has_col(&tx, "mcp_audit_log", col)? {
                    tx.execute(
                        &format!("ALTER TABLE mcp_audit_log ADD COLUMN {col} {ddl}"),
                        [],
                    )
                    .map_err(|e| {
                        FlipError::Storage(format!("schema v8 mcp_audit_log.{col} failed: {e}"))
                    })?;
                }
            }

            // Backfill legacy rows' `execution_outcome` truthfully from `result_status`
            tx.execute(
                "UPDATE mcp_audit_log
                 SET execution_outcome = CASE
                     WHEN result_status = 'ok' THEN 'succeeded'
                     WHEN result_status LIKE 'denied:%' THEN 'denied'
                     WHEN result_status LIKE '%TIMEOUT%' THEN 'timed_out'
                     ELSE 'failed'
                 END
                 WHERE execution_outcome = 'succeeded' AND result_status != 'ok'",
                [],
            )
            .map_err(|e| FlipError::Storage(format!("schema v8 backfill failed: {e}")))?;

            tx.execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_mcp_audit_ts
                     ON mcp_audit_log(ts DESC);
                 CREATE INDEX IF NOT EXISTS idx_mcp_audit_client_ts
                     ON mcp_audit_log(client_id, ts DESC);
                 CREATE INDEX IF NOT EXISTS idx_mcp_audit_outcome
                     ON mcp_audit_log(execution_outcome, ts DESC);

                 CREATE TABLE IF NOT EXISTS ops_knowledge (
                     id TEXT PRIMARY KEY,
                     scope_type TEXT NOT NULL CHECK(scope_type IN ('host', 'group')),
                     scope_id TEXT NOT NULL,
                     role_summary TEXT NOT NULL DEFAULT '',
                     services_json TEXT NOT NULL DEFAULT '[]',
                     log_paths_json TEXT NOT NULL DEFAULT '[]',
                     runbooks_json TEXT NOT NULL DEFAULT '[]',
                     guardrails_text TEXT NOT NULL DEFAULT '',
                     updated_at TEXT NOT NULL,
                     UNIQUE(scope_type, scope_id)
                 );
                 CREATE INDEX IF NOT EXISTS idx_ops_knowledge_scope
                     ON ops_knowledge(scope_type, scope_id);",
            )
            .map_err(|e| FlipError::Storage(format!("schema v8 tables/indexes failed: {e}")))?;

            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (8, ?1)",
                params![now_iso_utc()],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;

            tx.commit()
                .map_err(|e| FlipError::Storage(format!("schema v8 commit failed: {e}")))?;
        }

        // Schema v9: sync_tombstones for LWW delete propagation across iCloud E2EE sync
        let has_v9: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 9)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if !has_v9 {
            let tx = conn
                .transaction()
                .map_err(|e| FlipError::Storage(format!("schema v9 begin failed: {e}")))?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS sync_tombstones (
                     entity_type TEXT NOT NULL,
                     entity_id TEXT NOT NULL,
                     natural_key TEXT NOT NULL DEFAULT '',
                     deleted_at TEXT NOT NULL,
                     PRIMARY KEY (entity_type, entity_id)
                 );
                 CREATE INDEX IF NOT EXISTS idx_sync_tombstones_natural_key
                     ON sync_tombstones(entity_type, natural_key);
                 CREATE INDEX IF NOT EXISTS idx_sync_tombstones_deleted_at
                     ON sync_tombstones(deleted_at);",
            )
            .map_err(|e| FlipError::Storage(format!("schema v9 sync_tombstones failed: {e}")))?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (9, ?1)",
                params![now_iso_utc()],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            tx.commit()
                .map_err(|e| FlipError::Storage(format!("schema v9 commit failed: {e}")))?;
        }

        // Schema v10: persisted metadata-only cluster rollback index (no raw file bytes!)
        let has_v10: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 10)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if !has_v10 {
            let tx = conn
                .transaction()
                .map_err(|e| FlipError::Storage(format!("schema v10 begin failed: {e}")))?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS cluster_rollback_batches (
                     rollback_id TEXT PRIMARY KEY,
                     task_id TEXT NOT NULL,
                     owner_window TEXT NOT NULL,
                     initiated_by_json TEXT NOT NULL,
                     created_at TEXT NOT NULL,
                     expires_at_ms INTEGER NOT NULL,
                     remote_path TEXT NOT NULL,
                     total_bytes INTEGER NOT NULL DEFAULT 0,
                     hosts_json TEXT NOT NULL DEFAULT '[]'
                 );
                 CREATE INDEX IF NOT EXISTS idx_cluster_rollback_created
                     ON cluster_rollback_batches(created_at DESC);",
            )
            .map_err(|e| {
                FlipError::Storage(format!("schema v10 cluster_rollback_batches failed: {e}"))
            })?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (10, ?1)",
                params![now_iso_utc()],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            tx.commit()
                .map_err(|e| FlipError::Storage(format!("schema v10 commit failed: {e}")))?;
        }

        // Schema v11: DEK-encrypted Cluster Structured Lens baseline snapshots
        let has_v11: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 11)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if !has_v11 {
            let tx = conn
                .transaction()
                .map_err(|e| FlipError::Storage(format!("schema v11 begin failed: {e}")))?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS cluster_baselines (
                     id TEXT PRIMARY KEY,
                     name TEXT NOT NULL,
                     command TEXT NOT NULL,
                     lens_kind TEXT NOT NULL,
                     host_count INTEGER NOT NULL DEFAULT 0,
                     row_count INTEGER NOT NULL DEFAULT 0,
                     payload_enc BLOB NOT NULL,
                     created_at TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_cluster_baselines_lens_created
                     ON cluster_baselines(lens_kind, created_at DESC);",
            )
            .map_err(|e| FlipError::Storage(format!("schema v11 cluster_baselines failed: {e}")))?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (11, ?1)",
                params![now_iso_utc()],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            tx.commit()
                .map_err(|e| FlipError::Storage(format!("schema v11 commit failed: {e}")))?;
        }

        // Schema v12: Read-only Git-backed Team Catalog subscriptions & entity mappings
        let has_v12: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 12)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if !has_v12 {
            let tx = conn
                .transaction()
                .map_err(|e| FlipError::Storage(format!("schema v12 begin failed: {e}")))?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS team_catalog_sources (
                     id TEXT PRIMARY KEY,
                     name TEXT NOT NULL,
                     repo_url TEXT NOT NULL,
                     branch TEXT NOT NULL DEFAULT 'main',
                     file_path TEXT NOT NULL DEFAULT 'flip-team-catalog.json',
                     ssh_key_path TEXT,
                     username TEXT,
                     auto_refresh INTEGER NOT NULL DEFAULT 0,
                     last_commit_sha TEXT,
                     last_synced_at TEXT,
                     last_status TEXT,
                     created_at TEXT NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS team_catalog_mappings (
                     source_id TEXT NOT NULL,
                     entity_kind TEXT NOT NULL,
                     remote_key TEXT NOT NULL,
                     local_id TEXT NOT NULL,
                     PRIMARY KEY (source_id, entity_kind, remote_key)
                 );
                 CREATE INDEX IF NOT EXISTS idx_team_catalog_mappings_local
                     ON team_catalog_mappings(source_id, local_id);",
            )
            .map_err(|e| FlipError::Storage(format!("schema v12 team_catalog failed: {e}")))?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (12, ?1)",
                params![now_iso_utc()],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
            tx.commit()
                .map_err(|e| FlipError::Storage(format!("schema v12 commit failed: {e}")))?;
        }

        Ok(fresh_install)
    }

    fn seed_defaults(&self) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        for theme in builtin_themes() {
            let colors_json = serde_json::to_string(&theme.colors)
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            conn.execute(
                "INSERT OR IGNORE INTO themes (id, name, colors_json, is_builtin) VALUES (?1, ?2, ?3, 1)",
                params![theme.id, theme.name, colors_json],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        let default_settings = AppSettings::default();
        let settings_json = serde_json::to_string(&default_settings)
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT OR IGNORE INTO settings (key, value_json) VALUES ('app', ?1)",
            params![settings_json],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    fn sync_builtin_themes(&self) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        for theme in builtin_themes() {
            let colors_json = serde_json::to_string(&theme.colors)
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            conn.execute(
                "INSERT INTO themes (id, name, colors_json, is_builtin) VALUES (?1, ?2, ?3, 1)
                 ON CONFLICT(id) DO UPDATE SET name = excluded.name, colors_json = excluded.colors_json WHERE is_builtin = 1",
                params![theme.id, theme.name, colors_json],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    fn load_vault_meta(&self) -> FlipResult<Option<VaultMetaRecord>> {
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row(
                "SELECT value_json FROM vault_meta WHERE key = 'primary'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        match raw {
            Some(s) => {
                let meta: VaultMetaRecord = serde_json::from_str(&s)
                    .map_err(|e| FlipError::Storage(format!("corrupt vault_meta: {e}")))?;
                Ok(Some(meta))
            }
            None => Ok(None),
        }
    }

    fn save_vault_meta(&self, meta: &VaultMetaRecord) -> FlipResult<()> {
        let raw = serde_json::to_string(meta).map_err(|e| FlipError::Storage(e.to_string()))?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO vault_meta (key, value_json) VALUES ('primary', ?1)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            params![raw],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        *self.vault_meta.lock().unwrap() = Some(meta.clone());
        Ok(())
    }

    /// Auto-initialize or unlock KEK/DEK two-tier vault using Keychain; if Keychain is unavailable,
    /// leaves vault locked ready for Argon2id passphrase setup/unlock (§7.6).
    fn init_or_unlock_vault(&self) -> FlipResult<()> {
        if let Some(meta) = self.load_vault_meta()? {
            *self.vault_meta.lock().unwrap() = Some(meta.clone());
            if meta.mode == UnlockMode::Keychain
                && let Ok(Some(kek)) = self.keychain.get_kek()
            {
                let dek = unwrap_dek(&kek, meta.key_version, &meta.dek_wrapped)?;
                *self.dek.lock().unwrap() = Some(dek);
            }
            return Ok(());
        }

        // First boot: try Keychain KEK + random 32B DEK
        if self.keychain.is_available() {
            let kek = match self.keychain.get_kek() {
                Ok(Some(existing)) => existing,
                Ok(None) => {
                    let fresh = random_key32()?;
                    if self.keychain.set_kek(&fresh).is_ok() {
                        fresh
                    } else {
                        return Ok(()); // Fall back to passphrase mode
                    }
                }
                Err(_) => return Ok(()), // Keychain denied/unavailable -> wait for passphrase fallback
            };
            let dek = random_key32()?;
            let wrapped = wrap_dek(&kek, 1, &dek)?;
            let meta = VaultMetaRecord {
                mode: UnlockMode::Keychain,
                key_version: 1,
                dek_wrapped: wrapped,
                kdf_salt: None,
                kdf_m_kib: None,
                kdf_t_cost: None,
                kdf_p_cost: None,
            };
            self.save_vault_meta(&meta)?;
            *self.dek.lock().unwrap() = Some(dek);
        }
        Ok(())
    }

    pub fn vault_status(&self) -> VaultStatus {
        let unlocked = self.dek.lock().unwrap().is_some();
        let meta = self.vault_meta.lock().unwrap().clone();
        let kc_avail = self.keychain.is_available();
        match meta {
            Some(m) => {
                let warning = if m.mode == UnlockMode::Passphrase {
                    Some("当前使用本地口令降级模式（未使用 macOS Keychain）".into())
                } else if !unlocked {
                    Some("Keychain 未解锁或无访问权限，请授权或切换口令模式".into())
                } else {
                    None
                };
                VaultStatus {
                    unlocked,
                    mode: m.mode,
                    key_version: m.key_version,
                    keychain_available: kc_avail,
                    warning,
                }
            }
            None => VaultStatus {
                unlocked: false,
                mode: UnlockMode::Passphrase,
                key_version: 0,
                keychain_available: kc_avail,
                warning: Some("Keychain 不可用，请设置本地主口令初始化加密库".into()),
            },
        }
    }

    /// Initialize or unlock vault with a local passphrase (Argon2id m=64MiB, t=3, p=4).
    pub fn unlock_or_init_passphrase(&self, passphrase: &str) -> FlipResult<VaultStatus> {
        if passphrase.len() < 6 {
            return Err(FlipError::InvalidArgument(
                "passphrase must be at least 6 characters".into(),
            ));
        }
        let existing = self.vault_meta.lock().unwrap().clone();
        match existing {
            Some(meta) if meta.mode == UnlockMode::Passphrase => {
                let salt = meta
                    .kdf_salt
                    .ok_or_else(|| FlipError::Crypto("missing KDF salt in vault_meta".into()))?;
                let kek = derive_kek_from_passphrase(
                    passphrase.as_bytes(),
                    &salt,
                    meta.kdf_m_kib.unwrap_or(ARGON2_M_KIB),
                    meta.kdf_t_cost.unwrap_or(ARGON2_T_COST),
                    meta.kdf_p_cost.unwrap_or(ARGON2_P_COST),
                )?;
                let dek = unwrap_dek(&kek, meta.key_version, &meta.dek_wrapped)?;
                *self.dek.lock().unwrap() = Some(dek);
            }
            None => {
                let salt = random_bytes::<16>()?;
                let kek = derive_kek_from_passphrase(
                    passphrase.as_bytes(),
                    &salt,
                    ARGON2_M_KIB,
                    ARGON2_T_COST,
                    ARGON2_P_COST,
                )?;
                let dek = random_key32()?;
                let wrapped = wrap_dek(&kek, 1, &dek)?;
                let meta = VaultMetaRecord {
                    mode: UnlockMode::Passphrase,
                    key_version: 1,
                    dek_wrapped: wrapped,
                    kdf_salt: Some(salt),
                    kdf_m_kib: Some(ARGON2_M_KIB),
                    kdf_t_cost: Some(ARGON2_T_COST),
                    kdf_p_cost: Some(ARGON2_P_COST),
                };
                self.save_vault_meta(&meta)?;
                *self.dek.lock().unwrap() = Some(dek);
            }
            Some(_) => {
                return Err(FlipError::InvalidArgument(
                    "vault is in keychain mode; unlock via keychain or switch mode".into(),
                ));
            }
        }
        Ok(self.vault_status())
    }

    /// Lock the in-memory vault by zeroizing and dropping the cached DEK.
    pub fn lock_vault(&self) -> VaultStatus {
        *self.dek.lock().unwrap() = None;
        self.vault_status()
    }

    /// Unlock a Keychain-backed vault by re-fetching the KEK from Keychain and unwrapping the DEK.
    pub fn unlock_vault_from_keychain(&self) -> FlipResult<VaultStatus> {
        let existing = self.vault_meta.lock().unwrap().clone();
        let meta = match existing {
            Some(m) => m,
            None => self
                .load_vault_meta()?
                .ok_or_else(|| FlipError::Keychain("vault is not initialized yet".into()))?,
        };
        if meta.mode != UnlockMode::Keychain {
            return Err(FlipError::InvalidArgument(
                "vault is in passphrase mode; unlock using your vault passphrase".into(),
            ));
        }
        let kek = self
            .keychain
            .get_kek()?
            .ok_or_else(|| FlipError::Keychain("keychain KEK entry not found".into()))?;
        let dek = unwrap_dek(&kek, meta.key_version, &meta.dek_wrapped)?;
        *self.dek.lock().unwrap() = Some(dek);
        Ok(self.vault_status())
    }

    /// Rotate KEK by re-wrapping ONLY the single 32B DEK (zero re-encryption of business rows!).
    pub fn rotate_keychain_kek(&self) -> FlipResult<VaultStatus> {
        let dek = self.require_dek()?;
        let next_ver = self
            .vault_meta
            .lock()
            .unwrap()
            .as_ref()
            .map(|m| m.key_version + 1)
            .unwrap_or(1);
        let new_kek = random_key32()?;
        self.keychain.set_kek(&new_kek)?;
        let wrapped = wrap_dek(&new_kek, next_ver, &dek)?;
        let meta = VaultMetaRecord {
            mode: UnlockMode::Keychain,
            key_version: next_ver,
            dek_wrapped: wrapped,
            kdf_salt: None,
            kdf_m_kib: None,
            kdf_t_cost: None,
            kdf_p_cost: None,
        };
        self.save_vault_meta(&meta)?;
        Ok(self.vault_status())
    }

    pub fn require_dek(&self) -> FlipResult<Zeroizing<[u8; 32]>> {
        self.dek
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| FlipError::VaultLocked("vault is locked".into()))
    }

    pub(crate) fn conn_lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap()
    }

    #[cfg(test)]
    pub(crate) fn count_sql_queries<F, T>(&self, f: F) -> (usize, T)
    where
        F: FnOnce() -> T,
    {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let count = Arc::new(AtomicUsize::new(0));
        let count_cb = Arc::clone(&count);
        {
            let mut conn = self.conn.lock().unwrap();
            let _ = conn.trace_v2(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(move |_event: TraceEvent<'_>| {
                    count_cb.fetch_add(1, Ordering::SeqCst);
                }),
            );
        }
        let result = f();
        {
            let mut conn = self.conn.lock().unwrap();
            let _ = conn.trace_v2::<fn(TraceEvent<'_>)>(TraceEventCodes::empty(), None);
        }
        (count.load(Ordering::SeqCst), result)
    }

    // ---- Encrypted named secrets (`secrets` table, §7.5/§7.6 v1.6) ----

    pub fn set_secret(&self, name: &str, value: &[u8]) -> FlipResult<()> {
        let dek = self.require_dek()?;
        let ct = encrypt_db_field(&dek, "secrets", name, "value_enc", value)?;
        let now = now_iso_utc();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO secrets (name, value_enc, created_at, updated_at) VALUES (?1, ?2, ?3, ?3)
             ON CONFLICT(name) DO UPDATE SET value_enc = excluded.value_enc, updated_at = excluded.updated_at",
            params![name, ct, now],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_secret(&self, name: &str) -> FlipResult<Option<Zeroizing<Vec<u8>>>> {
        let dek = self.require_dek()?;
        let conn = self.conn.lock().unwrap();
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value_enc FROM secrets WHERE name = ?1",
                params![name],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        match blob {
            Some(b) => Ok(Some(decrypt_db_field(
                &dek,
                "secrets",
                name,
                "value_enc",
                &b,
            )?)),
            None => Ok(None),
        }
    }

    pub fn delete_secret(&self, name: &str) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM secrets WHERE name = ?1", params![name])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_secret_names(&self) -> FlipResult<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT name FROM secrets ORDER BY name ASC")
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn list_tags(&self) -> FlipResult<Vec<TagRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT id, name, color FROM tags ORDER BY name ASC")
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(TagRecord {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    color: r.get(2)?,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn list_workspaces(&self) -> FlipResult<Vec<WorkspaceRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT id, name, layout_json, updated_at FROM workspaces ORDER BY id ASC")
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(WorkspaceRecord {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    layout_json: r.get(2)?,
                    updated_at: r.get(3)?,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn list_mcp_servers(&self) -> FlipResult<Vec<McpServerRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, name, transport, command, args_json, env_refs_json, url, auth_ref, enabled, created_at, updated_at
                 FROM mcp_servers ORDER BY name ASC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(McpServerRecord {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    transport: r.get(2)?,
                    command: r.get(3)?,
                    args_json: r.get(4)?,
                    env_refs_json: r.get(5)?,
                    url: r.get(6)?,
                    auth_ref: r.get(7)?,
                    enabled: r.get::<_, i64>(8)? != 0,
                    created_at: r.get(9)?,
                    updated_at: r.get(10)?,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    // ---- Settings & Themes & Workspaces ----

    pub fn get_settings(&self) -> FlipResult<AppSettings> {
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row(
                "SELECT value_json FROM settings WHERE key = 'app'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        match raw {
            Some(s) => serde_json::from_str(&s).map_err(|e| FlipError::Storage(e.to_string())),
            None => Ok(AppSettings::default()),
        }
    }

    pub fn save_settings(&self, settings: &AppSettings) -> FlipResult<()> {
        flip_primitives::lens::validate_custom_lens_rules(&settings.custom_lenses)?;
        let raw = serde_json::to_string(settings).map_err(|e| FlipError::Storage(e.to_string()))?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO settings (key, value_json) VALUES ('app', ?1)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            params![raw],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_window_geometry(
        &self,
    ) -> FlipResult<Option<crate::store::settings::WindowGeometry>> {
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row(
                "SELECT value_json FROM settings WHERE key = 'window_geometry'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        match raw {
            Some(s) => Ok(serde_json::from_str(&s).ok()),
            None => Ok(None),
        }
    }

    pub fn save_window_geometry(
        &self,
        geo: &crate::store::settings::WindowGeometry,
    ) -> FlipResult<()> {
        let raw = serde_json::to_string(geo).map_err(|e| FlipError::Storage(e.to_string()))?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO settings (key, value_json) VALUES ('window_geometry', ?1)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            params![raw],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_themes(&self) -> FlipResult<Vec<ThemeDefinition>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT id, name, colors_json, is_builtin FROM themes ORDER BY is_builtin DESC, name ASC")
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                let id: String = r.get(0)?;
                let name: String = r.get(1)?;
                let colors_json: String = r.get(2)?;
                let is_builtin: i64 = r.get(3)?;
                Ok((id, name, colors_json, is_builtin != 0))
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, colors_json, is_builtin) =
                row.map_err(|e| FlipError::Storage(e.to_string()))?;
            let colors: ThemeColors = serde_json::from_str(&colors_json)
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            out.push(ThemeDefinition {
                id,
                name,
                is_builtin,
                colors,
            });
        }
        Ok(out)
    }

    pub fn save_custom_theme(&self, theme: &ThemeDefinition) -> FlipResult<ThemeDefinition> {
        let id = theme.id.trim();
        let name = theme.name.trim();
        if id.is_empty() || name.is_empty() {
            return Err(FlipError::InvalidArgument(
                "theme id and name cannot be empty".into(),
            ));
        }
        if crate::store::settings::BUILTIN_THEME_IDS.contains(&id) {
            return Err(FlipError::Constraint(format!(
                "cannot overwrite builtin theme '{id}'"
            )));
        }
        crate::store::settings::validate_theme_colors(&theme.colors)?;
        let colors_json =
            serde_json::to_string(&theme.colors).map_err(|e| FlipError::Storage(e.to_string()))?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO themes (id, name, colors_json, is_builtin) VALUES (?1, ?2, ?3, 0)
             ON CONFLICT(id) DO UPDATE SET name = excluded.name, colors_json = excluded.colors_json WHERE is_builtin = 0",
            params![id, name, colors_json],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        clear_tombstone_conn(&conn, "themes", id, id)?;
        Ok(ThemeDefinition {
            id: id.to_string(),
            name: name.to_string(),
            is_builtin: false,
            colors: theme.colors.clone(),
        })
    }

    pub fn delete_custom_theme(&self, id: &str) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        let is_builtin: Option<i64> = conn
            .query_row(
                "SELECT is_builtin FROM themes WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        match is_builtin {
            None => return Err(FlipError::NotFound(format!("theme not found: {id}"))),
            Some(b) if b != 0 => {
                return Err(FlipError::Constraint(format!(
                    "cannot delete builtin theme '{id}'"
                )));
            }
            _ => {}
        }
        let deleted = conn
            .execute(
                "DELETE FROM themes WHERE id = ?1 AND is_builtin = 0",
                params![id],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if deleted > 0 {
            record_tombstone_conn(&conn, "themes", id, id, &now_iso_utc())?;
        }
        Ok(())
    }

    pub fn save_active_workspace(&self, layout_json: &str) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        let now = now_iso_utc();
        conn.execute(
            "INSERT INTO workspaces (id, name, layout_json, updated_at) VALUES ('default', 'Default', ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET layout_json = excluded.layout_json, updated_at = excluded.updated_at",
            params![layout_json, now],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO settings (key, value_json) VALUES ('active_workspace_id', '\"default\"')
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            [],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_active_workspace(&self) -> FlipResult<Option<String>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT layout_json FROM workspaces WHERE id = 'default'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| FlipError::Storage(e.to_string()))
    }

    pub fn list_workspace_presets(&self) -> FlipResult<Vec<WorkspaceRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, name, layout_json, updated_at FROM workspaces WHERE id != 'default' ORDER BY updated_at DESC, name ASC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(WorkspaceRecord {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    layout_json: r.get(2)?,
                    updated_at: r.get(3)?,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn save_workspace_preset(
        &self,
        id: Option<&str>,
        name: &str,
        layout_json: &str,
    ) -> FlipResult<WorkspaceRecord> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(FlipError::InvalidArgument(
                "workspace preset name cannot be empty".into(),
            ));
        }
        let preset_id = match id.map(str::trim).filter(|s| !s.is_empty()) {
            Some("default") => {
                return Err(FlipError::Constraint(
                    "cannot overwrite reserved 'default' workspace via preset API".into(),
                ));
            }
            Some(existing) => existing.to_string(),
            None => new_uuid_v7(),
        };
        let now = now_iso_utc();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO workspaces (id, name, layout_json, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET name = excluded.name, layout_json = excluded.layout_json, updated_at = excluded.updated_at",
            params![preset_id, trimmed, layout_json, now],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        clear_tombstone_conn(&conn, "workspaces", &preset_id, trimmed)?;
        Ok(WorkspaceRecord {
            id: preset_id,
            name: trimmed.to_string(),
            layout_json: layout_json.to_string(),
            updated_at: now,
        })
    }

    pub fn delete_workspace_preset(&self, id: &str) -> FlipResult<()> {
        if id == "default" {
            return Err(FlipError::Constraint(
                "cannot delete reserved 'default' workspace".into(),
            ));
        }
        let conn = self.conn.lock().unwrap();
        let name: Option<String> = conn
            .query_row(
                "SELECT name FROM workspaces WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let deleted = conn
            .execute("DELETE FROM workspaces WHERE id = ?1", params![id])
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if deleted > 0 {
            let nkey = name.as_deref().map(str::trim).unwrap_or("");
            record_tombstone_conn(&conn, "workspaces", id, nkey, &now_iso_utc())?;
        }
        Ok(())
    }

    pub fn list_sync_tombstones(&self) -> FlipResult<Vec<SyncTombstoneRecord>> {
        let conn = self.conn.lock().unwrap();
        // Prune tombstones older than 180 days to keep table bounded.
        let now_secs = parse_ts_secs(&now_iso_utc());
        let cutoff = now_secs.saturating_sub(180 * 24 * 3600);
        let _ = conn.execute(
            "DELETE FROM sync_tombstones WHERE CAST(deleted_at AS INTEGER) > 0 AND CAST(deleted_at AS INTEGER) < ?1",
            params![cutoff as i64],
        );
        let mut stmt = conn
            .prepare(
                "SELECT entity_type, entity_id, natural_key, deleted_at
                 FROM sync_tombstones
                 ORDER BY entity_type ASC, entity_id ASC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(SyncTombstoneRecord {
                    entity_type: r.get(0)?,
                    entity_id: r.get(1)?,
                    natural_key: r.get(2)?,
                    deleted_at: r.get(3)?,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn record_sync_tombstone(
        &self,
        entity_type: &str,
        entity_id: &str,
        natural_key: &str,
        deleted_at: Option<&str>,
    ) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        let ts = deleted_at.map(str::to_string).unwrap_or_else(now_iso_utc);
        record_tombstone_conn(&conn, entity_type, entity_id, natural_key, &ts)
    }

    pub fn table_count(&self) -> FlipResult<i64> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'command_history_fts_%'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| FlipError::Storage(e.to_string()))
    }

    pub fn upsert_cluster_rollback_batch(
        &self,
        row: &PersistedClusterRollbackBatch,
    ) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO cluster_rollback_batches (
                 rollback_id, task_id, owner_window, initiated_by_json,
                 created_at, expires_at_ms, remote_path, total_bytes, hosts_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(rollback_id) DO UPDATE SET
                 expires_at_ms = excluded.expires_at_ms,
                 total_bytes = excluded.total_bytes,
                 hosts_json = excluded.hosts_json",
            params![
                row.rollback_id,
                row.task_id,
                row.owner_window,
                row.initiated_by_json,
                row.created_at,
                row.expires_at_ms as i64,
                row.remote_path,
                row.total_bytes as i64,
                row.hosts_json,
            ],
        )
        .map_err(|e| FlipError::Storage(format!("upsert cluster rollback batch failed: {e}")))?;
        // Keep persisted index bounded to the most recent 128 batches.
        let _ = conn.execute(
            "DELETE FROM cluster_rollback_batches
             WHERE rollback_id NOT IN (
                 SELECT rollback_id FROM cluster_rollback_batches
                 ORDER BY created_at DESC LIMIT 128
             )",
            [],
        );
        Ok(())
    }

    pub fn update_cluster_rollback_hosts_json(
        &self,
        rollback_id: &str,
        hosts_json: &str,
    ) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE cluster_rollback_batches SET hosts_json = ?2 WHERE rollback_id = ?1",
            params![rollback_id, hosts_json],
        )
        .map_err(|e| FlipError::Storage(format!("update cluster rollback hosts failed: {e}")))?;
        Ok(())
    }

    pub fn list_cluster_rollback_batches(
        &self,
        limit: usize,
    ) -> FlipResult<Vec<PersistedClusterRollbackBatch>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT rollback_id, task_id, owner_window, initiated_by_json,
                        created_at, expires_at_ms, remote_path, total_bytes, hosts_json
                 FROM cluster_rollback_batches
                 ORDER BY created_at ASC
                 LIMIT ?1",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit.clamp(1, 256) as i64], |r| {
                Ok(PersistedClusterRollbackBatch {
                    rollback_id: r.get(0)?,
                    task_id: r.get(1)?,
                    owner_window: r.get(2)?,
                    initiated_by_json: r.get(3)?,
                    created_at: r.get(4)?,
                    expires_at_ms: r.get::<_, i64>(5)?.max(0) as u64,
                    remote_path: r.get(6)?,
                    total_bytes: r.get::<_, i64>(7)?.max(0) as usize,
                    hosts_json: r.get(8)?,
                })
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn delete_cluster_rollback_batch(&self, rollback_id: &str) -> FlipResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM cluster_rollback_batches WHERE rollback_id = ?1",
            params![rollback_id],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedClusterRollbackBatch {
    pub rollback_id: String,
    pub task_id: String,
    pub owner_window: String,
    pub initiated_by_json: String,
    pub created_at: String,
    pub expires_at_ms: u64,
    pub remote_path: String,
    pub total_bytes: usize,
    pub hosts_json: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::{InMemoryKeychain, UnavailableKeychain};

    #[test]
    fn store_init_permissions_zero_plaintext_and_kek_rotation() {
        let dir = std::env::temp_dir().join(format!("flip-core-store-test-{}", new_uuid_v7()));
        let paths = FlipPaths::from_data_dir(dir.clone());
        let kc = Arc::new(InMemoryKeychain::default());
        let store = Store::open(&paths, kc).unwrap();

        assert!(store.vault_status().unlocked);
        assert_eq!(store.vault_status().mode, UnlockMode::Keychain);
        assert!(store.table_count().unwrap() >= 25);
        assert_eq!(store.list_themes().unwrap().len(), 7);

        let sentinel = "SUPER_SECRET_TOKEN_XYZ_98765";
        store
            .set_secret("OPENAI_API_KEY", sentinel.as_bytes())
            .unwrap();
        assert_eq!(
            store
                .get_secret("OPENAI_API_KEY")
                .unwrap()
                .unwrap()
                .as_slice(),
            sentinel.as_bytes()
        );

        // Rotate KEK -> existing encrypted secret MUST still decrypt with zero re-encryption!
        let st = store.rotate_keychain_kek().unwrap();
        assert_eq!(st.key_version, 2);
        assert_eq!(
            store
                .get_secret("OPENAI_API_KEY")
                .unwrap()
                .unwrap()
                .as_slice(),
            sentinel.as_bytes()
        );

        // Security self-check: zero plaintext secret anywhere in flip.db or WAL!
        let db_bytes = std::fs::read(&paths.db_path).unwrap();
        assert!(
            !db_bytes
                .windows(sentinel.len())
                .any(|w| w == sentinel.as_bytes()),
            "plaintext secret leaked into SQLite database!"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&paths.data_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let db_mode = std::fs::metadata(&paths.db_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(db_mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn passphrase_fallback_works_when_keychain_unavailable() {
        let dir = std::env::temp_dir().join(format!("flip-core-pw-test-{}", new_uuid_v7()));
        let paths = FlipPaths::from_data_dir(dir.clone());
        let store = Store::open(&paths, Arc::new(UnavailableKeychain)).unwrap();
        assert!(!store.vault_status().unlocked);

        let st = store.unlock_or_init_passphrase("my-strong-pass").unwrap();
        assert!(st.unlocked);
        assert_eq!(st.mode, UnlockMode::Passphrase);
        store.set_secret("MCP_TOKEN", b"tok-123").unwrap();
        drop(store);

        // Reopen with unavailable keychain -> locked until correct passphrase provided
        let store2 = Store::open(&paths, Arc::new(UnavailableKeychain)).unwrap();
        assert!(!store2.vault_status().unlocked);
        assert!(store2.unlock_or_init_passphrase("wrong-pass").is_err());
        store2.unlock_or_init_passphrase("my-strong-pass").unwrap();
        assert_eq!(
            store2.get_secret("MCP_TOKEN").unwrap().unwrap().as_slice(),
            b"tok-123"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn schema_v6_migration_upgrade_rollback_idempotency_and_index_plan() {
        let dir = std::env::temp_dir().join(format!("flip-v6-mig-test-{}", new_uuid_v7()));
        let paths = FlipPaths::from_data_dir(dir.clone());
        paths.ensure_dirs().unwrap();

        // 1. Construct a genuine v5 database (no v6 columns or indexes yet)
        {
            let mut conn = Connection::open(&paths.db_path).unwrap();
            conn.execute_batch(SCHEMA_V1).unwrap();
            // Apply v2..v5 columns & tables
            conn.execute_batch(
                "ALTER TABLE snippets ADD COLUMN folder TEXT;
                 ALTER TABLE snippets ADD COLUMN confirm_before_run INTEGER NOT NULL DEFAULT 0;
                 ALTER TABLE groups ADD COLUMN password_enc BLOB;
                 ALTER TABLE hosts ADD COLUMN password_enc BLOB;
                 ALTER TABLE session_logs ADD COLUMN session_kind TEXT NOT NULL DEFAULT 'local';
                 ALTER TABLE session_logs ADD COLUMN last_cwd TEXT;
                 ALTER TABLE session_logs ADD COLUMN command_preview TEXT;
                 ALTER TABLE session_logs ADD COLUMN recording_group_id TEXT;
                 ALTER TABLE session_logs ADD COLUMN started_at_ms INTEGER NOT NULL DEFAULT 0;
                 CREATE TABLE IF NOT EXISTS recording_groups (
                     id TEXT PRIMARY KEY,
                     title TEXT NOT NULL,
                     layout_json TEXT NOT NULL,
                     started_at TEXT NOT NULL,
                     started_at_ms INTEGER NOT NULL DEFAULT 0,
                     ended_at TEXT,
                     updated_at TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_session_logs_group ON session_logs(recording_group_id);",
            )
            .unwrap();
            let now = now_iso_utc();
            for v in 1..=5 {
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                    params![v, now],
                )
                .unwrap();
            }
            // Insert legacy v5 rows to ensure zero data loss across upgrade
            conn.execute(
                "INSERT INTO groups (id, label, created_at, updated_at) VALUES ('g1', 'Prod', ?1, ?1)",
                params![now],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO hosts (id, label, address, port, group_id, created_at, updated_at)
                 VALUES ('h1', 'web-01', '10.0.0.1', 22, 'g1', ?1, ?1)",
                params![now],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO command_history (id, command, started_at, source)
                 VALUES ('c1', 'uptime', ?1, 'batch')",
                params![now],
            )
            .unwrap();

            // 2. Simulate an interrupted migration transaction -> rollback leaves zero v6 columns
            {
                let tx = conn.transaction().unwrap();
                tx.execute("ALTER TABLE groups ADD COLUMN environment TEXT", [])
                    .unwrap();
                // Drop without commit => automatic rollback
            }
            let mut stmt = conn.prepare("PRAGMA table_info(groups)").unwrap();
            let cols: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert!(
                !cols.iter().any(|c| c == "environment"),
                "rolled-back v6 transaction must leave zero v6 columns"
            );
        }

        // 3. Open with Store::open -> upgrades v5 -> v6 cleanly in single transaction
        let kc: Arc<dyn KeychainBackend> = Arc::new(InMemoryKeychain::default());
        let store = Store::open(&paths, Arc::clone(&kc)).unwrap();
        {
            let conn = store.conn_lock();
            let v6: Option<i64> = conn
                .query_row(
                    "SELECT version FROM schema_migrations WHERE version = 6",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .unwrap();
            assert_eq!(v6, Some(6));

            let has_col = |table: &str, col: &str| -> bool {
                let mut stmt = conn
                    .prepare(&format!("PRAGMA table_info({table})"))
                    .unwrap();
                let cols: Vec<String> = stmt
                    .query_map([], |r| r.get::<_, String>(1))
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                cols.iter().any(|c| c == col)
            };
            for (table, col) in [
                ("groups", "environment"),
                ("groups", "protection_mode"),
                ("hosts", "environment"),
                ("hosts", "protection_mode"),
                ("mcp_clients", "policy_json"),
                ("command_history", "environment"),
                ("session_logs", "host_id"),
                ("session_logs", "environment"),
            ] {
                assert!(has_col(table, col), "missing v6 column {table}.{col}");
            }

            // Legacy data preserved
            let host_label: String = conn
                .query_row("SELECT label FROM hosts WHERE id = 'h1'", [], |r| r.get(0))
                .unwrap();
            assert_eq!(host_label, "web-01");

            // 4. Verify SQLite query planner uses idx_command_history_source
            let mut plan_stmt = conn
                .prepare(
                    "EXPLAIN QUERY PLAN SELECT command FROM command_history WHERE source = 'batch' ORDER BY rowid DESC LIMIT 30",
                )
                .unwrap();
            let plan_lines: Vec<String> = plan_stmt
                .query_map([], |r| r.get::<_, String>(3))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert!(
                plan_lines
                    .iter()
                    .any(|line| line.contains("idx_command_history_source")),
                "expected query plan to use idx_command_history_source, got: {plan_lines:?}"
            );
        }
        drop(store);

        // 5. Reopen normally (idempotent no-op)
        let store2 = Store::open(&paths, Arc::clone(&kc)).unwrap();
        // 6. Delete schema_migrations version=6 marker and reopen -> verifies per-column guards are idempotent
        {
            let conn = store2.conn_lock();
            conn.execute("DELETE FROM schema_migrations WHERE version = 6", [])
                .unwrap();
        }
        drop(store2);

        let store3 = Store::open(&paths, kc).unwrap();
        let batch_hist = store3.list_batch_command_history(10).unwrap();
        assert_eq!(batch_hist, vec!["uptime".to_string()]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_lock_and_keychain_unlock_roundtrip() {
        let dir = std::env::temp_dir().join(format!("flip-vault-lock-{}", new_uuid_v7()));
        let paths = FlipPaths::from_data_dir(dir.clone());
        let kc: Arc<dyn KeychainBackend> = Arc::new(InMemoryKeychain::default());
        let store = Store::open(&paths, kc).unwrap();

        assert!(store.vault_status().unlocked);
        store.set_secret("touchid_test", b"top-secret").unwrap();

        let locked = store.lock_vault();
        assert!(!locked.unlocked);
        assert!(matches!(
            store.get_secret("touchid_test"),
            Err(FlipError::VaultLocked(_))
        ));

        let unlocked = store.unlock_vault_from_keychain().unwrap();
        assert!(unlocked.unlocked);
        let read_back = store.get_secret("touchid_test").unwrap().unwrap();
        assert_eq!(&*read_back, b"top-secret");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
