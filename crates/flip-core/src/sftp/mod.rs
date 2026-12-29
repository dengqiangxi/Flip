#![allow(unused_imports)]
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use russh::client;
use russh_sftp::client::error::Error as SftpClientError;
use russh_sftp::client::{Config as SftpClientConfig, RawSftpSession, SftpSession};
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{Notify, Semaphore, broadcast};

use crate::error::{FlipError, FlipResult};
use crate::paths::{set_mode_0600, set_mode_0700};
use crate::ssh::client::{
    FlipSshHandler, JumpChainGuard, PromptRequester, SshConnectContext,
    open_ssh_authenticated_handle, resolve_connect_target,
};
use crate::ssh::pool::{PooledSshLease, SshTransportPool};
use crate::ssh::types::{ConnectionLogEntry, SshConnectRequest};
use crate::store::entities::{
    HostEnvironment, HostProtectionMode, SftpResumeCheckpointRecord, TempProtectionUnlockStatus,
};
use crate::store::settings::SftpSettings;
use crate::store::{Store, new_uuid_v7};

mod resume;
#[cfg(test)]
mod tests;
mod types;

use resume::*;
pub use types::*;

#[derive(Clone)]
pub(super) struct RawSftpChannelMeta {
    pub(super) raw: Arc<RawSftpSession>,
    pub(super) has_fsync: bool,
    pub(super) read_chunk_len: u32,
    pub(super) write_chunk_len: usize,
}

struct ActiveSftp {
    info: SftpSessionInfo,
    connect_req: Option<SshConnectRequest>,
    private_mode: AtomicBool,
    current_cwd: Mutex<String>,
    sftp: Arc<SftpSession>,
    store: Option<Arc<Store>>,
    supports_posix_rename: AtomicBool,
    /// Cached auxiliary `RawSftpSession` for 16-in-flight sliding-window download / upload pipelining.
    raw_sftp: tokio::sync::Mutex<Option<RawSftpChannelMeta>>,
    /// Keep dedicated SSH transport, pooled lease, & any jump-host chain alive for the lifetime of this SFTP session.
    _dedicated_handle: Option<Arc<client::Handle<FlipSshHandler>>>,
    _chain_guard: Option<Arc<JumpChainGuard>>,
    _pool_lease: Option<Arc<PooledSshLease>>,
}

impl ActiveSftp {
    fn ssh_handle(&self) -> Option<Arc<client::Handle<FlipSshHandler>>> {
        self._pool_lease
            .as_ref()
            .map(|l| Arc::clone(l.handle()))
            .or_else(|| self._dedicated_handle.as_ref().map(Arc::clone))
    }

    pub(super) async fn get_or_open_raw_sftp(&self) -> Option<RawSftpChannelMeta> {
        let mut guard = self.raw_sftp.lock().await;
        if let Some(meta) = guard.as_ref() {
            return Some(meta.clone());
        }
        let ssh_h = self.ssh_handle()?;
        let opened = open_raw_sftp_channel_on(&ssh_h).await.ok()?;
        *guard = Some(opened.clone());
        Some(opened)
    }

    pub(super) async fn invalidate_raw_sftp(&self) {
        let mut guard = self.raw_sftp.lock().await;
        *guard = None;
    }
}

pub struct SftpManager {
    sessions: Mutex<HashMap<String, Arc<ActiveSftp>>>,
    cancellations: Mutex<HashMap<String, Arc<AtomicBool>>>,
    edits: Mutex<HashMap<String, RemoteEditHandle>>,
    edit_watchers: Mutex<HashMap<String, Arc<AtomicBool>>>,
    data_dir: Mutex<Option<PathBuf>>,
    /// Subject-scoped temporary protection unlocks (`sftp_id -> expires_at`).
    /// Strictly limited to `HumanGui` actions — NEVER expands external MCP client permissions!
    temp_unlocks: Mutex<HashMap<String, Instant>>,
    ssh_pool: Mutex<Arc<SshTransportPool>>,
    progress_tx: broadcast::Sender<SftpTransferProgress>,
    edit_sync_tx: broadcast::Sender<SftpEditSyncEvent>,
}

impl Default for SftpManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SftpManager {
    pub fn new() -> Self {
        let (progress_tx, _) = broadcast::channel(512);
        let (edit_sync_tx, _) = broadcast::channel(128);
        Self {
            sessions: Mutex::new(HashMap::new()),
            cancellations: Mutex::new(HashMap::new()),
            edits: Mutex::new(HashMap::new()),
            edit_watchers: Mutex::new(HashMap::new()),
            data_dir: Mutex::new(None),
            temp_unlocks: Mutex::new(HashMap::new()),
            ssh_pool: Mutex::new(Arc::new(SshTransportPool::new())),
            progress_tx,
            edit_sync_tx,
        }
    }

    pub fn set_transport_pool(&self, pool: Arc<SshTransportPool>) {
        *self.ssh_pool.lock().unwrap() = pool;
    }

    pub fn transport_pool(&self) -> Arc<SshTransportPool> {
        Arc::clone(&self.ssh_pool.lock().unwrap())
    }

    pub fn grant_temp_unlock(
        &self,
        sftp_id: &str,
        duration_secs: u64,
    ) -> FlipResult<TempProtectionUnlockStatus> {
        let _ = self.get_active(sftp_id)?;
        let secs = if duration_secs == 0 {
            900
        } else {
            duration_secs.clamp(30, 3600)
        };
        let expires_at = Instant::now() + Duration::from_secs(secs);
        self.temp_unlocks
            .lock()
            .unwrap()
            .insert(sftp_id.to_string(), expires_at);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        Ok(TempProtectionUnlockStatus {
            target_id: sftp_id.to_string(),
            subject: "human_gui".into(),
            expires_at_epoch_ms: now_ms.saturating_add(secs * 1000),
            remaining_secs: secs,
        })
    }

    pub fn revoke_temp_unlock(&self, sftp_id: &str) -> FlipResult<()> {
        self.temp_unlocks.lock().unwrap().remove(sftp_id);
        Ok(())
    }

    pub fn get_temp_unlock_status(&self, sftp_id: &str) -> Option<TempProtectionUnlockStatus> {
        let mut map = self.temp_unlocks.lock().unwrap();
        let exp = *map.get(sftp_id)?;
        let now = Instant::now();
        if now >= exp {
            map.remove(sftp_id);
            return None;
        }
        let rem = exp.saturating_duration_since(now).as_secs().max(1);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        Some(TempProtectionUnlockStatus {
            target_id: sftp_id.to_string(),
            subject: "human_gui".into(),
            expires_at_epoch_ms: now_ms.saturating_add(rem * 1000),
            remaining_secs: rem,
        })
    }

    pub fn has_active_human_unlock(&self, sftp_id: &str) -> bool {
        let mut map = self.temp_unlocks.lock().unwrap();
        let Some(&exp) = map.get(sftp_id) else {
            return false;
        };
        if Instant::now() >= exp {
            map.remove(sftp_id);
            return false;
        }
        true
    }

    pub fn resolve_session_protection(&self, sftp_id: &str) -> HostProtectionMode {
        let Ok(active) = self.get_active(sftp_id) else {
            return HostProtectionMode::Standard;
        };
        if let (Some(st), Some(hid)) = (active.store.as_deref(), active.info.host_id.as_deref())
            && let Ok(gov) = st.resolve_host_governance(hid)
        {
            return gov.protection_mode;
        }
        HostProtectionMode::Standard
    }

    /// Enforce host protection mode before ANY remote SFTP write/delete/rename/chmod/mkdir.
    /// Human GUI temporary unlocks NEVER unlock `SftpWriteCaller::McpTool`.
    pub fn ensure_write_allowed(&self, sftp_id: &str, caller: SftpWriteCaller) -> FlipResult<()> {
        let prot = self.resolve_session_protection(sftp_id);
        if !prot.is_protected() {
            return Ok(());
        }
        let code = if prot == HostProtectionMode::StrictReadonly {
            "HOST_STRICT_READONLY_DENIED"
        } else {
            "HOST_PROTECTED_DENIED"
        };
        if caller == SftpWriteCaller::McpTool {
            return Err(FlipError::PolicyDenied {
                code: code.into(),
                stage: "sftp_protection".into(),
                message: format!(
                    "SFTP write blocked for MCP client: target host is in '{}' protection mode.",
                    prot.as_str()
                ),
            });
        }
        if self.has_active_human_unlock(sftp_id) {
            return Ok(());
        }
        Err(FlipError::PolicyDenied {
            code: code.into(),
            stage: "sftp_protection".into(),
            message: format!(
                "SFTP write blocked: target host is in '{}' protection mode. Temporarily unlock this SFTP session to modify remote files.",
                prot.as_str()
            ),
        })
    }

    /// Configure the Flip data directory for local `0600` safety backups under `<data_dir>/sftp-backups/`.
    pub fn set_data_dir(&self, dir: PathBuf) {
        *self.data_dir.lock().unwrap() = Some(dir);
    }

    /// Register an externally constructed `SftpSession` (used by wire-level fault-injection tests).
    pub fn register_sftp_session(
        &self,
        sftp_session: SftpSession,
        store: Option<Arc<Store>>,
        host_id: Option<String>,
        label: String,
        cwd: String,
    ) -> SftpSessionInfo {
        let sftp_id = new_uuid_v7();
        let info = SftpSessionInfo {
            sftp_id: sftp_id.clone(),
            host_id,
            label,
            cwd: cwd.clone(),
            used_independent_fallback: false,
            fallback_reason: None,
        };
        self.sessions.lock().unwrap().insert(
            sftp_id,
            Arc::new(ActiveSftp {
                info: info.clone(),
                connect_req: None,
                private_mode: AtomicBool::new(false),
                current_cwd: Mutex::new(cwd),
                sftp: Arc::new(sftp_session),
                store,
                supports_posix_rename: AtomicBool::new(true),
                raw_sftp: tokio::sync::Mutex::new(None),
                _dedicated_handle: None,
                _chain_guard: None,
                _pool_lease: None,
            }),
        );
        info
    }

    pub fn set_session_private_mode(&self, sftp_id: &str, private_mode: bool) -> FlipResult<()> {
        let active = self.get_active(sftp_id)?;
        active.private_mode.store(private_mode, Ordering::Release);
        Ok(())
    }

    /// Return `true` if `sftp_id` currently exists and is marked private.
    pub fn is_session_private(&self, sftp_id: &str) -> bool {
        let map = self.sessions.lock().unwrap();
        map.get(sftp_id)
            .is_some_and(|active| active.private_mode.load(Ordering::Acquire))
    }

    /// Return the `sftp_id` of an active NON-PRIVATE SFTP session for `host_id`.
    /// Private sessions (e.g., opened from a private terminal) are strictly excluded so normal
    /// cluster patch / rollback / verification tasks never implicitly reuse them.
    pub fn find_non_private_sftp_session_for_host(&self, host_id: &str) -> Option<String> {
        let map = self.sessions.lock().unwrap();
        map.values()
            .find(|active| {
                active.info.host_id.as_deref() == Some(host_id)
                    && !active.private_mode.load(Ordering::Acquire)
            })
            .map(|active| active.info.sftp_id.clone())
    }

    /// Resolve effective host environment (`dev` | `staging` | `unknown` | `prod`) from Schema v6
    /// `hosts.environment` / ancestor `groups.environment` inheritance.
    pub fn resolve_session_env(&self, sftp_id: &str) -> SftpWriteEnv {
        let Ok(active) = self.get_active(sftp_id) else {
            return SftpWriteEnv::Unknown;
        };
        resolve_env_for_host(active.store.as_deref(), active.info.host_id.as_deref())
    }

    pub fn subscribe_progress(&self) -> broadcast::Receiver<SftpTransferProgress> {
        self.progress_tx.subscribe()
    }

    pub fn subscribe_edit_sync(&self) -> broadcast::Receiver<SftpEditSyncEvent> {
        self.edit_sync_tx.subscribe()
    }

    pub fn list_edits(&self, sftp_id: &str) -> Vec<RemoteEditHandle> {
        self.edits
            .lock()
            .unwrap()
            .values()
            .filter(|edit| edit.sftp_id == sftp_id)
            .cloned()
            .collect()
    }

    pub fn list_sessions(&self) -> Vec<SftpSessionInfo> {
        self.sessions
            .lock()
            .unwrap()
            .values()
            .map(|s| {
                let mut info = s.info.clone();
                info.cwd = s.current_cwd.lock().unwrap().clone();
                info
            })
            .collect()
    }

    pub fn get_session_cwd(&self, sftp_id: &str) -> Option<String> {
        self.sessions
            .lock()
            .unwrap()
            .get(sftp_id)
            .map(|s| s.current_cwd.lock().unwrap().clone())
    }

    /// Actively probe whether an open SFTP session's underlying channel & transport are responsive (v0.3 M1).
    pub async fn probe_session(&self, sftp_id: &str, timeout: Duration) -> SftpProbeOutcome {
        let active = match self.get_active(sftp_id) {
            Ok(a) => a,
            Err(_) => return SftpProbeOutcome::Dead("sftp session not found".into()),
        };
        if let Some(ref h) = active._dedicated_handle
            && h.is_closed()
        {
            return SftpProbeOutcome::Dead("dedicated ssh handle closed".into());
        }
        let cwd = active.current_cwd.lock().unwrap().clone();
        match tokio::time::timeout(timeout, active.sftp.metadata(&cwd)).await {
            Err(_) => SftpProbeOutcome::Timeout,
            Ok(Ok(_)) => SftpProbeOutcome::Alive,
            Ok(Err(e)) => {
                let is_server_status = is_no_such_file_error(&e)
                    || matches!(
                        e,
                        SftpClientError::Status(ref st)
                            if st.status_code == StatusCode::PermissionDenied
                    );
                if is_server_status {
                    match tokio::time::timeout(timeout, active.sftp.canonicalize(".")).await {
                        Ok(Ok(_)) => SftpProbeOutcome::Alive,
                        Err(_) => SftpProbeOutcome::Timeout,
                        Ok(Err(e2)) => SftpProbeOutcome::Dead(e2.to_string()),
                    }
                } else {
                    SftpProbeOutcome::Dead(e.to_string())
                }
            }
        }
    }

    /// Reconnect an existing SFTP session **in-place**, preserving its `sftp_id` so UI drawers and
    /// views stay attached, and restoring its previous `cwd` (falling back to `$HOME` if removed) (v0.3 M1).
    pub async fn reconnect_sftp_in_place(
        &self,
        sftp_id: &str,
        store: Arc<Store>,
        reuse_handle: Option<Arc<client::Handle<FlipSshHandler>>>,
        request_prompt: PromptRequester,
    ) -> FlipResult<SftpReconnectResult> {
        let old = self.get_active(sftp_id)?;
        let previous_cwd = old.current_cwd.lock().unwrap().clone();
        let req = old
            .connect_req
            .clone()
            .or_else(|| {
                old.info.host_id.clone().map(|hid| SshConnectRequest {
                    host_id: Some(hid),
                    enable_shell_integration: false,
                    ..Default::default()
                })
            })
            .ok_or_else(|| {
                FlipError::InvalidArgument(format!(
                    "sftp session {sftp_id} has no stored reconnect parameters"
                ))
            })?;

        let target = resolve_connect_target(&store, &req)?;
        let pool = self.transport_pool();
        let mut used_fallback = false;
        let mut fallback_reason: Option<String> = None;
        let mut dedicated_handle: Option<Arc<client::Handle<FlipSshHandler>>> = None;
        let mut chain_guard: Option<Arc<JumpChainGuard>> = None;
        let mut pool_lease: Option<Arc<PooledSshLease>> = None;

        let sftp_session = if let Some(existing) = reuse_handle {
            let candidate_lease = pool.try_acquire_existing(&target).and_then(|l| {
                if Arc::ptr_eq(l.handle(), &existing) {
                    Some(Arc::new(l))
                } else {
                    l.release_now();
                    None
                }
            });
            match open_sftp_channel_on(&existing).await {
                Ok(s) => {
                    if candidate_lease.is_some() {
                        pool_lease = candidate_lease;
                    } else {
                        dedicated_handle = Some(existing);
                    }
                    s
                }
                Err(reuse_err) => {
                    if let Some(l) = candidate_lease {
                        l.mark_capacity_saturated();
                        l.release_now();
                    }
                    used_fallback = true;
                    fallback_reason = Some(format!(
                        "Channel reuse failed ({reuse_err}); automatically opened independent SSH connection"
                    ));
                    let (fresh, cg) =
                        open_dedicated_ssh(&store, target.clone(), request_prompt).await?;
                    let s = open_sftp_channel_on(&fresh).await?;
                    dedicated_handle = Some(fresh);
                    chain_guard = cg;
                    s
                }
            }
        } else if let Some(lease) = pool.try_acquire_existing(&target).map(Arc::new) {
            match open_sftp_channel_on(lease.handle()).await {
                Ok(s) => {
                    pool_lease = Some(lease);
                    s
                }
                Err(_) => {
                    lease.mark_capacity_saturated();
                    lease.release_now();
                    let (fresh, cg) =
                        open_dedicated_ssh(&store, target.clone(), request_prompt).await?;
                    let s = open_sftp_channel_on(&fresh).await?;
                    dedicated_handle = Some(fresh);
                    chain_guard = cg;
                    s
                }
            }
        } else {
            let (fresh, cg) = open_dedicated_ssh(&store, target.clone(), request_prompt).await?;
            let s = open_sftp_channel_on(&fresh).await?;
            dedicated_handle = Some(fresh);
            chain_guard = cg;
            s
        };

        // Restore previous cwd if it still exists and is a directory; otherwise fall back to $HOME
        let (restored_cwd, cwd_fallback) = if !previous_cwd.trim().is_empty() {
            match tokio::time::timeout(Duration::from_secs(4), sftp_session.metadata(&previous_cwd))
                .await
            {
                Ok(Ok(meta)) if meta.is_dir() => (previous_cwd.clone(), false),
                _ => {
                    let home = sftp_session
                        .canonicalize(".")
                        .await
                        .unwrap_or_else(|_| "/".into());
                    let fell_back = home != previous_cwd;
                    (home, fell_back)
                }
            }
        } else {
            let home = sftp_session
                .canonicalize(".")
                .await
                .unwrap_or_else(|_| "/".into());
            (home, false)
        };

        let new_info = SftpSessionInfo {
            sftp_id: sftp_id.to_string(),
            host_id: target.host_id.clone(),
            label: target.label.clone(),
            cwd: restored_cwd.clone(),
            used_independent_fallback: used_fallback,
            fallback_reason,
        };

        let replaced = {
            let mut guard = self.sessions.lock().unwrap();
            if !guard.contains_key(sftp_id) {
                return Err(FlipError::SessionNotFound(sftp_id.to_string()));
            }
            let is_private = old.private_mode.load(Ordering::Acquire);
            guard.insert(
                sftp_id.to_string(),
                Arc::new(ActiveSftp {
                    info: new_info,
                    connect_req: Some(req),
                    private_mode: AtomicBool::new(is_private),
                    current_cwd: Mutex::new(restored_cwd.clone()),
                    sftp: Arc::new(sftp_session),
                    store: Some(store),
                    supports_posix_rename: AtomicBool::new(true),
                    raw_sftp: tokio::sync::Mutex::new(None),
                    _dedicated_handle: dedicated_handle,
                    _chain_guard: chain_guard,
                    _pool_lease: pool_lease,
                }),
            )
        };

        // Gracefully tear down stale session/dedicated transport in background with bounded timeout
        // (lets any hung in-flight transfer fail via transport error -> preserves M5 checkpoint, never explicit Cancel).
        if let Some(prev) = replaced {
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_millis(500), prev.sftp.close()).await;
                if let Some(ref l) = prev._pool_lease {
                    l.release_now();
                }
                if let Some(ref h) = prev._dedicated_handle {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        h.disconnect(
                            russh::Disconnect::ByApplication,
                            "sftp session replaced by recovery",
                            "en",
                        ),
                    )
                    .await;
                }
                if let Some(ref cg) = prev._chain_guard {
                    cg.teardown_now();
                }
            });
        }

        Ok(SftpReconnectResult {
            sftp_id: sftp_id.to_string(),
            host_id: target.host_id,
            cwd: restored_cwd,
            previous_cwd,
            cwd_fallback,
            used_independent_fallback: used_fallback,
        })
    }

    /// Open an SFTP session. If `reuse_handle` is given, tries opening an SFTP channel on it first;
    /// if the server rejects it (e.g. `MaxSessions=1` returning `CHANNEL_OPEN_FAILED`), automatically
    /// falls back to opening a dedicated independent SSH connection and records `fallback_reason` (§6.7 / E1.9).
    pub async fn open_sftp_session(
        &self,
        store: Arc<Store>,
        req: SshConnectRequest,
        reuse_handle: Option<Arc<client::Handle<FlipSshHandler>>>,
        request_prompt: PromptRequester,
    ) -> FlipResult<SftpSessionInfo> {
        self.open_sftp_session_with_options(store, req, reuse_handle, None, true, request_prompt)
            .await
    }

    /// Open an SFTP session with explicit control over independent SSH fallback and identity verification (v0.6.1 P1-04).
    /// - When `allow_independent_fallback` is `false`, a channel reuse rejection (e.g. `MaxSessions=1`)
    ///   returns `FlipError::PolicyDenied { code: "SFTP_REUSE_FALLBACK_REQUIRED" }` instead of silently
    ///   opening a brand-new SSH connection.
    /// - When falling back to a dedicated SSH connection with `expected_identity_hash = Some(h)`,
    ///   verifies that `target.connection_identity_hash` matches the frozen terminal identity before connecting.
    pub async fn open_sftp_session_with_options(
        &self,
        store: Arc<Store>,
        req: SshConnectRequest,
        reuse_handle: Option<Arc<client::Handle<FlipSshHandler>>>,
        expected_identity_hash: Option<String>,
        allow_independent_fallback: bool,
        request_prompt: PromptRequester,
    ) -> FlipResult<SftpSessionInfo> {
        let target = resolve_connect_target(&store, &req)?;
        let pool = self.transport_pool();
        let mut used_fallback = false;
        let mut fallback_reason: Option<String> = None;
        let mut dedicated_handle: Option<Arc<client::Handle<FlipSshHandler>>> = None;
        let mut chain_guard: Option<Arc<JumpChainGuard>> = None;
        let mut pool_lease: Option<Arc<PooledSshLease>> = None;

        let verify_identity_before_dedicated = || -> FlipResult<()> {
            if let Some(ref expected) = expected_identity_hash
                && target.connection_identity_hash.as_deref() != Some(expected.as_str())
            {
                return Err(FlipError::PolicyDenied {
                    code: "SFTP_IDENTITY_MISMATCH".into(),
                    stage: "sftp".into(),
                    message: "Host connection identity changed since the terminal connected; refusing to open an independent SFTP connection.".into(),
                });
            }
            Ok(())
        };

        let sftp_session = if let Some(existing) = reuse_handle {
            let candidate_lease = pool.try_acquire_existing(&target).and_then(|l| {
                if Arc::ptr_eq(l.handle(), &existing) {
                    Some(Arc::new(l))
                } else {
                    l.release_now();
                    None
                }
            });
            match open_sftp_channel_on(&existing).await {
                Ok(s) => {
                    if candidate_lease.is_some() {
                        pool_lease = candidate_lease;
                    } else {
                        dedicated_handle = Some(existing);
                    }
                    s
                }
                Err(reuse_err) => {
                    if let Some(l) = candidate_lease {
                        l.mark_capacity_saturated();
                        l.release_now();
                    }
                    if !allow_independent_fallback {
                        return Err(FlipError::PolicyDenied {
                            code: "SFTP_REUSE_FALLBACK_REQUIRED".into(),
                            stage: "sftp".into(),
                            message: format!(
                                "Channel reuse failed ({reuse_err}); opening an independent SSH connection requires explicit confirmation."
                            ),
                        });
                    }
                    verify_identity_before_dedicated()?;
                    used_fallback = true;
                    fallback_reason = Some(format!(
                        "Channel reuse failed ({reuse_err}); automatically opened independent SSH connection"
                    ));
                    let (fresh, cg) =
                        open_dedicated_ssh(&store, target.clone(), request_prompt).await?;
                    let s = open_sftp_channel_on(&fresh).await?;
                    dedicated_handle = Some(fresh);
                    chain_guard = cg;
                    s
                }
            }
        } else if let Some(lease) = pool.try_acquire_existing(&target).map(Arc::new) {
            match open_sftp_channel_on(lease.handle()).await {
                Ok(s) => {
                    pool_lease = Some(lease);
                    s
                }
                Err(reuse_err) => {
                    let err_lower = reuse_err.to_string().to_ascii_lowercase();
                    if err_lower.contains("administratively")
                        || err_lower.contains("resource")
                        || err_lower.contains("max")
                    {
                        lease.mark_capacity_saturated();
                    } else {
                        lease.invalidate_transport();
                    }
                    lease.release_now();
                    if !allow_independent_fallback {
                        return Err(FlipError::PolicyDenied {
                            code: "SFTP_REUSE_FALLBACK_REQUIRED".into(),
                            stage: "sftp".into(),
                            message: format!(
                                "Pooled channel reuse failed ({reuse_err}); opening an independent SSH connection requires explicit confirmation."
                            ),
                        });
                    }
                    verify_identity_before_dedicated()?;
                    let ctx = Arc::new(SshConnectContext {
                        session_id: format!("sftp-{}", new_uuid_v7()),
                        store: Arc::clone(&store),
                        request_prompt,
                        emit_log: Arc::new(|_| {}),
                        emit_stage: Arc::new(|_| {}),
                        cancel: Arc::new(Notify::new()),
                    });
                    let fresh_lease = Arc::new(pool.acquire_or_connect(ctx, target.clone()).await?);
                    let s = open_sftp_channel_on(fresh_lease.handle()).await?;
                    pool_lease = Some(fresh_lease);
                    s
                }
            }
        } else {
            if !allow_independent_fallback {
                return Err(FlipError::PolicyDenied {
                    code: "SFTP_REUSE_FALLBACK_REQUIRED".into(),
                    stage: "sftp".into(),
                    message: "No live SSH handle available to reuse; opening an independent SSH connection requires explicit confirmation.".into(),
                });
            }
            verify_identity_before_dedicated()?;
            let ctx = Arc::new(SshConnectContext {
                session_id: format!("sftp-{}", new_uuid_v7()),
                store: Arc::clone(&store),
                request_prompt,
                emit_log: Arc::new(|_| {}),
                emit_stage: Arc::new(|_| {}),
                cancel: Arc::new(Notify::new()),
            });
            let lease = Arc::new(pool.acquire_or_connect(ctx, target.clone()).await?);
            let s = open_sftp_channel_on(lease.handle()).await?;
            pool_lease = Some(lease);
            s
        };

        let cwd = sftp_session
            .canonicalize(".")
            .await
            .unwrap_or_else(|_| "/".into());

        let sftp_id = new_uuid_v7();
        let info = SftpSessionInfo {
            sftp_id: sftp_id.clone(),
            host_id: target.host_id,
            label: target.label,
            cwd: cwd.clone(),
            used_independent_fallback: used_fallback,
            fallback_reason,
        };

        let is_private = req.private_mode;
        let gc_store = Arc::clone(&store);
        let gc_host_id = info.host_id.clone();
        let active = Arc::new(ActiveSftp {
            info: info.clone(),
            connect_req: Some(req),
            private_mode: AtomicBool::new(is_private),
            current_cwd: Mutex::new(cwd),
            sftp: Arc::new(sftp_session),
            store: Some(store),
            supports_posix_rename: AtomicBool::new(true),
            raw_sftp: tokio::sync::Mutex::new(None),
            _dedicated_handle: dedicated_handle,
            _chain_guard: chain_guard,
            _pool_lease: pool_lease,
        });
        let gc_sftp = Arc::clone(&active.sftp);
        self.sessions.lock().unwrap().insert(sftp_id, active);

        // v0.3 M5: Best-effort async GC of expired remote resume temp parts for this host
        if let Some(hid) = gc_host_id {
            tokio::spawn(async move {
                let _ = gc_expired_remote_checkpoints_on_sftp(&gc_store, &gc_sftp, &hid).await;
            });
        }
        Ok(info)
    }

    pub fn close_sftp_session(&self, sftp_id: &str) -> FlipResult<()> {
        let active = self.get_active(sftp_id)?;
        if !active.private_mode.load(Ordering::Acquire) {
            for edit in self.list_edits(sftp_id) {
                if !edit_is_synced(&edit) {
                    return Err(FlipError::PolicyDenied {
                        code: "SFTP_UNSAVED_EDIT".into(),
                        stage: "sftp".into(),
                        message: format!(
                            "Save or discard the pending edit before closing: {}",
                            edit.local_temp_path
                        ),
                    });
                }
            }
        }
        self.temp_unlocks.lock().unwrap().remove(sftp_id);
        let removed = self.sessions.lock().unwrap().remove(sftp_id);
        if removed.is_none() {
            return Err(FlipError::SessionNotFound(sftp_id.to_string()));
        }
        // Clean up any temp edit files and active watchers belonging to this SFTP session
        let stale_edits: Vec<(String, String)> = {
            let mut edits = self.edits.lock().unwrap();
            let ids: Vec<String> = edits
                .iter()
                .filter(|(_, h)| h.sftp_id == sftp_id)
                .map(|(k, _)| k.clone())
                .collect();
            let mut paths = Vec::new();
            for id in ids {
                if let Some(h) = edits.remove(&id) {
                    paths.push((id, h.local_temp_path));
                }
            }
            paths
        };
        for (id, p) in stale_edits {
            if let Some(flag) = self.edit_watchers.lock().unwrap().remove(&id) {
                flag.store(true, Ordering::Release);
            }
            let _ = fs::remove_file(p);
        }
        Ok(())
    }

    pub fn close_private_sessions(&self) -> usize {
        let private_ids: Vec<String> = {
            let guard = self.sessions.lock().unwrap();
            guard
                .iter()
                .filter_map(|(id, sess)| {
                    if sess.private_mode.load(Ordering::Acquire) {
                        Some(id.clone())
                    } else {
                        None
                    }
                })
                .collect()
        };
        let mut closed = 0;
        for id in private_ids {
            if self.close_sftp_session(&id).is_ok() {
                closed += 1;
            }
        }
        closed
    }

    pub fn close_all(&self) {
        let sessions = std::mem::take(&mut *self.sessions.lock().unwrap());
        for (_, flag) in self.edit_watchers.lock().unwrap().drain() {
            flag.store(true, Ordering::Release);
        }
        let all_edits: Vec<RemoteEditHandle> =
            self.edits.lock().unwrap().drain().map(|(_, v)| v).collect();
        for h in all_edits {
            let private = sessions
                .get(&h.sftp_id)
                .is_some_and(|s| s.private_mode.load(Ordering::Acquire));
            if private || edit_is_synced(&h) {
                let _ = fs::remove_file(&h.local_temp_path);
            } else {
                tracing::warn!("Unsynced external edit preserved in tmp-edit");
            }
        }
    }

    pub async fn canonicalize(&self, sftp_id: &str, path: &str) -> FlipResult<String> {
        let sftp = self.get_sftp(sftp_id)?;
        sftp.canonicalize(path)
            .await
            .map_err(|e| map_sftp_error("canonicalize", e))
    }

    pub async fn list_remote_dir(
        &self,
        sftp_id: &str,
        path: &str,
    ) -> FlipResult<(String, Vec<SftpEntry>)> {
        let active = self.get_active(sftp_id)?;
        let sftp = Arc::clone(&active.sftp);
        let resolved = sftp
            .canonicalize(path)
            .await
            .unwrap_or_else(|_| path.to_string());
        let dir = sftp
            .read_dir(&resolved)
            .await
            .map_err(|e| map_sftp_error("read_dir", e))?;
        *active.current_cwd.lock().unwrap() = resolved.clone();

        let mut entries = Vec::new();
        let mut symlink_indices: Vec<(usize, String)> = Vec::new();
        for entry in dir {
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let full_path = if resolved == "/" {
                format!("/{name}")
            } else {
                format!("{}/{name}", resolved.trim_end_matches('/'))
            };
            let meta = entry.metadata();
            let ft = entry.file_type();
            let is_symlink = ft.is_symlink();
            let is_dir = ft.is_dir();
            if is_symlink {
                symlink_indices.push((entries.len(), full_path.clone()));
            }
            entries.push(SftpEntry {
                name,
                path: full_path,
                is_dir,
                is_symlink,
                size: meta.size.unwrap_or(0),
                permissions: meta.permissions.unwrap_or(0),
                modified_ts: meta.mtime.map(|m| m as u64),
                link_target: None,
            });
        }
        if !symlink_indices.is_empty() {
            let sem = Arc::new(Semaphore::new(METADATA_CONCURRENCY));
            let mut set = tokio::task::JoinSet::new();
            for (idx, link_path) in symlink_indices {
                let sftp_c = Arc::clone(&sftp);
                let sem_c = Arc::clone(&sem);
                set.spawn(async move {
                    let _permit = sem_c.acquire_owned().await.ok();
                    let target = sftp_c.read_link(&link_path).await.ok();
                    (idx, target)
                });
            }
            while let Some(joined) = set.join_next().await {
                if let Ok((idx, target)) = joined {
                    entries[idx].link_target = target;
                }
            }
        }
        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.name.cmp(&b.name)));
        Ok((resolved, entries))
    }

    pub fn list_local_dir(path: Option<&str>) -> FlipResult<(String, Vec<SftpEntry>)> {
        let dir_path = match path.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => PathBuf::from(p),
            None => dirs::home_dir().unwrap_or_else(|| PathBuf::from("/")),
        };
        let canon = fs::canonicalize(&dir_path).unwrap_or(dir_path);
        let mut entries = Vec::new();
        for rd in fs::read_dir(&canon)? {
            let Ok(entry) = rd else { continue };
            let name = entry.file_name().to_string_lossy().to_string();
            let full = entry.path();
            let meta = fs::symlink_metadata(&full)?;
            let ft = meta.file_type();
            let is_symlink = ft.is_symlink();
            let is_dir = if is_symlink {
                fs::metadata(&full).map(|m| m.is_dir()).unwrap_or(false)
            } else {
                ft.is_dir()
            };
            #[cfg(unix)]
            let permissions = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o7777
            };
            #[cfg(not(unix))]
            let permissions = 0u32;
            let modified_ts = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            let link_target = if is_symlink {
                fs::read_link(&full).ok().map(|p| p.display().to_string())
            } else {
                None
            };
            entries.push(SftpEntry {
                name,
                path: full.display().to_string(),
                is_dir,
                is_symlink,
                size: meta.len(),
                permissions,
                modified_ts,
                link_target,
            });
        }
        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.name.cmp(&b.name)));
        Ok((canon.display().to_string(), entries))
    }

    pub async fn mkdir(&self, sftp_id: &str, path: &str) -> FlipResult<()> {
        self.ensure_write_allowed(sftp_id, SftpWriteCaller::InteractiveGui)?;
        let sftp = self.get_sftp(sftp_id)?;
        sftp.create_dir(path)
            .await
            .map_err(|e| map_sftp_error("mkdir", e))
    }

    pub async fn rename(&self, sftp_id: &str, old_path: &str, new_path: &str) -> FlipResult<()> {
        self.ensure_write_allowed(sftp_id, SftpWriteCaller::InteractiveGui)?;
        let sftp = self.get_sftp(sftp_id)?;
        match sftp.posix_rename(old_path, new_path).await {
            Ok(true) => Ok(()),
            _ => sftp
                .rename(old_path, new_path)
                .await
                .map_err(|e| map_sftp_error("rename", e)),
        }
    }

    pub async fn delete(&self, sftp_id: &str, path: &str, is_dir: bool) -> FlipResult<()> {
        self.ensure_write_allowed(sftp_id, SftpWriteCaller::InteractiveGui)?;
        let sftp = self.get_sftp(sftp_id)?;
        let clean = path.trim_end_matches('/');
        if clean.is_empty()
            || clean == "/"
            || clean == "."
            || clean == ".."
            || clean.split('/').any(|seg| seg == "..")
        {
            return Err(FlipError::InvalidArgument(format!(
                "refusing to delete unsafe path: {path:?}"
            )));
        }
        // CRITICAL (§7.6): Inspect symlink_metadata BEFORE recursing so deleting a symlink
        // that points to a directory ONLY unlinks the symlink and NEVER traverses/wipes its target.
        if let Ok(meta) = sftp.symlink_metadata(path).await
            && meta.is_symlink()
        {
            return sftp
                .remove_file(path)
                .await
                .map_err(|e| map_sftp_error("remove_file(symlink)", e));
        }
        if !is_dir {
            return sftp
                .remove_file(path)
                .await
                .map_err(|e| map_sftp_error("remove_file", e));
        }
        // Fast path: empty directory
        if sftp.remove_dir(path).await.is_ok() {
            return Ok(());
        }
        // Recursive post-order deletion for non-empty directories (never follows symlinks)
        let mut dirs_to_visit: Vec<(String, usize)> = vec![(path.to_string(), 0)];
        let mut dirs_post_order: Vec<String> = Vec::new();
        let sem = Arc::new(Semaphore::new(METADATA_CONCURRENCY));
        while let Some((cur_dir, depth)) = dirs_to_visit.pop() {
            if depth > MAX_RECURSIVE_DEPTH {
                return Err(FlipError::InvalidArgument(
                    "remote directory nesting exceeded safety depth limit".into(),
                ));
            }
            let listing = sftp
                .read_dir(&cur_dir)
                .await
                .map_err(|e| map_sftp_error("read_dir(delete)", e))?;
            dirs_post_order.push(cur_dir.clone());
            let mut files_to_remove: Vec<String> = Vec::new();
            for entry in listing {
                let name = entry.file_name();
                if name == "." || name == ".." {
                    continue;
                }
                let child_path = join_remote_path(&cur_dir, &name);
                let ft = entry.file_type();
                if ft.is_dir() && !ft.is_symlink() {
                    dirs_to_visit.push((child_path, depth + 1));
                } else {
                    files_to_remove.push(child_path);
                }
            }
            if !files_to_remove.is_empty() {
                let mut set = tokio::task::JoinSet::new();
                for fpath in files_to_remove {
                    let sftp_c = Arc::clone(&sftp);
                    let sem_c = Arc::clone(&sem);
                    set.spawn(async move {
                        let _permit = sem_c.acquire_owned().await.ok();
                        sftp_c
                            .remove_file(&fpath)
                            .await
                            .map_err(|e| map_sftp_error("remove_file(recursive)", e))
                    });
                }
                while let Some(joined) = set.join_next().await {
                    match joined {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            set.abort_all();
                            return Err(e);
                        }
                        Err(e) => {
                            set.abort_all();
                            return Err(FlipError::SshProtocol {
                                stage: "sftp".into(),
                                message: format!("delete task failed: {e}"),
                            });
                        }
                    }
                }
            }
        }
        for d in dirs_post_order.into_iter().rev() {
            sftp.remove_dir(&d)
                .await
                .map_err(|e| map_sftp_error("remove_dir(recursive)", e))?;
        }
        Ok(())
    }

    pub async fn chmod(&self, sftp_id: &str, path: &str, mode: u32) -> FlipResult<()> {
        self.ensure_write_allowed(sftp_id, SftpWriteCaller::InteractiveGui)?;
        let sftp = self.get_sftp(sftp_id)?;
        let mut meta = sftp
            .metadata(path)
            .await
            .map_err(|e| map_sftp_error("metadata", e))?;
        meta.permissions = Some(mode & 0o7777);
        sftp.set_metadata(path, meta)
            .await
            .map_err(|e| map_sftp_error("chmod", e))
    }

    pub fn cancel_transfer(&self, transfer_id: &str) {
        if let Some(flag) = self.cancellations.lock().unwrap().get(transfer_id) {
            flag.store(true, Ordering::Release);
        }
    }

    /// Check which source items would collide with existing files/directories at their destination
    /// BEFORE starting an upload or download so the UI can prompt Overwrite / Skip / Auto-Rename / Cancel.
    pub async fn check_conflicts(
        &self,
        sftp_id: &str,
        direction: TransferDirection,
        items: &[SftpConflictCheckItem],
    ) -> FlipResult<Vec<SftpConflictEntry>> {
        let sftp = self.get_sftp(sftp_id)?;
        let sem = Arc::new(Semaphore::new(METADATA_CONCURRENCY));
        let mut set = tokio::task::JoinSet::new();
        for (idx, item) in items.iter().cloned().enumerate() {
            let sftp_c = Arc::clone(&sftp);
            let sem_c = Arc::clone(&sem);
            set.spawn(async move {
                let _permit = sem_c.acquire_owned().await.ok();
                let entry = match direction {
                    TransferDirection::Upload => {
                        let src = PathBuf::from(&item.source_path);
                        let base_name = src.file_name().and_then(|n| n.to_str())?;
                        let safe_name = sanitize_local_filename(base_name).ok()?;
                        let dest_path = join_remote_path(&item.dest_dir, &safe_name);
                        let meta = sftp_c.symlink_metadata(&dest_path).await.ok()?;
                        let suggested_path = pick_available_remote_path(&sftp_c, &dest_path)
                            .await
                            .unwrap_or_else(|_| dest_path.clone());
                        let suggested_rename = suggested_path
                            .rsplit('/')
                            .next()
                            .unwrap_or(&safe_name)
                            .to_string();
                        Some(SftpConflictEntry {
                            source_path: item.source_path,
                            dest_path,
                            name: safe_name,
                            is_dir: meta.is_dir(),
                            existing_size: meta.size.unwrap_or(0),
                            existing_mtime: meta.mtime.map(|m| m as u64),
                            suggested_rename,
                        })
                    }
                    TransferDirection::Download => {
                        let base_name = item
                            .source_path
                            .trim_end_matches('/')
                            .rsplit('/')
                            .next()
                            .unwrap_or("");
                        let safe_name = sanitize_local_filename(base_name).ok()?;
                        let dest_path = Path::new(&item.dest_dir).join(&safe_name);
                        let meta = tokio::fs::symlink_metadata(&dest_path).await.ok()?;
                        let suggested_path = pick_available_local_path(&dest_path)
                            .await
                            .unwrap_or_else(|_| dest_path.clone());
                        let suggested_rename = suggested_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(&safe_name)
                            .to_string();
                        let mtime = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_secs());
                        Some(SftpConflictEntry {
                            source_path: item.source_path,
                            dest_path: dest_path.display().to_string(),
                            name: safe_name,
                            is_dir: meta.is_dir(),
                            existing_size: meta.len(),
                            existing_mtime: mtime,
                            suggested_rename,
                        })
                    }
                };
                entry.map(|e| (idx, e))
            });
        }
        let mut indexed: Vec<(usize, SftpConflictEntry)> = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok(Some(pair)) = joined {
                indexed.push(pair);
            }
        }
        indexed.sort_by_key(|(idx, _)| *idx);
        Ok(indexed.into_iter().map(|(_, e)| e).collect())
    }

    /// Core safe atomic remote write from an in-memory byte slice (used by built-in editor & MCP tools).
    pub async fn safe_write_remote_bytes(
        &self,
        sftp_id: &str,
        remote_path: &str,
        bytes: &[u8],
        opts: SftpSafeWriteOptions,
    ) -> FlipResult<SftpSafeWriteOutcome> {
        self.safe_write_remote_bytes_for_cluster_task(sftp_id, remote_path, bytes, opts, false)
            .await
    }

    /// Scoped atomic remote write used ONLY by `cluster::patch` AFTER `evaluate_target_execution_policy`
    /// verified a GUI-only `ClusterTaskAuthorization`. Never weakens `McpTool` checks and never
    /// widens session-level `temp_unlocks`.
    pub(crate) async fn safe_write_remote_bytes_for_cluster_task(
        &self,
        sftp_id: &str,
        remote_path: &str,
        bytes: &[u8],
        opts: SftpSafeWriteOptions,
        gui_task_authorized: bool,
    ) -> FlipResult<SftpSafeWriteOutcome> {
        if !(gui_task_authorized && opts.caller == SftpWriteCaller::InteractiveGui) {
            self.ensure_write_allowed(sftp_id, opts.caller)?;
        }
        let active = self.get_active(sftp_id)?;
        let default_dir = self.data_dir.lock().unwrap().clone();
        match safe_write_remote_core(
            &active,
            SafeWriteSource::Bytes(bytes),
            remote_path,
            &opts,
            default_dir.as_deref(),
            None,
            None,
        )
        .await?
        {
            Ok(outcome) => Ok(outcome),
            Err(_) => Err(FlipError::Cancelled("remote write cancelled".into())),
        }
    }

    /// Core safe atomic remote write streamed from a local file with optional cancellation & progress.
    /// Returns `Ok(Ok(outcome))` on completion or `Ok(Err(bytes_sent))` if cancelled (with original intact).
    pub async fn safe_write_remote_from_file(
        &self,
        sftp_id: &str,
        local_path: &Path,
        remote_path: &str,
        opts: SftpSafeWriteOptions,
        cancel_flag: Option<&Arc<AtomicBool>>,
        on_progress: Option<&(dyn Fn(u64) + Send + Sync)>,
    ) -> FlipResult<Result<SftpSafeWriteOutcome, u64>> {
        self.ensure_write_allowed(sftp_id, opts.caller)?;
        let active = self.get_active(sftp_id)?;
        let default_dir = self.data_dir.lock().unwrap().clone();
        safe_write_remote_core(
            &active,
            SafeWriteSource::LocalFile(local_path),
            remote_path,
            &opts,
            default_dir.as_deref(),
            cancel_flag,
            on_progress,
        )
        .await
    }

    /// Stream upload a local file to remote path in 256 KiB chunks via atomic temp-file + `posix_rename`.
    pub async fn upload_file(
        &self,
        sftp_id: &str,
        local_path: &str,
        remote_path: &str,
    ) -> FlipResult<SftpTransferProgress> {
        self.upload_file_with_options(
            sftp_id,
            local_path,
            remote_path,
            SftpSafeWriteOptions::default(),
        )
        .await
    }

    /// Safe atomic upload with explicit conflict policy, non-atomic/ownership policy guards, and cancel protection.
    pub async fn upload_file_with_options(
        &self,
        sftp_id: &str,
        local_path: &str,
        remote_path: &str,
        mut opts: SftpSafeWriteOptions,
    ) -> FlipResult<SftpTransferProgress> {
        self.ensure_write_allowed(sftp_id, opts.caller)?;
        let active = self.get_active(sftp_id)?;
        let meta = tokio::fs::metadata(local_path).await?;
        let total_bytes = meta.len();
        let transfer_id = new_uuid_v7();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.cancellations
            .lock()
            .unwrap()
            .insert(transfer_id.clone(), Arc::clone(&cancel_flag));

        let emit_full = |dest: &str,
                         bytes: u64,
                         status: TransferStatus,
                         error: Option<String>,
                         resumed_from_bytes: u64,
                         resumable: bool,
                         checkpoint_id: Option<String>| {
            let p = SftpTransferProgress {
                transfer_id: transfer_id.clone(),
                sftp_id: sftp_id.to_string(),
                direction: TransferDirection::Upload,
                local_path: local_path.to_string(),
                remote_path: dest.to_string(),
                bytes_transferred: bytes,
                total_bytes,
                status,
                error,
                resumed_from_bytes,
                resumable,
                checkpoint_id,
            };
            let _ = self.progress_tx.send(p.clone());
            p
        };
        let emit = |dest: &str, bytes: u64, status: TransferStatus, error: Option<String>| {
            emit_full(dest, bytes, status, error, 0, false, None)
        };

        // Resolve conflict policy before starting transfer
        let mut target_remote = remote_path.to_string();
        match active.sftp.symlink_metadata(&target_remote).await {
            Ok(existing) => {
                if existing.is_symlink() && !opts.follow_symlink_to_real_target {
                    self.cancellations.lock().unwrap().remove(&transfer_id);
                    let err = FlipError::PolicyDenied {
                        code: "SFTP_SYMLINK_WRITE_DENIED".into(),
                        stage: "sftp".into(),
                        message: format!(
                            "Refusing to upload through remote symlink: {target_remote}"
                        ),
                    };
                    emit(
                        &target_remote,
                        0,
                        TransferStatus::Failed,
                        Some(err.to_string()),
                    );
                    return Err(err);
                }
                match opts.conflict_policy {
                    SftpConflictPolicy::Skip => {
                        self.cancellations.lock().unwrap().remove(&transfer_id);
                        return Ok(emit(&target_remote, 0, TransferStatus::Skipped, None));
                    }
                    SftpConflictPolicy::Rename => {
                        target_remote =
                            pick_available_remote_path(&active.sftp, &target_remote).await?;
                    }
                    SftpConflictPolicy::Overwrite => {}
                }
            }
            Err(e) if is_no_such_file_error(&e) => {}
            Err(e) => {
                self.cancellations.lock().unwrap().remove(&transfer_id);
                let err = map_sftp_error("upload stat", e);
                emit(
                    &target_remote,
                    0,
                    TransferStatus::Failed,
                    Some(err.to_string()),
                );
                return Err(err);
            }
        }

        // The initial conflict check is advisory. Revalidate creation before publishing.
        if opts.conflict_policy != SftpConflictPolicy::Overwrite {
            opts.expect_not_exists = true;
        }

        // v0.3 M5: Resumable large-file interactive GUI upload (>= 1 MiB, non-private, store-backed).
        // MCP tools, editors, private sessions, and small files bypass checkpoints completely.
        let resume_eligible = opts.caller == SftpWriteCaller::InteractiveGui
            && !active.private_mode.load(Ordering::Acquire)
            && active.store.is_some()
            && total_bytes >= RESUME_MIN_FILE_BYTES;
        if resume_eligible && let Some(ref store) = active.store {
            let default_dir = self.data_dir.lock().unwrap().clone();
            let res = resumable_upload_large_file(
                &active,
                store,
                Path::new(local_path),
                &target_remote,
                &meta,
                &opts,
                default_dir.as_deref(),
                &cancel_flag,
                &emit_full,
            )
            .await;
            self.cancellations.lock().unwrap().remove(&transfer_id);
            return res;
        }

        emit(&target_remote, 0, TransferStatus::Running, None);

        let last_emit = Mutex::new(Instant::now());
        let progress_dest = target_remote.clone();
        let on_progress = |sent: u64| {
            let mut guard = last_emit.lock().unwrap();
            if guard.elapsed() >= Duration::from_millis(50) {
                emit(&progress_dest, sent, TransferStatus::Running, None);
                *guard = Instant::now();
            }
        };

        let default_dir = self.data_dir.lock().unwrap().clone();
        let write_res = safe_write_remote_core(
            &active,
            SafeWriteSource::LocalFile(Path::new(local_path)),
            &target_remote,
            &opts,
            default_dir.as_deref(),
            Some(&cancel_flag),
            Some(&on_progress),
        )
        .await;

        self.cancellations.lock().unwrap().remove(&transfer_id);
        match write_res {
            Ok(Ok(outcome)) => Ok(emit(
                &outcome.resolved_path,
                outcome.bytes_written,
                TransferStatus::Completed,
                None,
            )),
            Ok(Err(sent)) => Ok(emit(
                &target_remote,
                sent,
                TransferStatus::Cancelled,
                Some("cancelled".into()),
            )),
            Err(e) => {
                emit(
                    &target_remote,
                    0,
                    TransferStatus::Failed,
                    Some(e.to_string()),
                );
                Err(e)
            }
        }
    }

    /// Checkpoint 1 (Pre-check): Inspect a remote file before approval / overwrite / patch.
    /// - Resolves symlinks to the real target path.
    /// - Distinctly identifies `NotFound` (`existed = false`) so new-file creation is verified later.
    /// - Blocks directories, unreadable existing files, and files exceeding `max_bytes`
    ///   (`FILE_TOO_LARGE_FOR_SAFE_OVERWRITE`) instead of silently skipping diff/backup.
    pub async fn inspect_remote_target_for_safe_write(
        &self,
        sftp_id: &str,
        remote_path: &str,
        max_bytes: usize,
    ) -> FlipResult<RemoteFileSnapshot> {
        let sftp = self.get_sftp(sftp_id)?;
        let resolved_path = resolve_symlink_target_for_edit(&sftp, remote_path).await?;
        let meta = match sftp.metadata(&resolved_path).await {
            Ok(m) => m,
            Err(e) if is_no_such_file_error(&e) => {
                return Ok(RemoteFileSnapshot {
                    resolved_path,
                    existed: false,
                    bytes: None,
                    sha256: None,
                    mtime: None,
                    size: 0,
                    permissions: None,
                    uid: None,
                    gid: None,
                });
            }
            Err(e) => return Err(map_sftp_error("pre-check stat", e)),
        };

        if meta.is_dir() {
            return Err(FlipError::InvalidArgument(format!(
                "Remote path is a directory: {resolved_path}"
            )));
        }
        let reported_size = meta.size.unwrap_or(0);
        if reported_size > max_bytes as u64 {
            return Err(FlipError::PolicyDenied {
                code: "FILE_TOO_LARGE_FOR_SAFE_OVERWRITE".into(),
                stage: "sftp_integrity".into(),
                message: format!(
                    "Remote file '{resolved_path}' ({reported_size} bytes) exceeds safe integrity check limit ({max_bytes} bytes); refusing automated overwrite without diff/backup."
                ),
            });
        }

        let (bytes, truncated) = self
            .read_remote_bytes_bounded(sftp_id, &resolved_path, max_bytes)
            .await?;
        if truncated {
            return Err(FlipError::PolicyDenied {
                code: "FILE_TOO_LARGE_FOR_SAFE_OVERWRITE".into(),
                stage: "sftp_integrity".into(),
                message: format!(
                    "Remote file '{resolved_path}' exceeded safe integrity check limit ({max_bytes} bytes) while reading; refusing automated overwrite."
                ),
            });
        }

        let sha = sha256_hex_bytes(&bytes);
        let actual_size = bytes.len() as u64;
        Ok(RemoteFileSnapshot {
            resolved_path,
            existed: true,
            bytes: Some(bytes),
            sha256: Some(sha),
            mtime: meta.mtime.map(|m| m as u64),
            size: actual_size,
            permissions: meta.permissions,
            uid: meta.uid,
            gid: meta.gid,
        })
    }

    /// Checkpoint 2 (Post-approval) & Checkpoint 5 (Pre-rollback):
    /// Re-verify that the remote target still matches `snap` (still absent if `!snap.existed`,
    /// or still present with identical SHA-256 if `snap.existed`). On drift, returns
    /// `FlipError::PolicyDenied { code: conflict_code, .. }`.
    pub async fn verify_remote_snapshot_unchanged(
        &self,
        sftp_id: &str,
        snap: &RemoteFileSnapshot,
        conflict_code: &str,
        max_bytes: usize,
    ) -> FlipResult<()> {
        let sftp = self.get_sftp(sftp_id)?;
        if !snap.existed {
            match sftp.symlink_metadata(&snap.resolved_path).await {
                Ok(_) => {
                    return Err(FlipError::PolicyDenied {
                        code: conflict_code.to_string(),
                        stage: "sftp_conflict".into(),
                        message: format!(
                            "Remote file '{}' was created externally while waiting for approval; refusing to overwrite without re-approval.",
                            snap.resolved_path
                        ),
                    });
                }
                Err(e) if is_no_such_file_error(&e) => return Ok(()),
                Err(e) => return Err(map_sftp_error("post-approval stat", e)),
            }
        }

        let current_meta = match sftp.metadata(&snap.resolved_path).await {
            Ok(m) => m,
            Err(e) if is_no_such_file_error(&e) => {
                return Err(FlipError::PolicyDenied {
                    code: conflict_code.to_string(),
                    stage: "sftp_conflict".into(),
                    message: format!(
                        "Remote file '{}' was deleted externally before write/rollback.",
                        snap.resolved_path
                    ),
                });
            }
            Err(e) => return Err(map_sftp_error("integrity stat", e)),
        };

        if current_meta.is_dir() {
            return Err(FlipError::PolicyDenied {
                code: conflict_code.to_string(),
                stage: "sftp_conflict".into(),
                message: format!(
                    "Remote target '{}' was replaced by a directory externally.",
                    snap.resolved_path
                ),
            });
        }

        let cur_size = current_meta.size.unwrap_or(0);
        if cur_size > max_bytes as u64 {
            return Err(FlipError::PolicyDenied {
                code: conflict_code.to_string(),
                stage: "sftp_conflict".into(),
                message: format!(
                    "Remote file '{}' grew beyond {} bytes ({cur_size} bytes) externally.",
                    snap.resolved_path, max_bytes
                ),
            });
        }

        let (cur_sha, _) = match read_remote_sha256_bounded(&sftp, &snap.resolved_path, max_bytes)
            .await
        {
            Ok(pair) => pair,
            Err(FlipError::PolicyDenied { code, message, .. })
                if code == "FILE_TOO_LARGE_FOR_SAFE_OVERWRITE" =>
            {
                return Err(FlipError::PolicyDenied {
                    code: conflict_code.to_string(),
                    stage: "sftp_conflict".into(),
                    message: format!(
                        "Remote file '{}' grew beyond {} bytes externally while verifying integrity: {message}",
                        snap.resolved_path, max_bytes
                    ),
                });
            }
            Err(FlipError::NotFound(msg)) => {
                return Err(FlipError::PolicyDenied {
                    code: conflict_code.to_string(),
                    stage: "sftp_conflict".into(),
                    message: format!(
                        "Remote file '{}' disappeared externally while verifying integrity: {msg}",
                        snap.resolved_path
                    ),
                });
            }
            Err(e) => return Err(e),
        };
        if snap.sha256.as_deref() != Some(cur_sha.as_str()) {
            return Err(FlipError::PolicyDenied {
                code: conflict_code.to_string(),
                stage: "sftp_conflict".into(),
                message: format!(
                    "Remote file '{}' was modified externally (expected sha256={:?}, current={cur_sha}).",
                    snap.resolved_path, snap.sha256
                ),
            });
        }
        Ok(())
    }

    /// Stream at most `max_bytes` from a remote file directly in memory (zero temp file on disk; never downloads oversized files).
    pub async fn read_remote_bytes_bounded(
        &self,
        sftp_id: &str,
        remote_path: &str,
        max_bytes: usize,
    ) -> FlipResult<(Vec<u8>, bool)> {
        let sftp = self.get_sftp(sftp_id)?;
        let mut remote_f = sftp
            .open(remote_path)
            .await
            .map_err(|e| map_sftp_error("read open", e))?;
        let cap = max_bytes.saturating_add(1);
        let mut out = Vec::with_capacity(cap.min(64 * 1024));
        let mut chunk = vec![0u8; 32 * 1024];
        let mut truncated = false;
        while out.len() < cap {
            let want = (cap - out.len()).min(chunk.len());
            let n = remote_f
                .read(&mut chunk[..want])
                .await
                .map_err(|e| FlipError::Io(std::io::Error::other(format!("sftp read: {e}"))))?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        let _ = remote_f.close().await;
        if out.len() > max_bytes {
            out.truncate(max_bytes);
            truncated = true;
        }
        Ok((out, truncated))
    }

    /// Stream download a remote file into `local_dir` using a sanitized filename (blocks `..` traversal!).
    pub async fn download_file_to_dir(
        &self,
        sftp_id: &str,
        remote_path: &str,
        local_dir: &str,
    ) -> FlipResult<SftpTransferProgress> {
        self.download_file_to_dir_with_options(
            sftp_id,
            remote_path,
            local_dir,
            SftpConflictPolicy::Overwrite,
        )
        .await
    }

    pub async fn download_file_to_dir_with_options(
        &self,
        sftp_id: &str,
        remote_path: &str,
        local_dir: &str,
        conflict_policy: SftpConflictPolicy,
    ) -> FlipResult<SftpTransferProgress> {
        let base_name = remote_path
            .rsplit('/')
            .next()
            .ok_or_else(|| FlipError::InvalidArgument("invalid remote file path".into()))?;
        let safe_name = sanitize_local_filename(base_name)?;
        let dest_path = Path::new(local_dir).join(&safe_name);
        self.download_file_exact_with_options(
            sftp_id,
            remote_path,
            &dest_path,
            conflict_policy,
            false,
        )
        .await
    }

    pub async fn download_file_exact(
        &self,
        sftp_id: &str,
        remote_path: &str,
        dest_path: &Path,
    ) -> FlipResult<SftpTransferProgress> {
        self.download_file_exact_with_options(
            sftp_id,
            remote_path,
            dest_path,
            SftpConflictPolicy::Overwrite,
            false,
        )
        .await
    }

    /// Atomic local download: streams into a `0600` `.flip-part-*` sibling file and atomically renames
    /// on completion. Cancelling or failing deletes ONLY the part file, leaving any existing target intact.
    pub async fn download_file_exact_with_options(
        &self,
        sftp_id: &str,
        remote_path: &str,
        dest_path: &Path,
        conflict_policy: SftpConflictPolicy,
        keep_mode_0600: bool,
    ) -> FlipResult<SftpTransferProgress> {
        let active = self.get_active(sftp_id)?;
        let sftp = Arc::clone(&active.sftp);
        let lmeta = sftp
            .symlink_metadata(remote_path)
            .await
            .map_err(|e| map_sftp_error("download metadata", e))?;
        if !keep_mode_0600 && lmeta.is_symlink() {
            return Err(FlipError::PolicyDenied {
                code: "SFTP_SYMLINK_WRITE_DENIED".into(),
                stage: "sftp".into(),
                message: format!("Refusing to download remote symlink directly: {remote_path}"),
            });
        }
        let meta = if lmeta.is_symlink() {
            sftp.metadata(remote_path)
                .await
                .map_err(|e| map_sftp_error("download metadata", e))?
        } else {
            lmeta
        };
        let total_bytes = meta.size.unwrap_or(0);
        let transfer_id = new_uuid_v7();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.cancellations
            .lock()
            .unwrap()
            .insert(transfer_id.clone(), Arc::clone(&cancel_flag));

        let mut final_dest = dest_path.to_path_buf();
        #[cfg(unix)]
        let mut orig_unix_mode: Option<u32> = None;
        #[cfg(windows)]
        let orig_unix_mode = None;

        if let Ok(existing_meta) = tokio::fs::symlink_metadata(&final_dest).await {
            if existing_meta.file_type().is_symlink() {
                self.cancellations.lock().unwrap().remove(&transfer_id);
                return Err(FlipError::PolicyDenied {
                    code: "SFTP_SYMLINK_WRITE_DENIED".into(),
                    stage: "sftp".into(),
                    message: format!(
                        "Refusing to write download through local symlink: {}",
                        final_dest.display()
                    ),
                });
            }
            match conflict_policy {
                SftpConflictPolicy::Skip => {
                    self.cancellations.lock().unwrap().remove(&transfer_id);
                    let p = SftpTransferProgress {
                        transfer_id,
                        sftp_id: sftp_id.to_string(),
                        direction: TransferDirection::Download,
                        local_path: final_dest.display().to_string(),
                        remote_path: remote_path.to_string(),
                        bytes_transferred: 0,
                        total_bytes,
                        status: TransferStatus::Skipped,
                        error: None,
                        resumed_from_bytes: 0,
                        resumable: false,
                        checkpoint_id: None,
                    };
                    let _ = self.progress_tx.send(p.clone());
                    return Ok(p);
                }
                SftpConflictPolicy::Rename => {
                    final_dest = pick_available_local_path(&final_dest).await?;
                }
                SftpConflictPolicy::Overwrite => {
                    if existing_meta.is_dir() {
                        self.cancellations.lock().unwrap().remove(&transfer_id);
                        return Err(FlipError::InvalidArgument(format!(
                            "local destination is a directory: {}",
                            final_dest.display()
                        )));
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        orig_unix_mode = Some(existing_meta.permissions().mode() & 0o7777);
                    }
                }
            }
        }

        let local_path_str = final_dest.display().to_string();
        let emit_full = |local_path: &str,
                         bytes: u64,
                         status: TransferStatus,
                         error: Option<String>,
                         resumed_from_bytes: u64,
                         resumable: bool,
                         checkpoint_id: Option<String>| {
            let p = SftpTransferProgress {
                transfer_id: transfer_id.clone(),
                sftp_id: sftp_id.to_string(),
                direction: TransferDirection::Download,
                local_path: local_path.to_owned(),
                remote_path: remote_path.to_string(),
                bytes_transferred: bytes,
                total_bytes,
                status,
                error,
                resumed_from_bytes,
                resumable,
                checkpoint_id,
            };
            let _ = self.progress_tx.send(p.clone());
            p
        };
        let emit = |bytes: u64, status: TransferStatus, error: Option<String>| {
            emit_full(&local_path_str, bytes, status, error, 0, false, None)
        };

        // v0.3 M5: Resumable large-file interactive GUI download (>= 1 MiB, non-editor, non-private).
        let resume_eligible = !keep_mode_0600
            && !active.private_mode.load(Ordering::Acquire)
            && active.store.is_some()
            && total_bytes >= RESUME_MIN_FILE_BYTES;
        if resume_eligible && let Some(ref store) = active.store {
            let res = resumable_download_large_file(
                &active,
                store,
                remote_path,
                &final_dest,
                total_bytes,
                meta.mtime.map(|m| m as u64),
                conflict_policy,
                orig_unix_mode,
                &cancel_flag,
                &emit_full,
            )
            .await;
            self.cancellations.lock().unwrap().remove(&transfer_id);
            return res;
        }

        emit(0, TransferStatus::Running, None);

        let parent = final_dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let base_name = final_dest
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("download");
        let short_id = short_random_suffix();
        let part_path = parent.join(format!(".{base_name}.flip-part-{short_id}"));

        let result: FlipResult<SftpTransferProgress> = async {
            let mut sliding_reader = if total_bytes > 0 {
                if let Some(raw_meta) = active.get_or_open_raw_sftp().await {
                    match RawSftpSlidingReader::open(
                        raw_meta.raw,
                        remote_path,
                        0,
                        Some(total_bytes),
                        raw_meta.read_chunk_len,
                        true,
                    )
                    .await
                    {
                        Ok(reader) => Some(reader),
                        Err(_) => {
                            active.invalidate_raw_sftp().await;
                            None
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let mut remote_f = if sliding_reader.is_none() {
                Some(
                    sftp.open(remote_path)
                        .await
                        .map_err(|e| map_sftp_error("download open", e))?,
                )
            } else {
                None
            };

            let std_file = create_local_exclusive_0600(&part_path)?;
            let mut local_f = tokio::fs::File::from_std(std_file);
            let mut buf = if sliding_reader.is_none() {
                vec![0u8; STREAM_CHUNK_BYTES]
            } else {
                Vec::new()
            };
            let mut received = 0u64;
            let mut last_emit = Instant::now();

            loop {
                if cancel_flag.load(Ordering::Acquire) {
                    drop(local_f);
                    if let Some(reader) = sliding_reader.take() {
                        reader.close().await;
                    }
                    if let Some(rf) = remote_f.take() {
                        let _ = rf.close().await;
                    }
                    let _ = tokio::fs::remove_file(&part_path).await;
                    let p = emit(
                        received,
                        TransferStatus::Cancelled,
                        Some("cancelled".into()),
                    );
                    return Ok(p);
                }

                let chunk_opt: Option<Vec<u8>> = if let Some(ref mut reader) = sliding_reader {
                    match reader.next_chunk().await {
                        Ok(c) => c,
                        Err(e) => {
                            drop(local_f);
                            if let Some(r) = sliding_reader.take() {
                                r.close().await;
                            }
                            active.invalidate_raw_sftp().await;
                            let _ = tokio::fs::remove_file(&part_path).await;
                            return Err(e);
                        }
                    }
                } else {
                    let rf = remote_f.as_mut().unwrap();
                    match rf.read(&mut buf).await {
                        Ok(0) => None,
                        Ok(n) => Some(buf[..n].to_vec()),
                        Err(e) => {
                            drop(local_f);
                            let _ = tokio::fs::remove_file(&part_path).await;
                            return Err(map_sftp_error("download read", e));
                        }
                    }
                };

                let Some(chunk) = chunk_opt else {
                    break;
                };
                if let Err(e) = local_f.write_all(&chunk).await {
                    drop(local_f);
                    if let Some(r) = sliding_reader.take() {
                        r.close().await;
                    }
                    if let Some(rf) = remote_f.take() {
                        let _ = rf.close().await;
                    }
                    let _ = tokio::fs::remove_file(&part_path).await;
                    return Err(FlipError::Io(e));
                }
                received += chunk.len() as u64;
                if last_emit.elapsed() >= Duration::from_millis(50) {
                    emit(received, TransferStatus::Running, None);
                    last_emit = Instant::now();
                }
            }
            if let Err(e) = local_f.flush().await {
                drop(local_f);
                if let Some(r) = sliding_reader.take() {
                    r.close().await;
                }
                if let Some(rf) = remote_f.take() {
                    let _ = rf.close().await;
                }
                let _ = tokio::fs::remove_file(&part_path).await;
                return Err(FlipError::Io(e));
            }
            let synced = local_f.sync_all().await;
            drop(local_f);
            if let Some(reader) = sliding_reader.take() {
                reader.close().await;
            }
            if let Some(rf) = remote_f.take() {
                let _ = rf.close().await;
            }

            synced?;
            if meta.size.is_some_and(|n| n != received) || tokio::fs::metadata(&part_path).await?.len() != received {
                return Err(FlipError::Storage(format!(
                    "Incomplete download of {remote_path}: expected {total_bytes} bytes, received {received}"
                )));
            }
            // Preserve original local permissions on overwrite (or keep 0600 for temp edit files)
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let target_mode = if keep_mode_0600 {
                    Some(0o600)
                } else if let Some(orig) = orig_unix_mode {
                    Some(orig)
                } else {
                    Some(0o644)
                };
                if let Some(m) = target_mode {
                    fs::set_permissions(&part_path, fs::Permissions::from_mode(m))?;
                }
            }

            match commit_download(&part_path, &final_dest, conflict_policy).await? {
                Some(path) => Ok(emit_full(&path.to_string_lossy(), received, TransferStatus::Completed, None, 0, false, None)),
                None => Ok(emit(0, TransferStatus::Skipped, None)),
            }
        }
        .await;

        self.cancellations.lock().unwrap().remove(&transfer_id);
        if let Err(ref e) = result {
            let _ = tokio::fs::remove_file(&part_path).await;
            emit(0, TransferStatus::Failed, Some(e.to_string()));
        }
        result
    }

    // =========================================================================
    // v0.3 M5: Resumable Checkpoint Inspection, Resume, Discard & 7-Day TTL GC
    // =========================================================================

    pub fn list_resume_checkpoints(
        &self,
        store: &Store,
        host_id: Option<&str>,
    ) -> FlipResult<Vec<SftpResumeCheckpointRecord>> {
        store.list_sftp_resume_checkpoints(host_id)
    }

    /// Discard a persisted resume checkpoint and clean up its corresponding local `.flip-part-*`
    /// or remote `.flip-tmp-*` staging file (never following symlinks or touching target files).
    pub async fn discard_resume_checkpoint(
        &self,
        store: &Store,
        checkpoint_id: &str,
        sftp_id: Option<&str>,
    ) -> FlipResult<bool> {
        let Some(ckpt) = store.delete_sftp_resume_checkpoint(checkpoint_id)? else {
            return Ok(false);
        };
        if ckpt.direction == "download" {
            let p = Path::new(&ckpt.temp_path);
            if is_safe_local_part_path(p) {
                let _ = tokio::fs::remove_file(p).await;
            }
        } else if ckpt.direction == "upload"
            && let Some(sid) = sftp_id
            && is_safe_remote_temp_path(&ckpt.temp_path)
            && let Ok(sftp) = self.get_sftp(sid)
        {
            let _ = sftp.remove_file(&ckpt.temp_path).await;
        }
        Ok(true)
    }

    /// Resume a previously interrupted large-file transfer using its persisted SQLite checkpoint.
    /// Re-runs full 7-point dual SHA-256 ownership & anti-tamper validation before `AsyncSeek`.
    pub async fn resume_transfer(
        &self,
        store: &Store,
        checkpoint_id: &str,
        sftp_id: &str,
    ) -> FlipResult<SftpTransferProgress> {
        let ckpt = store
            .get_sftp_resume_checkpoint(checkpoint_id)?
            .ok_or_else(|| {
                FlipError::NotFound(format!("resume checkpoint not found: {checkpoint_id}"))
            })?;
        let active = self.get_active(sftp_id)?;
        if ckpt.host_id.as_deref() != active.info.host_id.as_deref() {
            return Err(FlipError::InvalidArgument(
                "checkpoint belongs to a different host than the active SFTP session".into(),
            ));
        }
        let policy = conflict_policy_from_str(&ckpt.conflict_policy);
        if ckpt.direction == "upload" {
            self.upload_file_with_options(
                sftp_id,
                &ckpt.local_path,
                &ckpt.remote_path,
                SftpSafeWriteOptions {
                    caller: SftpWriteCaller::InteractiveGui,
                    conflict_policy: policy,
                    ..Default::default()
                },
            )
            .await
        } else if ckpt.direction == "download" {
            self.download_file_exact_with_options(
                sftp_id,
                &ckpt.remote_path,
                Path::new(&ckpt.local_path),
                policy,
                false,
            )
            .await
        } else {
            Err(FlipError::InvalidArgument(format!(
                "unsupported checkpoint direction: {}",
                ckpt.direction
            )))
        }
    }

    /// Startup GC for expired local download part files and orphaned host checkpoints (7-day TTL).
    pub fn gc_expired_local_checkpoints(store: &Store) -> FlipResult<usize> {
        let now = now_unix_secs();
        let expired = store.list_expired_sftp_resume_checkpoints(now)?;
        let existing_hosts: std::collections::HashSet<String> = store
            .list_hosts()
            .unwrap_or_default()
            .into_iter()
            .map(|h| h.id)
            .collect();
        let mut cleaned = 0usize;
        for ckpt in expired {
            if ckpt.direction == "download" {
                let p = Path::new(&ckpt.temp_path);
                if is_safe_local_part_path(p) {
                    let _ = fs::remove_file(p);
                }
                let _ = store.delete_sftp_resume_checkpoint(&ckpt.id);
                cleaned += 1;
            } else if ckpt
                .host_id
                .as_deref()
                .is_none_or(|hid| !existing_hosts.contains(hid))
            {
                let _ = store.delete_sftp_resume_checkpoint(&ckpt.id);
                cleaned += 1;
            }
        }
        Ok(cleaned)
    }

    /// Per-host GC for expired remote upload `.flip-tmp-*` files on an open SFTP session.
    pub async fn gc_expired_remote_checkpoints_for_session(
        &self,
        store: &Store,
        sftp_id: &str,
    ) -> FlipResult<usize> {
        let active = self.get_active(sftp_id)?;
        let Some(hid) = active.info.host_id.as_deref() else {
            return Ok(0);
        };
        gc_expired_remote_checkpoints_on_sftp(store, &active.sftp, hid).await
    }

    /// External-editor workflow (§6.7 + v0.2 M1): resolves symlink to real target, downloads to 0600
    /// temp file under `<data_dir>/tmp-edit/`, records remote mtime+size+sha256 for 5-point conflict safety.
    pub async fn prepare_remote_edit(
        &self,
        data_dir: &Path,
        sftp_id: &str,
        remote_path: &str,
        editor_command: Option<&str>,
    ) -> FlipResult<RemoteEditHandle> {
        let sftp = self.get_sftp(sftp_id)?;
        let resolved_path = resolve_symlink_target_for_edit(&sftp, remote_path).await?;
        let meta = sftp
            .metadata(&resolved_path)
            .await
            .map_err(|e| map_sftp_error("edit metadata", e))?;
        let base_name = remote_path
            .rsplit('/')
            .next()
            .ok_or_else(|| FlipError::InvalidArgument("invalid remote file path".into()))?;
        let safe_name = sanitize_local_filename(base_name)?;

        let tmp_dir = data_dir.join("tmp-edit");
        fs::create_dir_all(&tmp_dir)?;
        set_mode_0700(&tmp_dir)?;

        let edit_id = new_uuid_v7();
        let temp_path = tmp_dir.join(format!("{edit_id}_{safe_name}"));
        self.download_file_exact_with_options(
            sftp_id,
            &resolved_path,
            &temp_path,
            SftpConflictPolicy::Overwrite,
            true,
        )
        .await?;
        set_mode_0600(&temp_path)?;

        let original_sha256 = Some(hash_edit_file(&temp_path).await?);

        if let Some(cmd_str) = editor_command.map(str::trim).filter(|s| !s.is_empty()) {
            let parts: Vec<&str> = cmd_str.split_whitespace().collect();
            if let Some((prog, args)) = parts.split_first() {
                let _ = Command::new(prog).args(args).arg(&temp_path).spawn();
            }
        }

        let handle = RemoteEditHandle {
            edit_id: edit_id.clone(),
            sftp_id: sftp_id.to_string(),
            remote_path: remote_path.to_string(),
            resolved_path,
            local_temp_path: temp_path.display().to_string(),
            original_mtime: meta.mtime.map(|m| m as u64),
            original_size: meta.size.unwrap_or(0),
            original_sha256,
            auto_sync: true,
        };
        self.edits.lock().unwrap().insert(edit_id, handle.clone());
        Ok(handle)
    }

    /// Spawn a background mtime+sha256 watcher for an external-editor temp file so saving
    /// in VS Code / vim / Sublime automatically uploads changes back to the remote host.
    pub fn start_edit_watcher(self: &Arc<Self>, edit_id: String) {
        let handle = {
            let edits = self.edits.lock().unwrap();
            edits.get(&edit_id).cloned()
        };
        let Some(handle) = handle else { return };
        let stop_flag = Arc::new(AtomicBool::new(false));
        if let Some(prev) = self
            .edit_watchers
            .lock()
            .unwrap()
            .insert(edit_id.clone(), Arc::clone(&stop_flag))
        {
            prev.store(true, Ordering::Release);
        }
        if let Some(entry) = self.edits.lock().unwrap().get_mut(&edit_id) {
            entry.auto_sync = true;
        }

        let mgr = Arc::clone(self);
        let temp_path = PathBuf::from(&handle.local_temp_path);
        tokio::spawn(async move {
            // The editor can save before this task starts. Compare against the downloaded bytes.
            let mut last_hash = handle.original_sha256;
            let mut last_sig = None;
            loop {
                tokio::time::sleep(Duration::from_millis(650)).await;
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let still_exists = mgr.edits.lock().unwrap().contains_key(&edit_id);
                if !still_exists {
                    break;
                }
                let Ok(meta) = tokio::fs::metadata(&temp_path).await else {
                    continue;
                };
                let sig = Some((
                    meta.len(),
                    meta.modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos()),
                ));
                if sig == last_sig {
                    continue;
                }
                let Ok(hash) = hash_edit_file(&temp_path).await else {
                    continue;
                };
                if Some(&hash) == last_hash.as_ref() {
                    last_sig = sig;
                    continue;
                }
                // Wait briefly to let editors finish atomic write/rename bursts
                tokio::time::sleep(Duration::from_millis(120)).await;
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let Ok(final_hash) = hash_edit_file(&temp_path).await else {
                    continue;
                };
                last_sig = sig;
                if Some(&final_hash) == last_hash.as_ref() {
                    continue;
                }

                let cur_handle = match mgr.edits.lock().unwrap().get(&edit_id).cloned() {
                    Some(h) => h,
                    None => break,
                };
                match mgr.save_remote_edit(&edit_id, false).await {
                    Ok(SaveRemoteEditResult::Saved) => {
                        last_hash = Some(final_hash);
                        let _ = mgr.edit_sync_tx.send(SftpEditSyncEvent {
                            edit_id: edit_id.clone(),
                            sftp_id: cur_handle.sftp_id,
                            remote_path: cur_handle.remote_path.clone(),
                            status: "synced".into(),
                            message: format!("Auto-synced {}", cur_handle.remote_path),
                            remote_size: None,
                            original_size: None,
                        });
                    }
                    Ok(SaveRemoteEditResult::Conflict {
                        remote_size,
                        original_size,
                        ..
                    }) => {
                        let _ = mgr.edit_sync_tx.send(SftpEditSyncEvent {
                            edit_id: edit_id.clone(),
                            sftp_id: cur_handle.sftp_id,
                            remote_path: cur_handle.remote_path.clone(),
                            status: "conflict".into(),
                            message: format!(
                                "Remote file changed externally ({original_size} B → {remote_size} B)"
                            ),
                            remote_size: Some(remote_size),
                            original_size: Some(original_size),
                        });
                    }
                    Err(e) => {
                        let fatal =
                            matches!(e, FlipError::SessionNotFound(_) | FlipError::NotFound(_));
                        let _ = mgr.edit_sync_tx.send(SftpEditSyncEvent {
                            edit_id: edit_id.clone(),
                            sftp_id: cur_handle.sftp_id,
                            remote_path: cur_handle.remote_path,
                            status: "error".into(),
                            message: e.to_string(),
                            remote_size: None,
                            original_size: None,
                        });
                        if fatal {
                            break;
                        }
                    }
                }
            }

            // Clean up our watcher flag entry if we are still the active watcher for this edit_id
            let mut watchers = mgr.edit_watchers.lock().unwrap();
            if let Some(cur) = watchers.get(&edit_id)
                && Arc::ptr_eq(cur, &stop_flag)
            {
                watchers.remove(&edit_id);
            }
        });
    }

    pub fn set_edit_auto_sync(self: &Arc<Self>, edit_id: &str, enabled: bool) -> FlipResult<bool> {
        {
            let mut edits = self.edits.lock().unwrap();
            let entry = edits.get_mut(edit_id).ok_or_else(|| {
                FlipError::NotFound(format!("remote edit session not found: {edit_id}"))
            })?;
            entry.auto_sync = enabled;
        }
        if enabled {
            self.start_edit_watcher(edit_id.to_string());
        } else if let Some(flag) = self.edit_watchers.lock().unwrap().remove(edit_id) {
            flag.store(true, Ordering::Release);
        }
        Ok(enabled)
    }

    /// Upload a local file OR recursively upload an entire local directory into `remote_dir`.
    pub async fn upload_path(
        &self,
        sftp_id: &str,
        local_path: &str,
        remote_dir: &str,
    ) -> FlipResult<SftpBatchTransferResult> {
        self.upload_path_with_options(
            sftp_id,
            local_path,
            remote_dir,
            SftpConflictPolicy::Overwrite,
            false,
            false,
        )
        .await
    }

    pub async fn upload_path_with_options(
        &self,
        sftp_id: &str,
        local_path: &str,
        remote_dir: &str,
        conflict_policy: SftpConflictPolicy,
        allow_non_atomic_fallback: bool,
        allow_ownership_change: bool,
    ) -> FlipResult<SftpBatchTransferResult> {
        self.ensure_write_allowed(sftp_id, SftpWriteCaller::InteractiveGui)?;
        let sftp = self.get_sftp(sftp_id)?;
        let root_local = PathBuf::from(local_path);
        let root_meta = tokio::fs::symlink_metadata(&root_local).await?;
        if root_meta.file_type().is_symlink() {
            return Err(FlipError::PolicyDenied {
                code: "SFTP_SYMLINK_WRITE_DENIED".into(),
                stage: "sftp".into(),
                message: format!("Refusing to upload symlink directly: {local_path}"),
            });
        }
        let base_name = root_local
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                FlipError::InvalidArgument(format!("invalid local path: {local_path}"))
            })?;
        let safe_base = sanitize_local_filename(base_name)?;

        if !root_meta.is_dir() {
            let remote_dest = join_remote_path(remote_dir, &safe_base);
            let p = self
                .upload_file_with_options(
                    sftp_id,
                    local_path,
                    &remote_dest,
                    SftpSafeWriteOptions {
                        conflict_policy,
                        allow_non_atomic_fallback,
                        allow_ownership_change,
                        caller: SftpWriteCaller::InteractiveGui,
                        ..Default::default()
                    },
                )
                .await?;
            let cancelled = p.status == TransferStatus::Cancelled;
            let skipped = usize::from(p.status == TransferStatus::Skipped);
            let transferred = usize::from(p.status == TransferStatus::Completed);
            let outcome = if cancelled {
                SftpBatchOutcome::Cancelled
            } else {
                SftpBatchOutcome::Completed
            };
            return Ok(SftpBatchTransferResult {
                outcome,
                files_transferred: transferred,
                dirs_created: 0,
                total_bytes: p.bytes_transferred,
                skipped,
                failed_count: 0,
                cancelled,
                failures: Vec::new(),
            });
        }

        // Directory batch transfer: non-atomic fallback & ownership change are strictly disallowed for batch
        let mut target_root = join_remote_path(remote_dir, &safe_base);
        if conflict_policy == SftpConflictPolicy::Rename
            && sftp.symlink_metadata(&target_root).await.is_ok()
        {
            target_root = pick_available_remote_path(&sftp, &target_root).await?;
        }
        ensure_remote_dir(&sftp, &target_root).await?;
        let mut summary = SftpBatchTransferResult {
            outcome: SftpBatchOutcome::Completed,
            files_transferred: 0,
            dirs_created: 1,
            total_bytes: 0,
            skipped: 0,
            failed_count: 0,
            cancelled: false,
            failures: Vec::new(),
        };

        let mut queue: VecDeque<(PathBuf, String, usize)> = VecDeque::new();
        queue.push_back((root_local, target_root, 0));
        let mut pending_files: Vec<(String, String)> = Vec::new();

        while let Some((cur_local, cur_remote, depth)) = queue.pop_front() {
            if depth > MAX_RECURSIVE_DEPTH {
                summary.failed_count += 1;
                summary.failures.push(SftpTransferFailureItem {
                    path: cur_local.display().to_string(),
                    error: "local directory nesting exceeded safety depth limit".into(),
                });
                continue;
            }
            let mut rd = match tokio::fs::read_dir(&cur_local).await {
                Ok(r) => r,
                Err(e) => {
                    summary.failed_count += 1;
                    summary.failures.push(SftpTransferFailureItem {
                        path: cur_local.display().to_string(),
                        error: e.to_string(),
                    });
                    continue;
                }
            };
            while let Some(entry) = rd.next_entry().await? {
                let ft = entry.file_type().await?;
                if ft.is_symlink() {
                    // §7.6: do not blindly follow symlinks out of tree
                    summary.skipped += 1;
                    continue;
                }
                let raw_name = entry.file_name().to_string_lossy().to_string();
                let Ok(safe_name) = sanitize_local_filename(&raw_name) else {
                    summary.skipped += 1;
                    continue;
                };
                let child_local = entry.path();
                let child_remote = join_remote_path(&cur_remote, &safe_name);
                if ft.is_dir() {
                    match ensure_remote_dir(&sftp, &child_remote).await {
                        Ok(()) => {
                            summary.dirs_created += 1;
                            queue.push_back((child_local, child_remote, depth + 1));
                        }
                        Err(e) => {
                            summary.failed_count += 1;
                            summary.failures.push(SftpTransferFailureItem {
                                path: child_remote,
                                error: e.to_string(),
                            });
                        }
                    }
                } else if ft.is_file() {
                    pending_files.push((child_local.display().to_string(), child_remote));
                } else {
                    summary.skipped += 1;
                }
            }
        }

        // Transfer files with bounded concurrency (<= 4) to speed up directory uploads while
        // preventing head-of-line blocking on shared SSH transports.
        let make_opts = || SftpSafeWriteOptions {
            conflict_policy,
            allow_non_atomic_fallback: false,
            allow_ownership_change: false,
            caller: SftpWriteCaller::BatchTransfer,
            ..Default::default()
        };
        for chunk in pending_files.chunks(BATCH_FILE_CONCURRENCY) {
            let results: Vec<(&str, FlipResult<SftpTransferProgress>)> = match chunk {
                [(l0, r0)] => vec![(
                    r0.as_str(),
                    self.upload_file_with_options(sftp_id, l0, r0, make_opts())
                        .await,
                )],
                [(l0, r0), (l1, r1)] => {
                    let (a, b) = tokio::join!(
                        self.upload_file_with_options(sftp_id, l0, r0, make_opts()),
                        self.upload_file_with_options(sftp_id, l1, r1, make_opts()),
                    );
                    vec![(r0.as_str(), a), (r1.as_str(), b)]
                }
                [(l0, r0), (l1, r1), (l2, r2)] => {
                    let (a, b, c) = tokio::join!(
                        self.upload_file_with_options(sftp_id, l0, r0, make_opts()),
                        self.upload_file_with_options(sftp_id, l1, r1, make_opts()),
                        self.upload_file_with_options(sftp_id, l2, r2, make_opts()),
                    );
                    vec![(r0.as_str(), a), (r1.as_str(), b), (r2.as_str(), c)]
                }
                [(l0, r0), (l1, r1), (l2, r2), (l3, r3)] => {
                    let (a, b, c, d) = tokio::join!(
                        self.upload_file_with_options(sftp_id, l0, r0, make_opts()),
                        self.upload_file_with_options(sftp_id, l1, r1, make_opts()),
                        self.upload_file_with_options(sftp_id, l2, r2, make_opts()),
                        self.upload_file_with_options(sftp_id, l3, r3, make_opts()),
                    );
                    vec![
                        (r0.as_str(), a),
                        (r1.as_str(), b),
                        (r2.as_str(), c),
                        (r3.as_str(), d),
                    ]
                }
                _ => Vec::new(),
            };
            let mut hit_cancel = false;
            for (child_remote, res) in results {
                match res {
                    Ok(p) if p.status == TransferStatus::Cancelled => {
                        summary.cancelled = true;
                        hit_cancel = true;
                    }
                    Ok(p) if p.status == TransferStatus::Skipped => {
                        summary.skipped += 1;
                    }
                    Ok(p) => {
                        summary.files_transferred += 1;
                        summary.total_bytes += p.bytes_transferred;
                    }
                    Err(e) => {
                        summary.failed_count += 1;
                        summary.failures.push(SftpTransferFailureItem {
                            path: child_remote.to_string(),
                            error: e.to_string(),
                        });
                    }
                }
            }
            if hit_cancel {
                break;
            }
        }
        summary.outcome = compute_batch_outcome(&summary);
        Ok(summary)
    }

    /// Download a remote file OR recursively download an entire remote directory into `local_dir`.
    pub async fn download_path_to_dir(
        &self,
        sftp_id: &str,
        remote_path: &str,
        local_dir: &str,
    ) -> FlipResult<SftpBatchTransferResult> {
        self.download_path_to_dir_with_options(
            sftp_id,
            remote_path,
            local_dir,
            SftpConflictPolicy::Overwrite,
        )
        .await
    }

    pub async fn download_path_to_dir_with_options(
        &self,
        sftp_id: &str,
        remote_path: &str,
        local_dir: &str,
        conflict_policy: SftpConflictPolicy,
    ) -> FlipResult<SftpBatchTransferResult> {
        let sftp = self.get_sftp(sftp_id)?;
        let meta = sftp
            .symlink_metadata(remote_path)
            .await
            .map_err(|e| map_sftp_error("download metadata", e))?;
        if meta.is_symlink() {
            return Err(FlipError::PolicyDenied {
                code: "SFTP_SYMLINK_WRITE_DENIED".into(),
                stage: "sftp".into(),
                message: format!("Refusing to download remote symlink directly: {remote_path}"),
            });
        }
        let base_name = remote_path
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .ok_or_else(|| FlipError::InvalidArgument("invalid remote path".into()))?;
        let safe_base = sanitize_local_filename(base_name)?;

        if !meta.is_dir() {
            let p = self
                .download_file_to_dir_with_options(sftp_id, remote_path, local_dir, conflict_policy)
                .await?;
            let cancelled = p.status == TransferStatus::Cancelled;
            let skipped = usize::from(p.status == TransferStatus::Skipped);
            let transferred = usize::from(p.status == TransferStatus::Completed);
            let outcome = if cancelled {
                SftpBatchOutcome::Cancelled
            } else {
                SftpBatchOutcome::Completed
            };
            return Ok(SftpBatchTransferResult {
                outcome,
                files_transferred: transferred,
                dirs_created: 0,
                total_bytes: p.bytes_transferred,
                skipped,
                failed_count: 0,
                cancelled,
                failures: Vec::new(),
            });
        }

        let mut target_local_root = Path::new(local_dir).join(&safe_base);
        if let Ok(existing) = tokio::fs::symlink_metadata(&target_local_root).await {
            if existing.file_type().is_symlink() {
                return Err(FlipError::PolicyDenied {
                    code: "SFTP_SYMLINK_WRITE_DENIED".into(),
                    stage: "sftp".into(),
                    message: format!(
                        "Refusing to write download directory through symlink: {}",
                        target_local_root.display()
                    ),
                });
            }
            if conflict_policy == SftpConflictPolicy::Rename {
                target_local_root = pick_available_local_path(&target_local_root).await?;
            }
        }
        tokio::fs::create_dir_all(&target_local_root).await?;

        let mut summary = SftpBatchTransferResult {
            outcome: SftpBatchOutcome::Completed,
            files_transferred: 0,
            dirs_created: 1,
            total_bytes: 0,
            skipped: 0,
            failed_count: 0,
            cancelled: false,
            failures: Vec::new(),
        };

        let mut queue: VecDeque<(String, PathBuf, usize)> = VecDeque::new();
        queue.push_back((remote_path.to_string(), target_local_root, 0));
        let mut pending_files: Vec<(String, PathBuf)> = Vec::new();

        while let Some((cur_remote, cur_local, depth)) = queue.pop_front() {
            if depth > MAX_RECURSIVE_DEPTH {
                summary.failed_count += 1;
                summary.failures.push(SftpTransferFailureItem {
                    path: cur_remote,
                    error: "remote directory nesting exceeded safety depth limit".into(),
                });
                continue;
            }
            let listing = match sftp.read_dir(&cur_remote).await {
                Ok(l) => l,
                Err(e) => {
                    summary.failed_count += 1;
                    summary.failures.push(SftpTransferFailureItem {
                        path: cur_remote,
                        error: map_sftp_error("read_dir(download)", e).to_string(),
                    });
                    continue;
                }
            };
            for entry in listing {
                let name = entry.file_name();
                if name == "." || name == ".." {
                    continue;
                }
                let ft = entry.file_type();
                if ft.is_symlink() {
                    summary.skipped += 1;
                    continue;
                }
                let Ok(safe_name) = sanitize_local_filename(&name) else {
                    summary.skipped += 1;
                    continue;
                };
                let child_remote = join_remote_path(&cur_remote, &name);
                let child_local = cur_local.join(&safe_name);
                if ft.is_dir() {
                    if let Ok(existing) = tokio::fs::symlink_metadata(&child_local).await
                        && existing.file_type().is_symlink()
                    {
                        summary.skipped += 1;
                        continue;
                    }
                    match tokio::fs::create_dir_all(&child_local).await {
                        Ok(()) => {
                            summary.dirs_created += 1;
                            queue.push_back((child_remote, child_local, depth + 1));
                        }
                        Err(e) => {
                            summary.failed_count += 1;
                            summary.failures.push(SftpTransferFailureItem {
                                path: child_local.display().to_string(),
                                error: e.to_string(),
                            });
                        }
                    }
                } else {
                    pending_files.push((child_remote, child_local));
                }
            }
        }

        for chunk in pending_files.chunks(BATCH_FILE_CONCURRENCY) {
            let results: Vec<(&str, FlipResult<SftpTransferProgress>)> = match chunk {
                [(r0, l0)] => vec![(
                    r0.as_str(),
                    self.download_file_exact_with_options(sftp_id, r0, l0, conflict_policy, false)
                        .await,
                )],
                [(r0, l0), (r1, l1)] => {
                    let (a, b) = tokio::join!(
                        self.download_file_exact_with_options(
                            sftp_id,
                            r0,
                            l0,
                            conflict_policy,
                            false
                        ),
                        self.download_file_exact_with_options(
                            sftp_id,
                            r1,
                            l1,
                            conflict_policy,
                            false
                        ),
                    );
                    vec![(r0.as_str(), a), (r1.as_str(), b)]
                }
                [(r0, l0), (r1, l1), (r2, l2)] => {
                    let (a, b, c) = tokio::join!(
                        self.download_file_exact_with_options(
                            sftp_id,
                            r0,
                            l0,
                            conflict_policy,
                            false
                        ),
                        self.download_file_exact_with_options(
                            sftp_id,
                            r1,
                            l1,
                            conflict_policy,
                            false
                        ),
                        self.download_file_exact_with_options(
                            sftp_id,
                            r2,
                            l2,
                            conflict_policy,
                            false
                        ),
                    );
                    vec![(r0.as_str(), a), (r1.as_str(), b), (r2.as_str(), c)]
                }
                [(r0, l0), (r1, l1), (r2, l2), (r3, l3)] => {
                    let (a, b, c, d) = tokio::join!(
                        self.download_file_exact_with_options(
                            sftp_id,
                            r0,
                            l0,
                            conflict_policy,
                            false
                        ),
                        self.download_file_exact_with_options(
                            sftp_id,
                            r1,
                            l1,
                            conflict_policy,
                            false
                        ),
                        self.download_file_exact_with_options(
                            sftp_id,
                            r2,
                            l2,
                            conflict_policy,
                            false
                        ),
                        self.download_file_exact_with_options(
                            sftp_id,
                            r3,
                            l3,
                            conflict_policy,
                            false
                        ),
                    );
                    vec![
                        (r0.as_str(), a),
                        (r1.as_str(), b),
                        (r2.as_str(), c),
                        (r3.as_str(), d),
                    ]
                }
                _ => Vec::new(),
            };
            let mut hit_cancel = false;
            for (child_remote, res) in results {
                match res {
                    Ok(p) if p.status == TransferStatus::Cancelled => {
                        summary.cancelled = true;
                        hit_cancel = true;
                    }
                    Ok(p) if p.status == TransferStatus::Skipped => {
                        summary.skipped += 1;
                    }
                    Ok(p) => {
                        summary.files_transferred += 1;
                        summary.total_bytes += p.bytes_transferred;
                    }
                    Err(e) => {
                        summary.failed_count += 1;
                        summary.failures.push(SftpTransferFailureItem {
                            path: child_remote.to_string(),
                            error: e.to_string(),
                        });
                    }
                }
            }
            if hit_cancel {
                break;
            }
        }
        summary.outcome = compute_batch_outcome(&summary);
        Ok(summary)
    }

    /// Read a remote UTF-8 text file directly into memory for Flip's built-in lightweight editor.
    /// Resolves symlinks via `canonicalize` so edits never destroy symlinks, computes `original_sha256`,
    /// and rejects files larger than `max_bytes` or containing NUL bytes (binary).
    pub async fn read_remote_text_file(
        &self,
        sftp_id: &str,
        remote_path: &str,
        max_bytes: usize,
    ) -> FlipResult<RemoteTextFile> {
        let sftp = self.get_sftp(sftp_id)?;
        let resolved_path = resolve_symlink_target_for_edit(&sftp, remote_path).await?;
        let meta = sftp
            .metadata(&resolved_path)
            .await
            .map_err(|e| map_sftp_error("editor metadata", e))?;
        let size = meta.size.unwrap_or(0);
        if size > max_bytes as u64 {
            return Err(FlipError::InvalidArgument(format!(
                "File is too large for built-in editor ({:.2} MiB > {:.1} MiB limit). Use external editor or download instead.",
                size as f64 / (1024.0 * 1024.0),
                max_bytes as f64 / (1024.0 * 1024.0)
            )));
        }
        let (bytes, truncated) = self
            .read_remote_bytes_bounded(sftp_id, &resolved_path, max_bytes)
            .await?;
        if truncated {
            return Err(FlipError::InvalidArgument(
                "File exceeded built-in editor byte limit".into(),
            ));
        }
        if bytes.contains(&0) {
            return Err(FlipError::InvalidArgument(
                "Binary file detected (contains NUL bytes); open with external editor or download instead.".into(),
            ));
        }
        let original_sha256 = Some(sha256_hex(&bytes));
        let (content, lossy_utf8) = match String::from_utf8(bytes.clone()) {
            Ok(s) => (s, false),
            Err(_) => (String::from_utf8_lossy(&bytes).into_owned(), true),
        };
        Ok(RemoteTextFile {
            sftp_id: sftp_id.to_string(),
            remote_path: remote_path.to_string(),
            resolved_path,
            size_bytes: bytes.len(),
            content,
            original_mtime: meta.mtime.map(|m| m as u64),
            original_size: size,
            original_sha256,
            permissions: meta.permissions.unwrap_or(0o644),
            lossy_utf8,
        })
    }

    /// Write text content back to a remote file atomically with optional conflict check,
    /// symlink real-target resolution, hidden `.flip-bak.*` auto-backup, and post-write verification.
    pub async fn write_remote_text_file(
        &self,
        sftp_id: &str,
        remote_path: &str,
        content: &str,
        expected_mtime: Option<u64>,
        expected_size: Option<u64>,
        force_overwrite: bool,
    ) -> FlipResult<WriteRemoteTextResult> {
        self.write_remote_text_file_with_options(
            sftp_id,
            remote_path,
            content,
            expected_mtime,
            expected_size,
            None,
            force_overwrite,
            false,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn write_remote_text_file_with_options(
        &self,
        sftp_id: &str,
        remote_path: &str,
        content: &str,
        expected_mtime: Option<u64>,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
        force_overwrite: bool,
        allow_non_atomic_fallback: bool,
        allow_ownership_change: bool,
    ) -> FlipResult<WriteRemoteTextResult> {
        let active = self.get_active(sftp_id)?;
        let env = resolve_env_for_host(active.store.as_deref(), active.info.host_id.as_deref());
        let sftp_settings = active
            .store
            .as_deref()
            .and_then(|st| st.get_settings().ok())
            .map(|s| s.sftp)
            .unwrap_or_default();
        let create_backup = should_auto_backup_on_edit(&sftp_settings, env);

        let opts = SftpSafeWriteOptions {
            conflict_policy: SftpConflictPolicy::Overwrite,
            allow_non_atomic_fallback,
            allow_ownership_change,
            caller: SftpWriteCaller::InteractiveGui,
            environment_override: Some(env),
            expected_orig_mtime: if force_overwrite {
                None
            } else {
                expected_mtime
            },
            expected_orig_size: if force_overwrite { None } else { expected_size },
            expected_orig_sha256: if force_overwrite {
                None
            } else {
                expected_sha256.map(str::to_string)
            },
            expect_not_exists: false,
            local_backup_data_dir: None,
            create_remote_backup: create_backup,
            max_remote_backups: sftp_settings.max_remote_backups_per_file.max(1),
            follow_symlink_to_real_target: true,
            verify_after_replace: true,
        };

        match self
            .safe_write_remote_bytes(sftp_id, remote_path, content.as_bytes(), opts)
            .await
        {
            Ok(outcome) => Ok(WriteRemoteTextResult::Saved {
                new_mtime: outcome.new_mtime,
                new_size: outcome.new_size,
                resolved_path: outcome.resolved_path,
                new_sha256: outcome.new_sha256,
                backup_path: outcome.remote_backup_path,
            }),
            Err(FlipError::PolicyDenied { ref code, .. })
                if code == "CONFLICT_MODIFIED_BEFORE_REPLACE" =>
            {
                let resolved = resolve_symlink_target_for_edit(&active.sftp, remote_path)
                    .await
                    .unwrap_or_else(|_| remote_path.to_string());
                let cur = active.sftp.metadata(&resolved).await.ok();
                Ok(WriteRemoteTextResult::Conflict {
                    remote_mtime: cur.as_ref().and_then(|m| m.mtime.map(|t| t as u64)),
                    remote_size: cur.as_ref().and_then(|m| m.size).unwrap_or(0),
                    original_mtime: expected_mtime,
                    original_size: expected_size.unwrap_or(0),
                })
            }
            Err(e) => Err(e),
        }
    }

    pub async fn save_remote_edit(
        &self,
        edit_id: &str,
        force_overwrite: bool,
    ) -> FlipResult<SaveRemoteEditResult> {
        self.save_remote_edit_with_options(edit_id, force_overwrite, false, false)
            .await
    }

    pub async fn save_remote_edit_with_options(
        &self,
        edit_id: &str,
        force_overwrite: bool,
        allow_non_atomic_fallback: bool,
        allow_ownership_change: bool,
    ) -> FlipResult<SaveRemoteEditResult> {
        let handle = self
            .edits
            .lock()
            .unwrap()
            .get(edit_id)
            .cloned()
            .ok_or_else(|| {
                FlipError::NotFound(format!("remote edit session not found: {edit_id}"))
            })?;
        let active = self.get_active(&handle.sftp_id)?;
        let env = resolve_env_for_host(active.store.as_deref(), active.info.host_id.as_deref());
        let sftp_settings = active
            .store
            .as_deref()
            .and_then(|st| st.get_settings().ok())
            .map(|s| s.sftp)
            .unwrap_or_default();
        let create_backup = should_auto_backup_on_edit(&sftp_settings, env);

        let target_path = if handle.resolved_path.is_empty() {
            handle.remote_path.as_str()
        } else {
            handle.resolved_path.as_str()
        };

        let opts = SftpSafeWriteOptions {
            conflict_policy: SftpConflictPolicy::Overwrite,
            allow_non_atomic_fallback,
            allow_ownership_change,
            caller: SftpWriteCaller::InteractiveGui,
            environment_override: Some(env),
            expected_orig_mtime: if force_overwrite {
                None
            } else {
                handle.original_mtime
            },
            expected_orig_size: if force_overwrite {
                None
            } else {
                Some(handle.original_size)
            },
            // Local drafts are always hashed. Remote checks above the read limit use size and mtime.
            expected_orig_sha256: if force_overwrite
                || handle.original_size > MAX_SAFE_INTEGRITY_BYTES as u64
            {
                None
            } else {
                handle.original_sha256.clone()
            },
            expect_not_exists: false,
            local_backup_data_dir: None,
            create_remote_backup: create_backup,
            max_remote_backups: sftp_settings.max_remote_backups_per_file.max(1),
            follow_symlink_to_real_target: true,
            verify_after_replace: true,
        };

        let write_res = self
            .safe_write_remote_from_file(
                &handle.sftp_id,
                Path::new(&handle.local_temp_path),
                target_path,
                opts,
                None,
                None,
            )
            .await;

        match write_res {
            Ok(Ok(outcome)) => {
                if let Some(entry) = self.edits.lock().unwrap().get_mut(edit_id) {
                    entry.resolved_path = outcome.resolved_path;
                    entry.original_mtime = outcome.new_mtime;
                    entry.original_size = outcome.new_size;
                    entry.original_sha256 = outcome.new_sha256;
                }
                Ok(SaveRemoteEditResult::Saved)
            }
            Ok(Err(_)) => Err(FlipError::Cancelled("save_remote_edit cancelled".into())),
            Err(FlipError::PolicyDenied { ref code, .. })
                if code == "CONFLICT_MODIFIED_BEFORE_REPLACE" =>
            {
                let cur = active.sftp.metadata(target_path).await.ok();
                Ok(SaveRemoteEditResult::Conflict {
                    remote_mtime: cur.as_ref().and_then(|m| m.mtime.map(|t| t as u64)),
                    remote_size: cur.as_ref().and_then(|m| m.size).unwrap_or(0),
                    original_mtime: handle.original_mtime,
                    original_size: handle.original_size,
                })
            }
            Err(e) => Err(e),
        }
    }

    pub fn discard_remote_edit(&self, edit_id: &str) {
        if let Some(flag) = self.edit_watchers.lock().unwrap().remove(edit_id) {
            flag.store(true, Ordering::Release);
        }
        if let Some(handle) = self.edits.lock().unwrap().remove(edit_id) {
            let _ = fs::remove_file(&handle.local_temp_path);
        }
    }

    fn get_active(&self, sftp_id: &str) -> FlipResult<Arc<ActiveSftp>> {
        self.sessions
            .lock()
            .unwrap()
            .get(sftp_id)
            .cloned()
            .ok_or_else(|| FlipError::SessionNotFound(sftp_id.to_string()))
    }

    fn get_sftp(&self, sftp_id: &str) -> FlipResult<Arc<SftpSession>> {
        self.get_active(sftp_id).map(|a| Arc::clone(&a.sftp))
    }
}

enum SafeWriteSource<'a> {
    Bytes(&'a [u8]),
    LocalFile(&'a Path),
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    HEXLOWER.encode(&digest)
}

fn short_random_suffix() -> String {
    let id = new_uuid_v7();
    id.rsplit('-')
        .next()
        .unwrap_or(&id)
        .chars()
        .take(8)
        .collect()
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn compute_batch_outcome(summary: &SftpBatchTransferResult) -> SftpBatchOutcome {
    if summary.cancelled {
        SftpBatchOutcome::Cancelled
    } else if summary.failed_count > 0
        && summary.files_transferred == 0
        && summary.dirs_created <= 1
    {
        SftpBatchOutcome::Failed
    } else if summary.failed_count > 0 {
        SftpBatchOutcome::PartialCompleted
    } else {
        SftpBatchOutcome::Completed
    }
}

fn is_no_such_file_error(err: &SftpClientError) -> bool {
    matches!(err, SftpClientError::Status(st) if st.status_code == StatusCode::NoSuchFile)
}

fn is_op_unsupported_error(err: &SftpClientError) -> bool {
    matches!(err, SftpClientError::Status(st) if st.status_code == StatusCode::OpUnsupported)
}

fn is_parent_dir_not_writable_error(err: &SftpClientError) -> bool {
    match err {
        SftpClientError::Status(st) => {
            if st.status_code == StatusCode::PermissionDenied {
                return true;
            }
            let lower = st.error_message.to_ascii_lowercase();
            lower.contains("permission denied")
                || lower.contains("read-only")
                || lower.contains("write protect")
        }
        _ => false,
    }
}

fn is_uncertain_transport_error(err: &SftpClientError) -> bool {
    match err {
        SftpClientError::Timeout
        | SftpClientError::IO(_)
        | SftpClientError::UnexpectedPacket
        | SftpClientError::UnexpectedBehavior(_) => true,
        SftpClientError::Status(st) => matches!(
            st.status_code,
            StatusCode::NoConnection | StatusCode::ConnectionLost
        ),
        SftpClientError::Limited(_) => false,
    }
}

fn resolve_env_for_host(store: Option<&Store>, host_id: Option<&str>) -> SftpWriteEnv {
    let (Some(st), Some(hid)) = (store, host_id) else {
        return SftpWriteEnv::Unknown;
    };
    st.resolve_host_governance(hid)
        .map(|g| SftpWriteEnv::from(g.environment))
        .unwrap_or(SftpWriteEnv::Unknown)
}

pub fn should_auto_backup_on_edit(settings: &SftpSettings, env: SftpWriteEnv) -> bool {
    match settings
        .auto_backup_on_edit
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "always" => true,
        "never" => false,
        "prod_only" => env == SftpWriteEnv::Prod,
        _ => matches!(env, SftpWriteEnv::Prod | SftpWriteEnv::Unknown),
    }
}

fn can_use_non_atomic_fallback(caller: SftpWriteCaller, env: SftpWriteEnv) -> bool {
    caller == SftpWriteCaller::InteractiveGui
        && matches!(env, SftpWriteEnv::Dev | SftpWriteEnv::Staging)
}

fn split_remote_parent_and_name(path: &str) -> FlipResult<(String, String)> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(FlipError::InvalidArgument(format!(
            "invalid remote file path: {path:?}"
        )));
    }
    let (parent, name) = match trimmed.rsplit_once('/') {
        Some(("", n)) => ("/".to_string(), n.to_string()),
        Some((p, n)) => (p.to_string(), n.to_string()),
        None => (".".to_string(), trimmed.to_string()),
    };
    let safe_name = sanitize_local_filename(&name)?;
    Ok((parent, safe_name))
}

fn split_stem_ext(name: &str) -> (&str, &str) {
    // Dotfiles without a second dot (e.g. `.env`, `.bashrc`) have no extension
    if let Some(dot_idx) = name.rfind('.')
        && dot_idx > 0
    {
        return (&name[..dot_idx], &name[dot_idx..]);
    }
    (name, "")
}

async fn pick_available_remote_path(sftp: &SftpSession, desired: &str) -> FlipResult<String> {
    let (parent, name) = split_remote_parent_and_name(desired)?;
    let (stem, ext) = split_stem_ext(&name);
    for idx in 1..=999u32 {
        let candidate_name = format!("{stem} ({idx}){ext}");
        let candidate = join_remote_path(&parent, &candidate_name);
        match sftp.symlink_metadata(&candidate).await {
            Err(e) if is_no_such_file_error(&e) => return Ok(candidate),
            Ok(_) => continue,
            Err(e) => return Err(map_sftp_error("rename conflict probe", e)),
        }
    }
    let short_id = short_random_suffix();
    Ok(join_remote_path(
        &parent,
        &format!("{stem}-{short_id}{ext}"),
    ))
}

async fn hash_edit_file(path: &Path) -> FlipResult<String> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || crate::recording::sha256_file(&path))
        .await
        .map_err(|e| FlipError::Storage(e.to_string()))?
}

fn edit_is_synced(edit: &RemoteEditHandle) -> bool {
    let path = Path::new(&edit.local_temp_path);
    match crate::recording::sha256_file(path) {
        Ok(hash) => Some(&hash) == edit.original_sha256.as_ref(),
        Err(FlipError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

async fn commit_download(
    part: &Path,
    dest: &Path,
    policy: SftpConflictPolicy,
) -> FlipResult<Option<PathBuf>> {
    if policy == SftpConflictPolicy::Overwrite {
        tokio::fs::rename(part, dest).await?;
        return Ok(Some(dest.to_owned()));
    }
    let mut candidate = dest.to_owned();
    for _ in 0..32 {
        let (from, to) = (part.to_owned(), candidate.clone());
        match tokio::task::spawn_blocking(move || crate::paths::rename_exclusive(&from, &to))
            .await
            .map_err(|e| FlipError::Storage(e.to_string()))?
        {
            Ok(()) => return Ok(Some(candidate)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                if policy == SftpConflictPolicy::Skip {
                    tokio::fs::remove_file(part).await?;
                    return Ok(None);
                }
                candidate = pick_available_local_path(dest).await?;
            }
            Err(err) => return Err(err.into()),
        }
    }
    Err(FlipError::Storage(
        "Could not reserve a unique download path".into(),
    ))
}

async fn pick_available_local_path(desired: &Path) -> FlipResult<PathBuf> {
    let parent = desired
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = desired
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| FlipError::InvalidArgument("invalid local destination path".into()))?;
    let (stem, ext) = split_stem_ext(name);
    for idx in 1..=999u32 {
        let candidate = parent.join(format!("{stem} ({idx}){ext}"));
        if tokio::fs::symlink_metadata(&candidate).await.is_err() {
            return Ok(candidate);
        }
    }
    let short_id = short_random_suffix();
    Ok(parent.join(format!("{stem}-{short_id}{ext}")))
}

fn create_local_exclusive_0600(path: &Path) -> FlipResult<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map_err(FlipError::Io)
}

async fn resolve_symlink_target_for_edit(
    sftp: &SftpSession,
    remote_path: &str,
) -> FlipResult<String> {
    match sftp.symlink_metadata(remote_path).await {
        Ok(meta) if meta.is_symlink() => sftp
            .canonicalize(remote_path)
            .await
            .map_err(|e| map_sftp_error("canonicalize symlink", e)),
        Ok(_) => Ok(remote_path.to_string()),
        Err(e) if is_no_such_file_error(&e) => Ok(remote_path.to_string()),
        Err(e) => Err(map_sftp_error("symlink_metadata", e)),
    }
}

async fn read_remote_sha256_bounded(
    sftp: &SftpSession,
    remote_path: &str,
    max_bytes: usize,
) -> FlipResult<(String, u64)> {
    let mut remote_f = sftp
        .open(remote_path)
        .await
        .map_err(|e| map_sftp_error("integrity read open", e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0usize;
    loop {
        let n = remote_f
            .read(&mut buf)
            .await
            .map_err(|e| map_sftp_error("integrity read", e))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        if total > max_bytes {
            let _ = remote_f.close().await;
            return Err(FlipError::PolicyDenied {
                code: "FILE_TOO_LARGE_FOR_SAFE_OVERWRITE".into(),
                stage: "sftp_integrity".into(),
                message: format!(
                    "Remote file exceeded safe integrity check limit ({max_bytes} bytes): {remote_path}"
                ),
            });
        }
        hasher.update(&buf[..n]);
    }
    let _ = remote_f.close().await;
    Ok((HEXLOWER.encode(&hasher.finalize()), total as u64))
}

async fn verify_pre_replace_expectation(
    sftp: &SftpSession,
    actual_path: &str,
    opts: &SftpSafeWriteOptions,
) -> FlipResult<()> {
    if opts.expect_not_exists {
        match sftp.symlink_metadata(actual_path).await {
            Ok(_) => {
                return Err(FlipError::PolicyDenied {
                    code: "CONFLICT_MODIFIED_BEFORE_REPLACE".into(),
                    stage: "sftp_conflict".into(),
                    message: format!("Remote target appeared before replace: {actual_path}"),
                });
            }
            Err(e) if is_no_such_file_error(&e) => return Ok(()),
            Err(e) => return Err(map_sftp_error("pre-replace stat", e)),
        }
    }

    if opts.expected_orig_mtime.is_none()
        && opts.expected_orig_size.is_none()
        && opts.expected_orig_sha256.is_none()
    {
        return Ok(());
    }

    let current = match sftp.metadata(actual_path).await {
        Ok(m) => m,
        Err(e) if is_no_such_file_error(&e) => {
            return Err(FlipError::PolicyDenied {
                code: "CONFLICT_MODIFIED_BEFORE_REPLACE".into(),
                stage: "sftp_conflict".into(),
                message: format!("Remote target was deleted before replace: {actual_path}"),
            });
        }
        Err(e) => return Err(map_sftp_error("pre-replace stat", e)),
    };

    if current.is_dir() {
        return Err(FlipError::PolicyDenied {
            code: "CONFLICT_MODIFIED_BEFORE_REPLACE".into(),
            stage: "sftp_conflict".into(),
            message: format!(
                "Remote target was replaced by a directory before replace: {actual_path}"
            ),
        });
    }

    let cur_mtime = current.mtime.map(|m| m as u64);
    let cur_size = current.size.unwrap_or(0);
    if let Some(exp_m) = opts.expected_orig_mtime
        && cur_mtime != Some(exp_m)
    {
        return Err(FlipError::PolicyDenied {
            code: "CONFLICT_MODIFIED_BEFORE_REPLACE".into(),
            stage: "sftp_conflict".into(),
            message: format!(
                "Remote file mtime changed before replace on {actual_path} (expected {exp_m}, got {cur_mtime:?})"
            ),
        });
    }
    if let Some(exp_s) = opts.expected_orig_size
        && cur_size != exp_s
    {
        return Err(FlipError::PolicyDenied {
            code: "CONFLICT_MODIFIED_BEFORE_REPLACE".into(),
            stage: "sftp_conflict".into(),
            message: format!(
                "Remote file size changed before replace on {actual_path} (expected {exp_s}, got {cur_size})"
            ),
        });
    }
    if let Some(ref exp_sha) = opts.expected_orig_sha256 {
        if cur_size > MAX_SAFE_INTEGRITY_BYTES as u64 {
            return Err(FlipError::PolicyDenied {
                code: "CONFLICT_MODIFIED_BEFORE_REPLACE".into(),
                stage: "sftp_conflict".into(),
                message: format!(
                    "Remote file grew beyond integrity limit ({MAX_SAFE_INTEGRITY_BYTES} bytes) before replace on {actual_path}"
                ),
            });
        }
        let (cur_sha, _) = match read_remote_sha256_bounded(
            sftp,
            actual_path,
            MAX_SAFE_INTEGRITY_BYTES,
        )
        .await
        {
            Ok(pair) => pair,
            Err(FlipError::PolicyDenied { code, .. })
                if code == "FILE_TOO_LARGE_FOR_SAFE_OVERWRITE" =>
            {
                return Err(FlipError::PolicyDenied {
                    code: "CONFLICT_MODIFIED_BEFORE_REPLACE".into(),
                    stage: "sftp_conflict".into(),
                    message: format!(
                        "Remote file grew beyond integrity limit while verifying SHA-256 before replace on {actual_path}"
                    ),
                });
            }
            Err(FlipError::NotFound(_)) => {
                return Err(FlipError::PolicyDenied {
                    code: "CONFLICT_MODIFIED_BEFORE_REPLACE".into(),
                    stage: "sftp_conflict".into(),
                    message: format!("Remote target disappeared before replace: {actual_path}"),
                });
            }
            Err(e) => return Err(e),
        };
        if cur_sha != *exp_sha {
            return Err(FlipError::PolicyDenied {
                code: "CONFLICT_MODIFIED_BEFORE_REPLACE".into(),
                stage: "sftp_conflict".into(),
                message: format!("Remote file SHA-256 changed before replace on {actual_path}"),
            });
        }
    }
    Ok(())
}

/// Create a hidden backup `.flip-bak.<safe_name>.<unix_ts>` with permissions `orig_perm & 0o600`
/// and rotate backups older than `max_backups`. Any failure aborts the subsequent write.
async fn create_remote_hidden_backup(
    sftp: &SftpSession,
    actual_path: &str,
    orig_perm: Option<u32>,
    max_backups: u8,
) -> FlipResult<String> {
    let (parent, safe_name) = split_remote_parent_and_name(actual_path)?;
    let ts = now_unix_secs();
    let short_id = short_random_suffix();
    let bak_name = format!(".flip-bak.{safe_name}.{ts}.{short_id}");
    let bak_path = join_remote_path(&parent, &bak_name);
    let bak_perm = orig_perm.unwrap_or(0o600) & 0o600;

    let mut src_f = sftp
        .open(actual_path)
        .await
        .map_err(|e| map_sftp_error("backup read open", e))?;
    let mut dst_f = sftp
        .open_with_flags_and_attributes(
            &bak_path,
            OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
            FileAttributes {
                permissions: Some(bak_perm),
                ..FileAttributes::empty()
            },
        )
        .await
        .map_err(|e| map_sftp_error("backup create", e))?;

    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    loop {
        let n = match src_f.read(&mut buf).await {
            Ok(n) => n,
            Err(e) => {
                let _ = dst_f.close().await;
                let _ = src_f.close().await;
                let _ = sftp.remove_file(&bak_path).await;
                return Err(map_sftp_error("backup read", e));
            }
        };
        if n == 0 {
            break;
        }
        if let Err(e) = dst_f.write_all(&buf[..n]).await {
            let _ = dst_f.close().await;
            let _ = src_f.close().await;
            let _ = sftp.remove_file(&bak_path).await;
            return Err(map_sftp_error("backup write", e));
        }
    }
    let _ = dst_f.sync_all().await;
    if let Err(e) = dst_f.close().await {
        let _ = src_f.close().await;
        let _ = sftp.remove_file(&bak_path).await;
        return Err(map_sftp_error("backup close", e));
    }
    let _ = src_f.close().await;

    // Ensure backup permission never exceeds orig_perm & 0o600 (umask-safe)
    let _ = sftp
        .set_metadata(
            &bak_path,
            FileAttributes {
                permissions: Some(bak_perm),
                ..FileAttributes::empty()
            },
        )
        .await;

    // Prune oldest backups beyond `max_backups`
    let keep = usize::from(max_backups.max(1));
    let prefix = format!(".flip-bak.{safe_name}.");
    if let Ok(listing) = sftp.read_dir(&parent).await {
        let mut backups: Vec<(u64, String)> = listing
            .into_iter()
            .filter_map(|e| {
                let fname = e.file_name();
                if fname.starts_with(&prefix) && !e.file_type().is_dir() {
                    let mtime = e.metadata().mtime.map(|m| m as u64).unwrap_or(0);
                    Some((mtime, fname))
                } else {
                    None
                }
            })
            .collect();
        if backups.len() > keep {
            // Sort newest first by (mtime, name)
            backups.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
            for (_, old_name) in backups.into_iter().skip(keep) {
                let old_path = join_remote_path(&parent, &old_name);
                let _ = sftp.remove_file(&old_path).await;
            }
        }
    }

    Ok(bak_path)
}

/// Before an explicitly confirmed interactive Dev/Staging non-atomic overwrite, copy the current
/// remote file into `<data_dir>/sftp-backups/<host_id>/<ts>_<short>_<name>` with `0600` permissions
/// and prune backups older than 14 days or exceeding 100 MiB total.
async fn create_local_safety_backup_and_prune(
    sftp: &SftpSession,
    data_dir: &Path,
    host_id: Option<&str>,
    actual_path: &str,
) -> FlipResult<PathBuf> {
    let (_, safe_name) = split_remote_parent_and_name(actual_path)?;
    let host_bucket = host_id
        .map(|h| {
            h.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "direct".into());

    let root = data_dir.join("sftp-backups");
    let bucket_dir = root.join(&host_bucket);
    fs::create_dir_all(&bucket_dir)?;
    set_mode_0700(&root)?;
    set_mode_0700(&bucket_dir)?;

    let ts = now_unix_secs();
    let short_id = short_random_suffix();
    let bak_path = bucket_dir.join(format!("{ts}_{short_id}_{safe_name}"));
    let std_file = create_local_exclusive_0600(&bak_path)?;
    let mut local_f = tokio::fs::File::from_std(std_file);

    let mut remote_f = sftp
        .open(actual_path)
        .await
        .map_err(|e| map_sftp_error("local safety backup open", e))?;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    loop {
        let n = match remote_f.read(&mut buf).await {
            Ok(n) => n,
            Err(e) => {
                drop(local_f);
                let _ = remote_f.close().await;
                let _ = fs::remove_file(&bak_path);
                return Err(map_sftp_error("local safety backup read", e));
            }
        };
        if n == 0 {
            break;
        }
        if let Err(e) = local_f.write_all(&buf[..n]).await {
            drop(local_f);
            let _ = remote_f.close().await;
            let _ = fs::remove_file(&bak_path);
            return Err(FlipError::Io(e));
        }
    }
    let _ = local_f.flush().await;
    let _ = local_f.sync_all().await;
    drop(local_f);
    let _ = remote_f.close().await;
    let _ = set_mode_0600(&bak_path);

    prune_local_sftp_backups(&root);
    Ok(bak_path)
}

fn prune_local_sftp_backups(backup_root: &Path) {
    let cutoff = now_unix_secs().saturating_sub(LOCAL_BACKUP_MAX_AGE_SECS);
    let mut files: Vec<(u64, u64, PathBuf)> = Vec::new();
    let Ok(buckets) = fs::read_dir(backup_root) else {
        return;
    };
    for bucket in buckets.flatten() {
        let bpath = bucket.path();
        if !bpath.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&bpath) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let Ok(meta) = fs::metadata(&p) else {
                continue;
            };
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if mtime < cutoff {
                let _ = fs::remove_file(&p);
            } else {
                files.push((mtime, meta.len(), p));
            }
        }
    }
    let mut total: u64 = files.iter().map(|(_, sz, _)| *sz).sum();
    if total > LOCAL_BACKUP_MAX_TOTAL_BYTES {
        // Delete oldest first until <= 100 MiB
        files.sort_by_key(|(mtime, _, _)| *mtime);
        for (_, sz, p) in files {
            if total <= LOCAL_BACKUP_MAX_TOTAL_BYTES {
                break;
            }
            if fs::remove_file(&p).is_ok() {
                total = total.saturating_sub(sz);
            }
        }
    }
}

async fn stream_source_into_remote_file(
    source: &SafeWriteSource<'_>,
    remote_f: &mut russh_sftp::client::fs::File,
    cancel_flag: Option<&Arc<AtomicBool>>,
    on_progress: Option<&(dyn Fn(u64) + Send + Sync)>,
) -> FlipResult<Result<(u64, String), u64>> {
    let mut hasher = Sha256::new();
    let mut sent = 0u64;
    match source {
        SafeWriteSource::Bytes(raw) => {
            for chunk in raw.chunks(STREAM_CHUNK_BYTES) {
                if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                    return Ok(Err(sent));
                }
                remote_f
                    .write_all(chunk)
                    .await
                    .map_err(|e| map_sftp_error("safe write", e))?;
                hasher.update(chunk);
                sent += chunk.len() as u64;
                if let Some(cb) = on_progress {
                    cb(sent);
                }
            }
        }
        SafeWriteSource::LocalFile(path) => {
            let mut local_f = tokio::fs::File::open(path).await?;
            let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
            loop {
                if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                    return Ok(Err(sent));
                }
                let n = local_f.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                remote_f
                    .write_all(&buf[..n])
                    .await
                    .map_err(|e| map_sftp_error("safe write", e))?;
                hasher.update(&buf[..n]);
                sent += n as u64;
                if let Some(cb) = on_progress {
                    cb(sent);
                }
            }
        }
    }
    Ok(Ok((sent, HEXLOWER.encode(&hasher.finalize()))))
}

#[allow(clippy::too_many_arguments)]
async fn non_atomic_direct_overwrite(
    active: &ActiveSftp,
    source: &SafeWriteSource<'_>,
    actual_path: &str,
    orig_exists: bool,
    opts: &SftpSafeWriteOptions,
    backup_data_dir: Option<&Path>,
    remote_backup_path: Option<String>,
    cancel_flag: Option<&Arc<AtomicBool>>,
    on_progress: Option<&(dyn Fn(u64) + Send + Sync)>,
) -> FlipResult<Result<SftpSafeWriteOutcome, u64>> {
    // Checkpoint 3 before truncating target
    verify_pre_replace_expectation(&active.sftp, actual_path, opts).await?;

    // Always write a local `0600` safety backup before non-atomic overwrite when target exists
    let local_backup_path = if orig_exists {
        if let Some(dir) = opts.local_backup_data_dir.as_deref().or(backup_data_dir) {
            let p = create_local_safety_backup_and_prune(
                &active.sftp,
                dir,
                active.info.host_id.as_deref(),
                actual_path,
            )
            .await?;
            Some(p.display().to_string())
        } else {
            None
        }
    } else {
        None
    };

    let mut remote_f = active
        .sftp
        .open_with_flags(
            actual_path,
            OpenFlags::WRITE | OpenFlags::TRUNCATE | OpenFlags::CREATE,
        )
        .await
        .map_err(|e| map_sftp_error("non-atomic direct open", e))?;

    let (bytes_written, written_sha256) =
        match stream_source_into_remote_file(source, &mut remote_f, cancel_flag, on_progress)
            .await?
        {
            Ok(pair) => pair,
            Err(sent) => {
                let _ = remote_f.close().await;
                return Ok(Err(sent));
            }
        };
    let _ = remote_f.sync_all().await;
    remote_f
        .close()
        .await
        .map_err(|e| map_sftp_error("non-atomic direct close", e))?;

    // Checkpoint 4: post-write verification
    if opts.verify_after_replace && bytes_written <= MAX_SAFE_INTEGRITY_BYTES as u64 {
        let (actual_sha, _) =
            read_remote_sha256_bounded(&active.sftp, actual_path, MAX_SAFE_INTEGRITY_BYTES).await?;
        if actual_sha != written_sha256 {
            return Err(FlipError::PolicyDenied {
                code: "SFTP_POST_WRITE_VERIFY_FAILED".into(),
                stage: "sftp_verify".into(),
                message: format!("Post-write SHA-256 verification mismatch on {actual_path}"),
            });
        }
    }

    let updated = active.sftp.metadata(actual_path).await.ok();
    Ok(Ok(SftpSafeWriteOutcome {
        resolved_path: actual_path.to_string(),
        bytes_written,
        new_mtime: updated.as_ref().and_then(|m| m.mtime.map(|t| t as u64)),
        new_size: updated
            .as_ref()
            .and_then(|m| m.size)
            .unwrap_or(bytes_written),
        new_sha256: Some(written_sha256),
        remote_backup_path,
        local_backup_path,
        used_non_atomic_fallback: true,
    }))
}

async fn safe_write_remote_core(
    active: &ActiveSftp,
    source: SafeWriteSource<'_>,
    remote_path: &str,
    opts: &SftpSafeWriteOptions,
    default_data_dir: Option<&Path>,
    cancel_flag: Option<&Arc<AtomicBool>>,
    on_progress: Option<&(dyn Fn(u64) + Send + Sync)>,
) -> FlipResult<Result<SftpSafeWriteOutcome, u64>> {
    let sftp = &active.sftp;
    let env = opts.environment_override.unwrap_or_else(|| {
        resolve_env_for_host(active.store.as_deref(), active.info.host_id.as_deref())
    });

    // 1. Symlink boundary & original target metadata resolution
    let (actual_path, orig_meta) = match sftp.symlink_metadata(remote_path).await {
        Ok(lmeta) if lmeta.is_symlink() => {
            if !opts.follow_symlink_to_real_target {
                return Err(FlipError::PolicyDenied {
                    code: "SFTP_SYMLINK_WRITE_DENIED".into(),
                    stage: "sftp".into(),
                    message: format!("Refusing to write through remote symlink: {remote_path}"),
                });
            }
            let real = sftp
                .canonicalize(remote_path)
                .await
                .map_err(|e| map_sftp_error("canonicalize symlink", e))?;
            let target_meta = match sftp.metadata(&real).await {
                Ok(m) => {
                    if m.is_dir() {
                        return Err(FlipError::InvalidArgument(format!(
                            "symlink target is a directory: {real}"
                        )));
                    }
                    Some(m)
                }
                Err(e) if is_no_such_file_error(&e) => None,
                Err(e) => return Err(map_sftp_error("stat symlink target", e)),
            };
            (real, target_meta)
        }
        Ok(lmeta) if lmeta.is_dir() => {
            return Err(FlipError::InvalidArgument(format!(
                "remote path is a directory: {remote_path}"
            )));
        }
        Ok(lmeta) => (remote_path.to_string(), Some(lmeta)),
        Err(e) if is_no_such_file_error(&e) => (remote_path.to_string(), None),
        Err(e) => return Err(map_sftp_error("stat remote target", e)),
    };

    // 2. Early expectation check before allocating remote temp/backup files
    verify_pre_replace_expectation(sftp, &actual_path, opts).await?;

    // 3. Short-circuit if overwriting existing file on a server already known to lack `posix_rename`
    if orig_meta.is_some() && !active.supports_posix_rename.load(Ordering::Acquire) {
        return handle_non_atomic_policy(
            active,
            &source,
            &actual_path,
            true,
            env,
            opts,
            default_data_dir,
            None,
            cancel_flag,
            on_progress,
            "SFTP_ATOMIC_REPLACE_UNSUPPORTED",
            "Remote SFTP server does not support atomic posix-rename@openssh.com.",
        )
        .await;
    }

    // 4. Create restricted temporary file (`0600` + `CREATE | EXCLUDE | WRITE`) in same directory
    let (parent_dir, safe_name) = split_remote_parent_and_name(&actual_path)?;
    let short_id = short_random_suffix();
    let tmp_path = join_remote_path(&parent_dir, &format!(".flip-tmp-{short_id}-{safe_name}"));

    let mut remote_f = match sftp
        .open_with_flags_and_attributes(
            &tmp_path,
            OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
            FileAttributes {
                permissions: Some(0o600),
                ..FileAttributes::empty()
            },
        )
        .await
    {
        Ok(f) => f,
        Err(e) if is_parent_dir_not_writable_error(&e) => {
            return handle_non_atomic_policy(
                active,
                &source,
                &actual_path,
                orig_meta.is_some(),
                env,
                opts,
                default_data_dir,
                None,
                cancel_flag,
                on_progress,
                "SFTP_PARENT_DIR_NOT_WRITABLE",
                &format!("Cannot create atomic temp file in parent directory '{parent_dir}': {e}"),
            )
            .await;
        }
        Err(e) => return Err(map_sftp_error("atomic temp create", e)),
    };

    // 6. Stream payload into temp file; any error or cancel removes ONLY temp file
    let (bytes_written, written_sha256) = match stream_source_into_remote_file(
        &source,
        &mut remote_f,
        cancel_flag,
        on_progress,
    )
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(sent)) => {
            let _ = remote_f.close().await;
            let _ = sftp.remove_file(&tmp_path).await;
            return Ok(Err(sent));
        }
        Err(e) => {
            let _ = remote_f.close().await;
            let _ = sftp.remove_file(&tmp_path).await;
            return Err(e);
        }
    };

    let _ = remote_f.sync_all().await;
    if let Err(e) = remote_f.close().await {
        let _ = sftp.remove_file(&tmp_path).await;
        return Err(map_sftp_error("atomic temp close", e));
    }

    // 7. Preserve permissions & verify UID/GID ownership before replacing
    if let Some(ref orig) = orig_meta {
        if let Some(orig_perm) = orig.permissions {
            let mode = orig_perm & 0o7777;
            if let Err(e) = sftp
                .set_metadata(
                    &tmp_path,
                    FileAttributes {
                        permissions: Some(mode),
                        ..FileAttributes::empty()
                    },
                )
                .await
            {
                let _ = sftp.remove_file(&tmp_path).await;
                return Err(map_sftp_error("preserve permissions", e));
            }
        }

        if let Ok(tmp_meta) = sftp.metadata(&tmp_path).await {
            let uid_mismatch =
                orig.uid.is_some() && tmp_meta.uid.is_some() && orig.uid != tmp_meta.uid;
            let gid_mismatch =
                orig.gid.is_some() && tmp_meta.gid.is_some() && orig.gid != tmp_meta.gid;
            if uid_mismatch || gid_mismatch {
                let _ = sftp
                    .set_metadata(
                        &tmp_path,
                        FileAttributes {
                            uid: orig.uid,
                            gid: orig.gid,
                            ..FileAttributes::empty()
                        },
                    )
                    .await;
                let still_mismatched = match sftp.metadata(&tmp_path).await {
                    Ok(after) => {
                        (orig.uid.is_some() && after.uid.is_some() && orig.uid != after.uid)
                            || (orig.gid.is_some() && after.gid.is_some() && orig.gid != after.gid)
                    }
                    Err(_) => true,
                };
                if still_mismatched {
                    let allow_change = opts.allow_ownership_change
                        && opts.caller == SftpWriteCaller::InteractiveGui
                        && env != SftpWriteEnv::Prod;
                    if !allow_change {
                        let _ = sftp.remove_file(&tmp_path).await;
                        return Err(FlipError::PolicyDenied {
                            code: "SFTP_OWNERSHIP_PRESERVE_FAILED".into(),
                            stage: "sftp_metadata".into(),
                            message: format!(
                                "Unable to preserve original file ownership (uid={:?}, gid={:?}) on '{actual_path}'; temp file removed and original file left untouched.",
                                orig.uid, orig.gid
                            ),
                        });
                    }
                }
            }
        }
    }

    // 8. Checkpoint 3: Re-verify target has not changed externally immediately before atomic replace
    if let Err(e) = verify_pre_replace_expectation(sftp, &actual_path, opts).await {
        let _ = sftp.remove_file(&tmp_path).await;
        return Err(e);
    }

    // 8b. Optional remote hidden auto-backup (`.flip-bak.<name>.<ts>.<rand>`, perm <= orig & 0o600).
    // Created ONLY after temp write, metadata/ownership checks, and Checkpoint 3 all pass so failed
    // or cancelled writes leave zero stray backups; backup failure aborts before touching target.
    let remote_backup_path = if opts.create_remote_backup
        && let Some(ref orig) = orig_meta
    {
        match create_remote_hidden_backup(
            sftp,
            &actual_path,
            orig.permissions,
            opts.max_remote_backups.max(1),
        )
        .await
        {
            Ok(bak) => Some(bak),
            Err(e) => {
                let _ = sftp.remove_file(&tmp_path).await;
                return Err(e);
            }
        }
    } else {
        None
    };

    // 9. Atomic replace: `rename` for brand-new files, `posix_rename` for overwriting existing files
    if orig_meta.is_none() {
        match sftp.rename(&tmp_path, &actual_path).await {
            Ok(()) => {}
            Err(e) if is_uncertain_transport_error(&e) => {
                return Err(FlipError::PolicyDenied {
                    code: "SFTP_REPLACE_OUTCOME_UNKNOWN".into(),
                    stage: "sftp_replace".into(),
                    message: format!(
                        "Connection interrupted during atomic rename of '{actual_path}' ({e}). Do NOT auto-retry; inspect remote file content first."
                    ),
                });
            }
            Err(e) => {
                let _ = sftp.remove_file(&tmp_path).await;
                if opts.expect_not_exists {
                    return Err(FlipError::PolicyDenied {
                        code: "CONFLICT_MODIFIED_BEFORE_REPLACE".into(),
                        stage: "sftp_conflict".into(),
                        message: format!(
                            "Remote file rename failed (target may have appeared concurrently): {e}"
                        ),
                    });
                }
                return Err(map_sftp_error("atomic rename", e));
            }
        }
    } else {
        match sftp.posix_rename(&tmp_path, &actual_path).await {
            Ok(true) => {}
            Ok(false) => {
                active.supports_posix_rename.store(false, Ordering::Release);
                let _ = sftp.remove_file(&tmp_path).await;
                let res = handle_non_atomic_policy(
                    active,
                    &source,
                    &actual_path,
                    true,
                    env,
                    opts,
                    default_data_dir,
                    remote_backup_path.clone(),
                    cancel_flag,
                    on_progress,
                    "SFTP_ATOMIC_REPLACE_UNSUPPORTED",
                    "Remote SFTP server does not support atomic posix-rename@openssh.com.",
                )
                .await;
                if res.is_err()
                    && let Some(ref bak) = remote_backup_path
                {
                    let _ = sftp.remove_file(bak).await;
                }
                return res;
            }
            Err(e) if is_op_unsupported_error(&e) => {
                active.supports_posix_rename.store(false, Ordering::Release);
                let _ = sftp.remove_file(&tmp_path).await;
                let res = handle_non_atomic_policy(
                    active,
                    &source,
                    &actual_path,
                    true,
                    env,
                    opts,
                    default_data_dir,
                    remote_backup_path.clone(),
                    cancel_flag,
                    on_progress,
                    "SFTP_ATOMIC_REPLACE_UNSUPPORTED",
                    &format!("Remote server rejected posix-rename as unsupported: {e}"),
                )
                .await;
                if res.is_err()
                    && let Some(ref bak) = remote_backup_path
                {
                    let _ = sftp.remove_file(bak).await;
                }
                return res;
            }
            Err(e) if is_uncertain_transport_error(&e) => {
                return Err(FlipError::PolicyDenied {
                    code: "SFTP_REPLACE_OUTCOME_UNKNOWN".into(),
                    stage: "sftp_replace".into(),
                    message: format!(
                        "Connection interrupted during atomic posix_rename of '{actual_path}' ({e}). Do NOT auto-retry; re-read remote file to verify outcome."
                    ),
                });
            }
            Err(e) => {
                let _ = sftp.remove_file(&tmp_path).await;
                if let Some(ref bak) = remote_backup_path {
                    let _ = sftp.remove_file(bak).await;
                }
                return Err(map_sftp_error("posix_rename", e));
            }
        }
    }

    // 10. Checkpoint 4: Post-replace SHA-256 verification (for files <= 4 MiB)
    if opts.verify_after_replace && bytes_written <= MAX_SAFE_INTEGRITY_BYTES as u64 {
        let (actual_sha, _) = match read_remote_sha256_bounded(
            sftp,
            &actual_path,
            MAX_SAFE_INTEGRITY_BYTES,
        )
        .await
        {
            Ok(pair) => pair,
            Err(FlipError::PolicyDenied { code, message, .. })
                if code == "FILE_TOO_LARGE_FOR_SAFE_OVERWRITE" =>
            {
                return Err(FlipError::PolicyDenied {
                    code: "SFTP_POST_WRITE_VERIFY_FAILED".into(),
                    stage: "sftp_verify".into(),
                    message: format!(
                        "Post-replace verification failed on '{actual_path}': remote file grew beyond integrity limit: {message}"
                    ),
                });
            }
            Err(FlipError::NotFound(msg)) => {
                return Err(FlipError::PolicyDenied {
                    code: "SFTP_POST_WRITE_VERIFY_FAILED".into(),
                    stage: "sftp_verify".into(),
                    message: format!(
                        "Post-replace verification failed on '{actual_path}': target disappeared after replace: {msg}"
                    ),
                });
            }
            Err(e) => return Err(e),
        };
        if actual_sha != written_sha256 {
            return Err(FlipError::PolicyDenied {
                code: "SFTP_POST_WRITE_VERIFY_FAILED".into(),
                stage: "sftp_verify".into(),
                message: format!("Post-replace SHA-256 verification mismatch on '{actual_path}'"),
            });
        }
    }

    let updated = sftp.metadata(&actual_path).await.ok();
    Ok(Ok(SftpSafeWriteOutcome {
        resolved_path: actual_path,
        bytes_written,
        new_mtime: updated.as_ref().and_then(|m| m.mtime.map(|t| t as u64)),
        new_size: updated
            .as_ref()
            .and_then(|m| m.size)
            .unwrap_or(bytes_written),
        new_sha256: Some(written_sha256),
        remote_backup_path,
        local_backup_path: None,
        used_non_atomic_fallback: false,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn handle_non_atomic_policy(
    active: &ActiveSftp,
    source: &SafeWriteSource<'_>,
    actual_path: &str,
    orig_exists: bool,
    env: SftpWriteEnv,
    opts: &SftpSafeWriteOptions,
    default_data_dir: Option<&Path>,
    remote_backup_path: Option<String>,
    cancel_flag: Option<&Arc<AtomicBool>>,
    on_progress: Option<&(dyn Fn(u64) + Send + Sync)>,
    reason_code: &str,
    reason_detail: &str,
) -> FlipResult<Result<SftpSafeWriteOutcome, u64>> {
    let eligible = can_use_non_atomic_fallback(opts.caller, env);
    if !eligible {
        return Err(FlipError::PolicyDenied {
            code: "SFTP_NON_ATOMIC_FORBIDDEN".into(),
            stage: "sftp_replace".into(),
            message: format!(
                "{reason_detail} Non-atomic overwrite is strictly forbidden for caller={:?}, environment={}.",
                opts.caller,
                env.as_str()
            ),
        });
    }
    if !opts.allow_non_atomic_fallback {
        return Err(FlipError::PolicyDenied {
            code: reason_code.into(),
            stage: "sftp_replace".into(),
            message: format!(
                "{reason_detail} Explicit user confirmation is required to perform a backed-up non-atomic overwrite on {} environment.",
                env.as_str()
            ),
        });
    }
    non_atomic_direct_overwrite(
        active,
        source,
        actual_path,
        orig_exists,
        opts,
        default_data_dir,
        remote_backup_path,
        cancel_flag,
        on_progress,
    )
    .await
}

fn join_remote_path(base: &str, name: &str) -> String {
    if base.is_empty() || base == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", base.trim_end_matches('/'))
    }
}

async fn ensure_remote_dir(sftp: &SftpSession, path: &str) -> FlipResult<()> {
    match sftp.metadata(path).await {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(FlipError::InvalidArgument(format!(
            "remote path exists and is not a directory: {path}"
        ))),
        Err(_) => match sftp.create_dir(path).await {
            Ok(()) => Ok(()),
            Err(e) => {
                // Race or already exists check
                if let Ok(meta) = sftp.metadata(path).await
                    && meta.is_dir()
                {
                    return Ok(());
                }
                Err(map_sftp_error("mkdir(recursive)", e))
            }
        },
    }
}

fn sftp_client_config() -> SftpClientConfig {
    SftpClientConfig {
        max_packet_len: 262_144,
        max_concurrent_reads: 16,
        max_concurrent_writes: 16,
        // 64 KiB packets double write efficiency over the 32 KiB default while keeping max
        // in-flight window bounded at <= 1 MiB to prevent HOL blocking on shared transports.
        max_write_packet_len: 65_536,
        request_timeout_secs: 30,
    }
}

async fn open_sftp_channel_on(handle: &client::Handle<FlipSshHandler>) -> FlipResult<SftpSession> {
    let ch = handle
        .channel_open_session()
        .await
        .map_err(|e| map_sftp_error("channel_open_session", e))?;
    ch.request_subsystem(true, "sftp")
        .await
        .map_err(|e| map_sftp_error("request_subsystem(sftp)", e))?;
    SftpSession::new_with_config(ch.into_stream(), sftp_client_config())
        .await
        .map_err(|e| map_sftp_error("init", e))
}

async fn open_raw_sftp_channel_on(
    handle: &client::Handle<FlipSshHandler>,
) -> FlipResult<RawSftpChannelMeta> {
    let ch = handle
        .channel_open_session()
        .await
        .map_err(|e| map_sftp_error("channel_open_session(raw)", e))?;
    ch.request_subsystem(true, "sftp")
        .await
        .map_err(|e| map_sftp_error("request_subsystem(raw_sftp)", e))?;
    let mut raw = RawSftpSession::new_with_config(ch.into_stream(), sftp_client_config());
    let version = raw
        .init()
        .await
        .map_err(|e| map_sftp_error("raw init", e))?;
    let has_fsync = version
        .extensions
        .get("fsync@openssh.com")
        .is_some_and(|v| v == "1");
    let mut read_chunk_len: u32 = DEFAULT_DOWNLOAD_CHUNK_LEN;
    let mut write_chunk_len: usize = 32 * 1024;
    if version
        .extensions
        .get("limits@openssh.com")
        .is_some_and(|v| v == "1")
        && let Ok(limits_ext) = raw.limits().await
    {
        let limits = russh_sftp::client::rawsession::Limits::from(limits_ext);
        raw.set_limits(limits);
        if let Some(rl) = limits.read_len {
            read_chunk_len = (rl as u32).clamp(MIN_DOWNLOAD_CHUNK_LEN, DEFAULT_DOWNLOAD_CHUNK_LEN);
        }
        if let Some(wl) = limits.write_len {
            write_chunk_len = (wl as usize).clamp(16 * 1024, 32 * 1024);
        }
    }
    Ok(RawSftpChannelMeta {
        raw: Arc::new(raw),
        has_fsync,
        read_chunk_len,
        write_chunk_len,
    })
}

/// Bounded 16-in-flight sliding-window streaming reader over `RawSftpSession::read`.
///
/// Caps in-flight reads to `16 × 64 KiB` (≤ 1 MiB) to saturate high-BDP links while preventing
/// head-of-line blocking on shared SSH transports. Automatically handles short reads (adapting
/// chunk size and discarding stale prefetched offsets so assembled bytes never contain gaps or
/// duplicates), premature EOF, and immediate cancellation cleanup.
pub(super) struct RawSftpSlidingReader {
    raw: Arc<RawSftpSession>,
    handle: russh_sftp::protocol::SftpHandle,
    chunk_size: u32,
    max_in_flight: usize,
    next_issue_off: u64,
    expected_end: Option<u64>,
    probe_past_expected_end: bool,
    eof: bool,
    closed: bool,
    inflight: VecDeque<(
        u64,
        u32,
        tokio::task::JoinHandle<Result<russh_sftp::protocol::Data, SftpClientError>>,
    )>,
}

impl RawSftpSlidingReader {
    pub(super) async fn open(
        raw: Arc<RawSftpSession>,
        remote_path: &str,
        start_offset: u64,
        expected_end: Option<u64>,
        read_chunk_len: u32,
        probe_past_expected_end: bool,
    ) -> FlipResult<Self> {
        let opened = raw
            .open(remote_path, OpenFlags::READ, FileAttributes::empty())
            .await
            .map_err(|e| map_sftp_error("sliding download open", e))?;
        Ok(Self {
            raw,
            handle: opened.handle,
            chunk_size: read_chunk_len.clamp(MIN_DOWNLOAD_CHUNK_LEN, DEFAULT_DOWNLOAD_CHUNK_LEN),
            max_in_flight: MAX_DOWNLOAD_PIPELINE_IN_FLIGHT,
            next_issue_off: start_offset,
            expected_end,
            probe_past_expected_end,
            eof: false,
            closed: false,
            inflight: VecDeque::with_capacity(MAX_DOWNLOAD_PIPELINE_IN_FLIGHT),
        })
    }

    fn abort_inflight(&mut self) {
        for (_, _, task) in self.inflight.drain(..) {
            task.abort();
        }
    }

    fn spawn_read(&mut self, req_len: u32) {
        let req_off = self.next_issue_off;
        let raw_c = Arc::clone(&self.raw);
        let h_owned = self.handle.clone();
        let task = tokio::spawn(async move { raw_c.read(h_owned, req_off, req_len).await });
        self.inflight.push_back((req_off, req_len, task));
        self.next_issue_off += req_len as u64;
    }

    pub(super) async fn next_chunk(&mut self) -> FlipResult<Option<Vec<u8>>> {
        if self.eof {
            return Ok(None);
        }

        while self.inflight.len() < self.max_in_flight {
            if let Some(end) = self.expected_end {
                if self.next_issue_off < end {
                    let rem = (end - self.next_issue_off).min(self.chunk_size as u64) as u32;
                    if rem == 0 {
                        break;
                    }
                    self.spawn_read(rem);
                } else {
                    break;
                }
            } else {
                self.spawn_read(self.chunk_size);
            }
        }

        if self.inflight.is_empty() {
            if self.probe_past_expected_end && self.expected_end.is_some() {
                // File may have grown slightly since initial stat; probe sequentially until EOF.
                self.spawn_read(self.chunk_size);
            } else {
                self.eof = true;
                return Ok(None);
            }
        }

        let Some((req_off, req_len, task)) = self.inflight.pop_front() else {
            self.eof = true;
            return Ok(None);
        };

        match task.await {
            Ok(Ok(pkt)) => {
                if pkt.data.is_empty() {
                    self.abort_inflight();
                    self.eof = true;
                    return Ok(None);
                }
                let got = pkt.data.len();
                let completed_off = req_off + got as u64;
                if got < req_len as usize {
                    // Server returned a short read (either smaller max_read_len or near EOF).
                    // Discard prefetched offsets beyond `completed_off` so we never leave gaps,
                    // adapt chunk size, and resume from `completed_off`.
                    self.abort_inflight();
                    self.chunk_size = (got as u32).clamp(MIN_DOWNLOAD_CHUNK_LEN, self.chunk_size);
                    self.next_issue_off = completed_off;
                }
                Ok(Some(pkt.data))
            }
            Ok(Err(SftpClientError::Status(s))) if s.status_code == StatusCode::Eof => {
                self.abort_inflight();
                self.eof = true;
                Ok(None)
            }
            Ok(Err(e)) => {
                self.abort_inflight();
                Err(map_sftp_error("sliding download read", e))
            }
            Err(e) => {
                self.abort_inflight();
                Err(FlipError::SshProtocol {
                    stage: "sftp_download".into(),
                    message: format!("sliding download read task failed: {e}"),
                })
            }
        }
    }

    pub(super) async fn close(mut self) {
        self.abort_inflight();
        if !self.closed {
            self.closed = true;
            let _ = self.raw.close(self.handle.clone()).await;
        }
    }
}

impl Drop for RawSftpSlidingReader {
    fn drop(&mut self) {
        self.abort_inflight();
        if !self.closed {
            self.closed = true;
            let raw = Arc::clone(&self.raw);
            let handle = self.handle.clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = raw.close(handle).await;
                });
            }
        }
    }
}

async fn open_dedicated_ssh(
    store: &Arc<Store>,
    target: crate::ssh::client::ResolvedConnectTarget,
    request_prompt: PromptRequester,
) -> FlipResult<(
    Arc<client::Handle<FlipSshHandler>>,
    Option<Arc<JumpChainGuard>>,
)> {
    let ctx = Arc::new(SshConnectContext {
        session_id: format!("sftp-{}", new_uuid_v7()),
        store: Arc::clone(store),
        request_prompt,
        emit_log: Arc::new(|_entry: ConnectionLogEntry| {}),
        emit_stage: Arc::new(|_| {}),
        cancel: Arc::new(Notify::new()),
    });
    let auth = open_ssh_authenticated_handle(ctx, target).await?;
    Ok((Arc::new(auth.handle), auth.chain_guard))
}
