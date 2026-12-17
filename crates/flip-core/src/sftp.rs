use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use russh::client;
use russh_sftp::client::SftpSession;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, broadcast};

use crate::error::{FlipError, FlipResult};
use crate::paths::{set_mode_0600, set_mode_0700};
use crate::ssh::client::{
    FlipSshHandler, JumpChainGuard, PromptRequester, SshConnectContext,
    open_ssh_authenticated_handle, resolve_connect_target,
};
use crate::ssh::types::{ConnectionLogEntry, SshConnectRequest};
use crate::store::{Store, new_uuid_v7};

const STREAM_CHUNK_BYTES: usize = 256 * 1024;
const MAX_RECURSIVE_DEPTH: usize = 64;
pub const DEFAULT_EDITOR_MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpSessionInfo {
    pub sftp_id: String,
    pub host_id: Option<String>,
    pub label: String,
    pub cwd: String,
    pub used_independent_fallback: bool,
    pub fallback_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub permissions: u32,
    pub modified_ts: Option<u64>,
    pub link_target: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferStatus {
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpTransferProgress {
    pub transfer_id: String,
    pub sftp_id: String,
    pub direction: TransferDirection,
    pub local_path: String,
    pub remote_path: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub status: TransferStatus,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteEditHandle {
    pub edit_id: String,
    pub sftp_id: String,
    pub remote_path: String,
    pub local_temp_path: String,
    pub original_mtime: Option<u64>,
    pub original_size: u64,
    #[serde(default)]
    pub auto_sync: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum SaveRemoteEditResult {
    Saved,
    Conflict {
        remote_mtime: Option<u64>,
        remote_size: u64,
        original_mtime: Option<u64>,
        original_size: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpBatchTransferResult {
    pub files_transferred: usize,
    pub dirs_created: usize,
    pub total_bytes: u64,
    pub skipped: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteTextFile {
    pub sftp_id: String,
    pub remote_path: String,
    pub content: String,
    pub original_mtime: Option<u64>,
    pub original_size: u64,
    pub permissions: u32,
    pub size_bytes: usize,
    pub lossy_utf8: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum WriteRemoteTextResult {
    Saved {
        new_mtime: Option<u64>,
        new_size: u64,
    },
    Conflict {
        remote_mtime: Option<u64>,
        remote_size: u64,
        original_mtime: Option<u64>,
        original_size: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpEditSyncEvent {
    pub edit_id: String,
    pub sftp_id: String,
    pub remote_path: String,
    pub status: String, // "synced" | "conflict" | "error"
    pub message: String,
    pub remote_size: Option<u64>,
    pub original_size: Option<u64>,
}

struct ActiveSftp {
    info: SftpSessionInfo,
    sftp: Arc<SftpSession>,
    /// Keep dedicated SSH transport & any jump-host chain alive for the lifetime of this SFTP session.
    _dedicated_handle: Option<Arc<client::Handle<FlipSshHandler>>>,
    _chain_guard: Option<Arc<JumpChainGuard>>,
}

/// Sanitize a remote filename before joining onto a local directory, blocking `..`, `/`, `\`,
/// and NUL traversal attacks (§6.7 / §7.6).
pub fn sanitize_local_filename(name: &str) -> FlipResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(FlipError::InvalidArgument(format!(
            "unsafe filename rejected: {name:?}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Map SFTP error strings / status codes (1–21) to readable structured `FlipError` (§6.7).
pub fn map_sftp_error(op: &str, err: impl std::fmt::Display) -> FlipError {
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    let friendly = if lower.contains("no such file") || lower.contains("code: 2") {
        format!("SFTP {op}: remote file or directory not found ({raw})")
    } else if lower.contains("permission denied") || lower.contains("code: 3") {
        format!("SFTP {op}: permission denied on remote host ({raw})")
    } else if lower.contains("subsystem") || lower.contains("channel_open_failed") {
        format!("SFTP {op}: SFTP subsystem unavailable on remote server ({raw})")
    } else if lower.contains("no space") || lower.contains("code: 15") {
        format!("SFTP {op}: no space left on remote filesystem ({raw})")
    } else if lower.contains("write protect") || lower.contains("code: 12") {
        format!("SFTP {op}: remote filesystem is read-only ({raw})")
    } else {
        format!("SFTP {op} failed: {raw}")
    };
    FlipError::SshProtocol {
        stage: "sftp".into(),
        message: friendly,
    }
}

pub struct SftpManager {
    sessions: Mutex<HashMap<String, Arc<ActiveSftp>>>,
    cancellations: Mutex<HashMap<String, Arc<AtomicBool>>>,
    edits: Mutex<HashMap<String, RemoteEditHandle>>,
    edit_watchers: Mutex<HashMap<String, Arc<AtomicBool>>>,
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
            progress_tx,
            edit_sync_tx,
        }
    }

    pub fn subscribe_progress(&self) -> broadcast::Receiver<SftpTransferProgress> {
        self.progress_tx.subscribe()
    }

    pub fn subscribe_edit_sync(&self) -> broadcast::Receiver<SftpEditSyncEvent> {
        self.edit_sync_tx.subscribe()
    }

    pub fn list_sessions(&self) -> Vec<SftpSessionInfo> {
        self.sessions
            .lock()
            .unwrap()
            .values()
            .map(|s| s.info.clone())
            .collect()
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
        let target = resolve_connect_target(&store, &req)?;
        let mut used_fallback = false;
        let mut fallback_reason: Option<String> = None;
        let mut dedicated_handle: Option<Arc<client::Handle<FlipSshHandler>>> = None;
        let mut chain_guard: Option<Arc<JumpChainGuard>> = None;

        let sftp_session = if let Some(existing) = reuse_handle {
            match open_sftp_channel_on(&existing).await {
                Ok(s) => s,
                Err(reuse_err) => {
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
        } else {
            let (fresh, cg) = open_dedicated_ssh(&store, target.clone(), request_prompt).await?;
            let s = open_sftp_channel_on(&fresh).await?;
            dedicated_handle = Some(fresh);
            chain_guard = cg;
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
            cwd,
            used_independent_fallback: used_fallback,
            fallback_reason,
        };

        self.sessions.lock().unwrap().insert(
            sftp_id,
            Arc::new(ActiveSftp {
                info: info.clone(),
                sftp: Arc::new(sftp_session),
                _dedicated_handle: dedicated_handle,
                _chain_guard: chain_guard,
            }),
        );
        Ok(info)
    }

    pub fn close_sftp_session(&self, sftp_id: &str) -> FlipResult<()> {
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

    pub fn close_all(&self) {
        self.sessions.lock().unwrap().clear();
        for (_, flag) in self.edit_watchers.lock().unwrap().drain() {
            flag.store(true, Ordering::Release);
        }
        let all_edits: Vec<RemoteEditHandle> =
            self.edits.lock().unwrap().drain().map(|(_, v)| v).collect();
        for h in all_edits {
            let _ = fs::remove_file(&h.local_temp_path);
        }
    }

    pub async fn canonicalize(&self, sftp_id: &str, path: &str) -> FlipResult<String> {
        let sftp = self.get_sftp(sftp_id)?;
        sftp.canonicalize(path)
            .await
            .map_err(|e| map_sftp_error("canonicalize", e))
    }

    pub async fn list_remote_dir(&self, sftp_id: &str, path: &str) -> FlipResult<(String, Vec<SftpEntry>)> {
        let sftp = self.get_sftp(sftp_id)?;
        let resolved = sftp
            .canonicalize(path)
            .await
            .unwrap_or_else(|_| path.to_string());
        let dir = sftp
            .read_dir(&resolved)
            .await
            .map_err(|e| map_sftp_error("read_dir", e))?;

        let mut entries = Vec::new();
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
            let link_target = if is_symlink {
                sftp.read_link(&full_path).await.ok()
            } else {
                None
            };
            entries.push(SftpEntry {
                name,
                path: full_path,
                is_dir,
                is_symlink,
                size: meta.size.unwrap_or(0),
                permissions: meta.permissions.unwrap_or(0),
                modified_ts: meta.mtime.map(|m| m as u64),
                link_target,
            });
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
        let sftp = self.get_sftp(sftp_id)?;
        sftp.create_dir(path)
            .await
            .map_err(|e| map_sftp_error("mkdir", e))
    }

    pub async fn rename(&self, sftp_id: &str, old_path: &str, new_path: &str) -> FlipResult<()> {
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
                    sftp.remove_file(&child_path)
                        .await
                        .map_err(|e| map_sftp_error("remove_file(recursive)", e))?;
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

    /// Stream upload a local file to remote path in 256 KiB chunks with live progress & cancel support.
    pub async fn upload_file(
        &self,
        sftp_id: &str,
        local_path: &str,
        remote_path: &str,
    ) -> FlipResult<SftpTransferProgress> {
        let sftp = self.get_sftp(sftp_id)?;
        let meta = tokio::fs::metadata(local_path).await?;
        let total_bytes = meta.len();
        let transfer_id = new_uuid_v7();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.cancellations
            .lock()
            .unwrap()
            .insert(transfer_id.clone(), Arc::clone(&cancel_flag));

        let emit = |bytes: u64, status: TransferStatus, error: Option<String>| {
            let p = SftpTransferProgress {
                transfer_id: transfer_id.clone(),
                sftp_id: sftp_id.to_string(),
                direction: TransferDirection::Upload,
                local_path: local_path.to_string(),
                remote_path: remote_path.to_string(),
                bytes_transferred: bytes,
                total_bytes,
                status,
                error,
            };
            let _ = self.progress_tx.send(p.clone());
            p
        };

        emit(0, TransferStatus::Running, None);

        let result: FlipResult<SftpTransferProgress> = async {
            let mut local_f = tokio::fs::File::open(local_path).await?;
            let mut remote_f = sftp
                .create(remote_path)
                .await
                .map_err(|e| map_sftp_error("upload create", e))?;
            let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
            let mut sent = 0u64;
            let mut last_emit = Instant::now();

            loop {
                if cancel_flag.load(Ordering::Acquire) {
                    let _ = remote_f.close().await;
                    let p = emit(sent, TransferStatus::Cancelled, Some("cancelled".into()));
                    return Ok(p);
                }
                let n = local_f.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                remote_f
                    .write_all(&buf[..n])
                    .await
                    .map_err(|e| map_sftp_error("upload write", e))?;
                sent += n as u64;
                if last_emit.elapsed() >= Duration::from_millis(50) {
                    emit(sent, TransferStatus::Running, None);
                    last_emit = Instant::now();
                }
            }
            let _ = remote_f.sync_all().await;
            remote_f
                .close()
                .await
                .map_err(|e| map_sftp_error("upload close", e))?;
            Ok(emit(sent, TransferStatus::Completed, None))
        }
        .await;

        self.cancellations.lock().unwrap().remove(&transfer_id);
        if let Err(ref e) = result {
            emit(0, TransferStatus::Failed, Some(e.to_string()));
        }
        result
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
        let base_name = remote_path
            .rsplit('/')
            .next()
            .ok_or_else(|| FlipError::InvalidArgument("invalid remote file path".into()))?;
        let safe_name = sanitize_local_filename(base_name)?;
        let dest_path = Path::new(local_dir).join(&safe_name);
        self.download_file_exact(sftp_id, remote_path, &dest_path)
            .await
    }

    pub async fn download_file_exact(
        &self,
        sftp_id: &str,
        remote_path: &str,
        dest_path: &Path,
    ) -> FlipResult<SftpTransferProgress> {
        let sftp = self.get_sftp(sftp_id)?;
        let meta = sftp
            .metadata(remote_path)
            .await
            .map_err(|e| map_sftp_error("download metadata", e))?;
        let total_bytes = meta.size.unwrap_or(0);
        let transfer_id = new_uuid_v7();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.cancellations
            .lock()
            .unwrap()
            .insert(transfer_id.clone(), Arc::clone(&cancel_flag));

        let local_path_str = dest_path.display().to_string();
        let emit = |bytes: u64, status: TransferStatus, error: Option<String>| {
            let p = SftpTransferProgress {
                transfer_id: transfer_id.clone(),
                sftp_id: sftp_id.to_string(),
                direction: TransferDirection::Download,
                local_path: local_path_str.clone(),
                remote_path: remote_path.to_string(),
                bytes_transferred: bytes,
                total_bytes,
                status,
                error,
            };
            let _ = self.progress_tx.send(p.clone());
            p
        };

        emit(0, TransferStatus::Running, None);

        let result: FlipResult<SftpTransferProgress> = async {
            // §7.6: refuse overwriting a pre-existing local symlink
            if let Ok(existing_meta) = tokio::fs::symlink_metadata(dest_path).await
                && existing_meta.file_type().is_symlink()
            {
                return Err(FlipError::InvalidArgument(format!(
                    "refusing to write download through symlink: {}",
                    dest_path.display()
                )));
            }
            let mut remote_f = sftp
                .open(remote_path)
                .await
                .map_err(|e| map_sftp_error("download open", e))?;
            let mut local_f = tokio::fs::File::create(dest_path).await?;
            let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
            let mut received = 0u64;
            let mut last_emit = Instant::now();

            loop {
                if cancel_flag.load(Ordering::Acquire) {
                    drop(local_f);
                    let _ = tokio::fs::remove_file(dest_path).await;
                    let p = emit(received, TransferStatus::Cancelled, Some("cancelled".into()));
                    return Ok(p);
                }
                let n = remote_f
                    .read(&mut buf)
                    .await
                    .map_err(|e| map_sftp_error("download read", e))?;
                if n == 0 {
                    break;
                }
                local_f.write_all(&buf[..n]).await?;
                received += n as u64;
                if last_emit.elapsed() >= Duration::from_millis(50) {
                    emit(received, TransferStatus::Running, None);
                    last_emit = Instant::now();
                }
            }
            local_f.flush().await?;
            Ok(emit(received, TransferStatus::Completed, None))
        }
        .await;

        self.cancellations.lock().unwrap().remove(&transfer_id);
        if let Err(ref e) = result {
            emit(0, TransferStatus::Failed, Some(e.to_string()));
        }
        result
    }

    /// MVP external-editor workflow (§6.7): download to 0600 temp file under `<data_dir>/tmp-edit/`,
    /// record remote mtime+size, optionally spawn external editor, and detect remote conflicts on save!
    pub async fn prepare_remote_edit(
        &self,
        data_dir: &Path,
        sftp_id: &str,
        remote_path: &str,
        editor_command: Option<&str>,
    ) -> FlipResult<RemoteEditHandle> {
        let sftp = self.get_sftp(sftp_id)?;
        let meta = sftp
            .metadata(remote_path)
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
        self.download_file_exact(sftp_id, remote_path, &temp_path)
            .await?;
        set_mode_0600(&temp_path)?;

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
            local_temp_path: temp_path.display().to_string(),
            original_mtime: meta.mtime.map(|m| m as u64),
            original_size: meta.size.unwrap_or(0),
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
            let initial_hash = tokio::fs::read(&temp_path)
                .await
                .ok()
                .map(|b| Sha256::digest(&b).to_vec());
            let mut last_hash = initial_hash;
            let mut last_sig = tokio::fs::metadata(&temp_path).await.ok().map(|m| {
                (
                    m.len(),
                    m.modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos()),
                )
            });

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
                last_sig = sig;
                let Ok(bytes) = tokio::fs::read(&temp_path).await else {
                    continue;
                };
                let hash = Some(Sha256::digest(&bytes).to_vec());
                if hash == last_hash {
                    continue;
                }
                // Wait briefly to let editors finish atomic write/rename bursts
                tokio::time::sleep(Duration::from_millis(120)).await;
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let final_bytes = tokio::fs::read(&temp_path).await.unwrap_or(bytes);
                let final_hash = Some(Sha256::digest(&final_bytes).to_vec());
                if final_hash == last_hash {
                    continue;
                }

                let cur_handle = match mgr.edits.lock().unwrap().get(&edit_id).cloned() {
                    Some(h) => h,
                    None => break,
                };
                match mgr.save_remote_edit(&edit_id, false).await {
                    Ok(SaveRemoteEditResult::Saved) => {
                        last_hash = final_hash;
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
                        last_hash = final_hash;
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
                        let fatal = matches!(
                            e,
                            FlipError::SessionNotFound(_) | FlipError::NotFound(_)
                        );
                        last_hash = final_hash;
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
            let entry = edits
                .get_mut(edit_id)
                .ok_or_else(|| FlipError::NotFound(format!("remote edit session not found: {edit_id}")))?;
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
        let sftp = self.get_sftp(sftp_id)?;
        let root_local = PathBuf::from(local_path);
        let root_meta = tokio::fs::symlink_metadata(&root_local).await?;
        if root_meta.file_type().is_symlink() {
            return Err(FlipError::InvalidArgument(format!(
                "refusing to upload symlink directly: {local_path}"
            )));
        }
        let base_name = root_local
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| FlipError::InvalidArgument(format!("invalid local path: {local_path}")))?;
        let safe_base = sanitize_local_filename(base_name)?;

        if !root_meta.is_dir() {
            let remote_dest = join_remote_path(remote_dir, &safe_base);
            let p = self.upload_file(sftp_id, local_path, &remote_dest).await?;
            return Ok(SftpBatchTransferResult {
                files_transferred: usize::from(p.status == TransferStatus::Completed),
                dirs_created: 0,
                total_bytes: p.bytes_transferred,
                skipped: usize::from(p.status != TransferStatus::Completed),
            });
        }

        let target_root = join_remote_path(remote_dir, &safe_base);
        ensure_remote_dir(&sftp, &target_root).await?;
        let mut summary = SftpBatchTransferResult {
            files_transferred: 0,
            dirs_created: 1,
            total_bytes: 0,
            skipped: 0,
        };

        let mut queue: VecDeque<(PathBuf, String, usize)> = VecDeque::new();
        queue.push_back((root_local, target_root, 0));

        while let Some((cur_local, cur_remote, depth)) = queue.pop_front() {
            if depth > MAX_RECURSIVE_DEPTH {
                return Err(FlipError::InvalidArgument(
                    "local directory nesting exceeded safety depth limit".into(),
                ));
            }
            let mut rd = tokio::fs::read_dir(&cur_local).await?;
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
                    ensure_remote_dir(&sftp, &child_remote).await?;
                    summary.dirs_created += 1;
                    queue.push_back((child_local, child_remote, depth + 1));
                } else if ft.is_file() {
                    let p = self
                        .upload_file(sftp_id, &child_local.display().to_string(), &child_remote)
                        .await?;
                    if p.status == TransferStatus::Cancelled {
                        return Ok(summary);
                    }
                    summary.files_transferred += 1;
                    summary.total_bytes += p.bytes_transferred;
                } else {
                    summary.skipped += 1;
                }
            }
        }
        Ok(summary)
    }

    /// Download a remote file OR recursively download an entire remote directory into `local_dir`.
    pub async fn download_path_to_dir(
        &self,
        sftp_id: &str,
        remote_path: &str,
        local_dir: &str,
    ) -> FlipResult<SftpBatchTransferResult> {
        let sftp = self.get_sftp(sftp_id)?;
        let meta = sftp
            .symlink_metadata(remote_path)
            .await
            .map_err(|e| map_sftp_error("download metadata", e))?;
        if meta.is_symlink() {
            return Err(FlipError::InvalidArgument(format!(
                "refusing to download remote symlink directly: {remote_path}"
            )));
        }
        let base_name = remote_path
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .ok_or_else(|| FlipError::InvalidArgument("invalid remote path".into()))?;
        let safe_base = sanitize_local_filename(base_name)?;

        if !meta.is_dir() {
            let p = self
                .download_file_to_dir(sftp_id, remote_path, local_dir)
                .await?;
            return Ok(SftpBatchTransferResult {
                files_transferred: usize::from(p.status == TransferStatus::Completed),
                dirs_created: 0,
                total_bytes: p.bytes_transferred,
                skipped: usize::from(p.status != TransferStatus::Completed),
            });
        }

        let target_local_root = Path::new(local_dir).join(&safe_base);
        if let Ok(existing) = tokio::fs::symlink_metadata(&target_local_root).await
            && existing.file_type().is_symlink()
        {
            return Err(FlipError::InvalidArgument(format!(
                "refusing to write download directory through symlink: {}",
                target_local_root.display()
            )));
        }
        tokio::fs::create_dir_all(&target_local_root).await?;

        let mut summary = SftpBatchTransferResult {
            files_transferred: 0,
            dirs_created: 1,
            total_bytes: 0,
            skipped: 0,
        };

        let mut queue: VecDeque<(String, PathBuf, usize)> = VecDeque::new();
        queue.push_back((remote_path.to_string(), target_local_root, 0));

        while let Some((cur_remote, cur_local, depth)) = queue.pop_front() {
            if depth > MAX_RECURSIVE_DEPTH {
                return Err(FlipError::InvalidArgument(
                    "remote directory nesting exceeded safety depth limit".into(),
                ));
            }
            let listing = sftp
                .read_dir(&cur_remote)
                .await
                .map_err(|e| map_sftp_error("read_dir(download)", e))?;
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
                    tokio::fs::create_dir_all(&child_local).await?;
                    summary.dirs_created += 1;
                    queue.push_back((child_remote, child_local, depth + 1));
                } else {
                    let p = self
                        .download_file_exact(sftp_id, &child_remote, &child_local)
                        .await?;
                    if p.status == TransferStatus::Cancelled {
                        return Ok(summary);
                    }
                    summary.files_transferred += 1;
                    summary.total_bytes += p.bytes_transferred;
                }
            }
        }
        Ok(summary)
    }

    /// Read a remote UTF-8 text file directly into memory for Flip's built-in lightweight editor.
    /// Rejects files larger than `max_bytes` or containing NUL bytes (binary).
    pub async fn read_remote_text_file(
        &self,
        sftp_id: &str,
        remote_path: &str,
        max_bytes: usize,
    ) -> FlipResult<RemoteTextFile> {
        let sftp = self.get_sftp(sftp_id)?;
        let meta = sftp
            .metadata(remote_path)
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
            .read_remote_bytes_bounded(sftp_id, remote_path, max_bytes)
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
        let (content, lossy_utf8) = match String::from_utf8(bytes.clone()) {
            Ok(s) => (s, false),
            Err(_) => (String::from_utf8_lossy(&bytes).into_owned(), true),
        };
        Ok(RemoteTextFile {
            sftp_id: sftp_id.to_string(),
            remote_path: remote_path.to_string(),
            size_bytes: bytes.len(),
            content,
            original_mtime: meta.mtime.map(|m| m as u64),
            original_size: size,
            permissions: meta.permissions.unwrap_or(0o644),
            lossy_utf8,
        })
    }

    /// Write text content directly back to a remote file with optional optimistic mtime+size conflict check.
    pub async fn write_remote_text_file(
        &self,
        sftp_id: &str,
        remote_path: &str,
        content: &str,
        expected_mtime: Option<u64>,
        expected_size: Option<u64>,
        force_overwrite: bool,
    ) -> FlipResult<WriteRemoteTextResult> {
        let sftp = self.get_sftp(sftp_id)?;
        if !force_overwrite
            && (expected_mtime.is_some() || expected_size.is_some())
            && let Ok(current) = sftp.metadata(remote_path).await
        {
            let cur_mtime = current.mtime.map(|m| m as u64);
            let cur_size = current.size.unwrap_or(0);
            let mtime_changed = expected_mtime.is_some() && cur_mtime != expected_mtime;
            let size_changed = expected_size.is_some_and(|exp| cur_size != exp);
            if mtime_changed || size_changed {
                return Ok(WriteRemoteTextResult::Conflict {
                    remote_mtime: cur_mtime,
                    remote_size: cur_size,
                    original_mtime: expected_mtime,
                    original_size: expected_size.unwrap_or(0),
                });
            }
        }

        let mut remote_f = sftp
            .create(remote_path)
            .await
            .map_err(|e| map_sftp_error("editor create", e))?;
        let raw = content.as_bytes();
        for chunk in raw.chunks(STREAM_CHUNK_BYTES) {
            remote_f
                .write_all(chunk)
                .await
                .map_err(|e| map_sftp_error("editor write", e))?;
        }
        let _ = remote_f.sync_all().await;
        remote_f
            .close()
            .await
            .map_err(|e| map_sftp_error("editor close", e))?;

        let updated = sftp.metadata(remote_path).await.ok();
        Ok(WriteRemoteTextResult::Saved {
            new_mtime: updated.as_ref().and_then(|m| m.mtime.map(|t| t as u64)),
            new_size: updated
                .as_ref()
                .and_then(|m| m.size)
                .unwrap_or(raw.len() as u64),
        })
    }

    pub async fn save_remote_edit(
        &self,
        edit_id: &str,
        force_overwrite: bool,
    ) -> FlipResult<SaveRemoteEditResult> {
        let handle = self
            .edits
            .lock()
            .unwrap()
            .get(edit_id)
            .cloned()
            .ok_or_else(|| FlipError::NotFound(format!("remote edit session not found: {edit_id}")))?;
        let sftp = self.get_sftp(&handle.sftp_id)?;

        if !force_overwrite {
            let current = sftp
                .metadata(&handle.remote_path)
                .await
                .map_err(|e| map_sftp_error("save conflict check", e))?;
            let cur_mtime = current.mtime.map(|m| m as u64);
            let cur_size = current.size.unwrap_or(0);
            if cur_mtime != handle.original_mtime || cur_size != handle.original_size {
                return Ok(SaveRemoteEditResult::Conflict {
                    remote_mtime: cur_mtime,
                    remote_size: cur_size,
                    original_mtime: handle.original_mtime,
                    original_size: handle.original_size,
                });
            }
        }

        self.upload_file(&handle.sftp_id, &handle.local_temp_path, &handle.remote_path)
            .await?;

        // Update tracked mtime/size so user can keep editing & saving iteratively
        if let Ok(updated) = sftp.metadata(&handle.remote_path).await
            && let Some(entry) = self.edits.lock().unwrap().get_mut(edit_id)
        {
            entry.original_mtime = updated.mtime.map(|m| m as u64);
            entry.original_size = updated.size.unwrap_or(0);
        }
        Ok(SaveRemoteEditResult::Saved)
    }

    pub fn discard_remote_edit(&self, edit_id: &str) {
        if let Some(flag) = self.edit_watchers.lock().unwrap().remove(edit_id) {
            flag.store(true, Ordering::Release);
        }
        if let Some(handle) = self.edits.lock().unwrap().remove(edit_id) {
            let _ = fs::remove_file(&handle.local_temp_path);
        }
    }

    fn get_sftp(&self, sftp_id: &str) -> FlipResult<Arc<SftpSession>> {
        self.sessions
            .lock()
            .unwrap()
            .get(sftp_id)
            .map(|a| Arc::clone(&a.sftp))
            .ok_or_else(|| FlipError::SessionNotFound(sftp_id.to_string()))
    }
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

async fn open_sftp_channel_on(handle: &client::Handle<FlipSshHandler>) -> FlipResult<SftpSession> {
    let ch = handle
        .channel_open_session()
        .await
        .map_err(|e| map_sftp_error("channel_open_session", e))?;
    ch.request_subsystem(true, "sftp")
        .await
        .map_err(|e| map_sftp_error("request_subsystem(sftp)", e))?;
    SftpSession::new(ch.into_stream())
        .await
        .map_err(|e| map_sftp_error("init", e))
}

async fn open_dedicated_ssh(
    store: &Arc<Store>,
    target: crate::ssh::client::ResolvedConnectTarget,
    request_prompt: PromptRequester,
) -> FlipResult<(Arc<client::Handle<FlipSshHandler>>, Option<Arc<JumpChainGuard>>)> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_local_filename_blocks_path_traversal() {
        assert_eq!(sanitize_local_filename("report.txt").unwrap(), "report.txt");
        assert!(sanitize_local_filename("..").is_err());
        assert!(sanitize_local_filename("../etc/passwd").is_err());
        assert!(sanitize_local_filename("/etc/passwd").is_err());
        assert!(sanitize_local_filename("a\\b").is_err());
        assert!(sanitize_local_filename("bad\0name").is_err());
    }
}
