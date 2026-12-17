use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use russh::client;
use russh_sftp::client::SftpSession;
use serde::{Deserialize, Serialize};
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "camelCase")]
pub enum SaveRemoteEditResult {
    Saved,
    Conflict {
        remote_mtime: Option<u64>,
        remote_size: u64,
        original_mtime: Option<u64>,
        original_size: u64,
    },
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
    progress_tx: broadcast::Sender<SftpTransferProgress>,
}

impl Default for SftpManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SftpManager {
    pub fn new() -> Self {
        let (progress_tx, _) = broadcast::channel(512);
        Self {
            sessions: Mutex::new(HashMap::new()),
            cancellations: Mutex::new(HashMap::new()),
            edits: Mutex::new(HashMap::new()),
            progress_tx,
        }
    }

    pub fn subscribe_progress(&self) -> broadcast::Receiver<SftpTransferProgress> {
        self.progress_tx.subscribe()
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
        // Clean up any temp edit files belonging to this SFTP session
        let stale_edits: Vec<String> = {
            let mut edits = self.edits.lock().unwrap();
            let ids: Vec<String> = edits
                .iter()
                .filter(|(_, h)| h.sftp_id == sftp_id)
                .map(|(k, _)| k.clone())
                .collect();
            let mut paths = Vec::new();
            for id in ids {
                if let Some(h) = edits.remove(&id) {
                    paths.push(h.local_temp_path);
                }
            }
            paths
        };
        for p in stale_edits {
            let _ = fs::remove_file(p);
        }
        Ok(())
    }

    pub fn close_all(&self) {
        self.sessions.lock().unwrap().clear();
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
        if is_dir {
            sftp.remove_dir(path)
                .await
                .map_err(|e| map_sftp_error("remove_dir", e))
        } else {
            sftp.remove_file(path)
                .await
                .map_err(|e| map_sftp_error("remove_file", e))
        }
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
        };
        self.edits.lock().unwrap().insert(edit_id, handle.clone());
        Ok(handle)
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
