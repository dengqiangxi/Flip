use std::collections::HashSet;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Instant;

use flip_core::crypto::VaultStatus;
use flip_core::error::{FlipError, FlipErrorPayload};
use flip_core::paths::{AdvisoryLock, FlipPaths};
use flip_core::pty::buffer::AttachSnapshotMeta;
use flip_core::pty::{LocalPtyOptions, detect_default_shell, list_available_shells};
use flip_core::session::{MAX_FRAME_BYTES, SessionInfo, SessionManager};
use flip_core::store::Store;
use flip_core::store::settings::{AppSettings, ThemeDefinition};
use serde::Serialize;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, State};

pub struct AppState {
    pub boot_time: Instant,
    pub baseline_webkit_pids: HashSet<u32>,
    pub paths: FlipPaths,
    pub _lock: Option<AdvisoryLock>,
    pub store: Arc<Store>,
    pub sessions: Arc<SessionManager>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapState {
    pub version: &'static str,
    pub data_dir: String,
    pub settings: AppSettings,
    pub themes: Vec<ThemeDefinition>,
    pub vault: VaultStatus,
    pub workspace_layout: Option<String>,
    pub default_shell: String,
    pub available_shells: Vec<String>,
    pub smoke_mode: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachSessionResponse {
    pub info: SessionInfo,
    pub snapshot: AttachSnapshotMeta,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeMetrics {
    pub uptime_ms: f64,
    pub rust_rss_mib: f64,
    pub webkit_rss_mib: f64,
    pub webkit_procs: usize,
    pub total_rss_mib: f64,
}

fn map_err(e: FlipError) -> FlipErrorPayload {
    e.to_payload()
}

pub fn list_webkit_pids_and_rss() -> Vec<(u32, f64)> {
    let out = Command::new("ps")
        .args(["-axo", "pid=,rss=,comm="])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default();
    let mut res = Vec::new();
    for line in out.lines() {
        if line.contains("com.apple.WebKit.") {
            let mut parts = line.split_whitespace();
            if let (Some(pid_s), Some(rss_s)) = (parts.next(), parts.next())
                && let (Ok(pid), Ok(rss_kb)) = (pid_s.parse::<u32>(), rss_s.parse::<f64>())
            {
                res.push((pid, rss_kb / 1024.0));
            }
        }
    }
    res
}

fn self_rss_mib() -> f64 {
    let pid = std::process::id().to_string();
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default();
    out.trim().parse::<f64>().unwrap_or(0.0) / 1024.0
}

#[tauri::command]
pub fn get_bootstrap_state(state: State<'_, AppState>) -> Result<BootstrapState, FlipErrorPayload> {
    tracing::info!("ipc: get_bootstrap_state");
    let settings = state.store.get_settings().map_err(map_err)?;
    let themes = state.store.list_themes().map_err(map_err)?;
    let vault = state.store.vault_status();
    let workspace_layout = state.store.load_active_workspace().map_err(map_err)?;
    let smoke_mode = std::env::var("FLIP_M1_SMOKE").ok().as_deref() == Some("1");
    Ok(BootstrapState {
        version: env!("CARGO_PKG_VERSION"),
        data_dir: state.paths.data_dir.display().to_string(),
        settings,
        themes,
        vault,
        workspace_layout,
        default_shell: detect_default_shell(),
        available_shells: list_available_shells(),
        smoke_mode,
    })
}

#[tauri::command]
pub fn save_settings(
    settings: AppSettings,
    state: State<'_, AppState>,
) -> Result<AppSettings, FlipErrorPayload> {
    let mut normalized = settings;
    normalized.terminal.font_size = normalized.terminal.font_size.clamp(9, 32);
    normalized.terminal.line_height = normalized.terminal.line_height.clamp(1.0, 2.2);
    normalized.terminal.scrollback = normalized.terminal.scrollback.clamp(500, 100_000);
    normalized.terminal.paste_confirm_bytes =
        normalized.terminal.paste_confirm_bytes.clamp(256, 1_048_576);
    state.store.save_settings(&normalized).map_err(map_err)?;
    Ok(normalized)
}

#[tauri::command]
pub fn save_workspace(
    layout_json: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .store
        .save_active_workspace(&layout_json)
        .map_err(map_err)
}

#[tauri::command]
pub async fn unlock_vault_passphrase(
    passphrase: String,
    state: State<'_, AppState>,
) -> Result<VaultStatus, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    tauri::async_runtime::spawn_blocking(move || store.unlock_or_init_passphrase(&passphrase))
        .await
        .map_err(|e| FlipError::Crypto(format!("task join error: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub async fn rotate_vault_kek(state: State<'_, AppState>) -> Result<VaultStatus, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    tauri::async_runtime::spawn_blocking(move || store.rotate_keychain_kek())
        .await
        .map_err(|e| FlipError::Keychain(format!("task join error: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub async fn create_local_session(
    shell: Option<String>,
    cwd: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
    state: State<'_, AppState>,
) -> Result<SessionInfo, FlipErrorPayload> {
    let effective_shell = match shell.filter(|s| !s.trim().is_empty()) {
        Some(s) => Some(s),
        None => state
            .store
            .get_settings()
            .ok()
            .and_then(|s| s.terminal.custom_shell)
            .filter(|s| !s.trim().is_empty()),
    };
    let opts = LocalPtyOptions {
        shell: effective_shell,
        cwd,
        cols: cols.unwrap_or(120),
        rows: rows.unwrap_or(34),
        env: Vec::new(),
        bash_rcfile: None,
    };
    let info = state.sessions.create_local_session(opts).map_err(map_err)?;
    tracing::info!(session_id = %info.session_id, shell = %info.shell, "ipc: create_local_session");
    Ok(info)
}

#[tauri::command]
pub async fn session_attach(
    session_id: String,
    on_output: Channel<InvokeResponseBody>,
    state: State<'_, AppState>,
) -> Result<AttachSessionResponse, FlipErrorPayload> {
    let handle = state.sessions.attach_session(&session_id).map_err(map_err)?;
    let info = handle.info;
    let snapshot_meta = handle.snapshot.meta;
    let snapshot_bytes = handle.snapshot.bytes;
    let mut rx = handle.receiver;

    // Deliver ring snapshot synchronously BEFORE starting delta forwarder (zero gap/duplicate).
    if !snapshot_bytes.is_empty() {
        let mut offset = 0;
        while offset < snapshot_bytes.len() {
            let end = (offset + MAX_FRAME_BYTES).min(snapshot_bytes.len());
            if on_output
                .send(InvokeResponseBody::Raw(snapshot_bytes[offset..end].to_vec()))
                .is_err()
            {
                let _ = state.sessions.detach_session(&session_id);
                return Ok(AttachSessionResponse {
                    info,
                    snapshot: snapshot_meta,
                });
            }
            offset = end;
        }
    }

    let sessions = Arc::clone(&state.sessions);
    let sid = session_id.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if on_output.send(InvokeResponseBody::Raw(chunk.bytes)).is_err() {
                let _ = sessions.detach_session(&sid);
                break;
            }
        }
    });

    Ok(AttachSessionResponse {
        info,
        snapshot: snapshot_meta,
    })
}

#[tauri::command]
pub fn session_detach(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state.sessions.detach_session(&session_id).map_err(map_err)
}

#[tauri::command]
pub fn ack_terminal_output(
    session_id: String,
    bytes: usize,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .sessions
        .ack_output(&session_id, bytes)
        .map_err(map_err)
}

#[tauri::command]
pub fn send_terminal_input(
    session_id: String,
    data: Vec<u8>,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state.sessions.send_input(&session_id, data).map_err(map_err)
}

#[tauri::command]
pub fn resize_session(
    session_id: String,
    cols: u16,
    rows: u16,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state
        .sessions
        .resize_session(&session_id, cols, rows)
        .map_err(map_err)
}

#[tauri::command]
pub fn close_session(
    session_id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state.sessions.close_session(&session_id).map_err(map_err)
}

#[tauri::command]
pub fn list_sessions(state: State<'_, AppState>) -> Vec<SessionInfo> {
    state.sessions.list_sessions()
}

/// Open http/https URL safely in system browser; strictly rejects non-http(s) schemes (§7.8).
#[tauri::command]
pub fn open_external_url(url: String) -> Result<(), FlipErrorPayload> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err(FlipError::InvalidArgument(
            "only http:// and https:// URLs may be opened".into(),
        )
        .to_payload());
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/open")
            .arg("--")
            .arg(trimmed)
            .spawn()
            .map_err(|e| FlipError::Io(e).to_payload())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn clipboard_read_text() -> Result<String, FlipErrorPayload> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/usr/bin/pbpaste")
            .env("LANG", "en_US.UTF-8")
            .output()
            .map_err(|e| FlipError::Io(e).to_payload())?;
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(String::new())
    }
}

#[tauri::command]
pub async fn clipboard_write_text(text: String) -> Result<(), FlipErrorPayload> {
    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("/usr/bin/pbcopy")
            .env("LANG", "en_US.UTF-8")
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| FlipError::Io(e).to_payload())?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| FlipError::Io(e).to_payload())?;
        }
        let _ = child.wait();
    }
    Ok(())
}

#[tauri::command]
pub fn get_uptime_ms(state: State<'_, AppState>) -> f64 {
    (state.boot_time.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0
}

#[tauri::command]
pub async fn get_runtime_metrics(state: State<'_, AppState>) -> Result<RuntimeMetrics, FlipErrorPayload> {
    let uptime_ms = (state.boot_time.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
    let baseline = state.baseline_webkit_pids.clone();
    let (rust_rss, webkit_rss, wk_count) = tauri::async_runtime::spawn_blocking(move || {
        let r = self_rss_mib();
        let wk: Vec<(u32, f64)> = list_webkit_pids_and_rss()
            .into_iter()
            .filter(|(pid, _)| !baseline.contains(pid))
            .collect();
        let w: f64 = wk.iter().map(|(_, rss)| *rss).sum();
        (r, w, wk.len())
    })
    .await
    .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?;
    let total = rust_rss + webkit_rss;
    Ok(RuntimeMetrics {
        uptime_ms,
        rust_rss_mib: (rust_rss * 10.0).round() / 10.0,
        webkit_rss_mib: (webkit_rss * 10.0).round() / 10.0,
        webkit_procs: wk_count,
        total_rss_mib: (total * 10.0).round() / 10.0,
    })
}

/// Only active when launched with `FLIP_M1_SMOKE=1` for automated release verification.
#[tauri::command]
pub fn finish_smoke_test(
    report: serde_json::Value,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    if std::env::var("FLIP_M1_SMOKE").ok().as_deref() != Some("1") {
        return Ok(());
    }
    tracing::info!("ipc: finish_smoke_test exiting");
    if let Ok(path) = std::env::var("FLIP_M1_SMOKE_OUT")
        && !path.trim().is_empty()
    {
        let pretty = serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into());
        let _ = std::fs::write(&path, pretty);
    }
    state.sessions.close_all();
    app.exit(0);
    Ok(())
}
