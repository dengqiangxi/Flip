//! Cross-platform fallbacks for non-macOS targets (Linux / Windows).

use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;

use flip_core::error::{FlipError, FlipErrorPayload};
use tauri::AppHandle;

pub fn open_external_url(url: &str) -> Result<(), FlipErrorPayload> {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = url;
    }
    Ok(())
}

pub fn open_local_file(path: &Path) -> Result<(), FlipErrorPayload> {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(path).spawn();
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn reveal_in_file_manager(path: &Path) -> Result<(), FlipErrorPayload> {
    #[cfg(target_os = "linux")]
    {
        let target = path.parent().unwrap_or(path);
        let _ = Command::new("xdg-open").arg(target).spawn();
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
    }
    Ok(())
}

fn clipboard_unavailable() -> FlipErrorPayload {
    FlipError::NotFound("The system WebView clipboard is unavailable".into()).to_payload()
}

pub async fn clipboard_read_text() -> Result<String, FlipErrorPayload> {
    Err(clipboard_unavailable())
}

pub async fn clipboard_write_text(_text: String) -> Result<(), FlipErrorPayload> {
    Err(clipboard_unavailable())
}

pub fn list_webkit_pids_and_rss() -> Vec<(u32, f64)> {
    Vec::new()
}

pub fn self_rss_mib() -> f64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:")
                    && let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<f64>().ok())
                {
                    return kb / 1024.0;
                }
            }
        }
    }
    0.0
}

pub async fn pick_local_path(
    _app: &AppHandle,
    _title: Option<String>,
    _resolved_dir: Option<PathBuf>,
    _dir_only: bool,
    _both: bool,
    _hidden: bool,
) -> Result<Option<String>, FlipErrorPayload> {
    Err(
        FlipError::InvalidArgument("native file picker is currently implemented for macOS".into())
            .to_payload(),
    )
}

pub async fn pick_local_paths(
    _app: &AppHandle,
    _title: Option<String>,
    _resolved_dir: Option<PathBuf>,
    _dir_only: bool,
    _both: bool,
    _multiple: bool,
    _hidden: bool,
) -> Result<Option<Vec<String>>, FlipErrorPayload> {
    Err(
        FlipError::InvalidArgument("native file picker is currently implemented for macOS".into())
            .to_payload(),
    )
}

pub fn check_biometric_status() -> super::BiometricStatus {
    super::BiometricStatus {
        available: false,
        biometry_type: "none".to_string(),
        message: Some("Biometric vault unlock is currently supported on macOS".to_string()),
    }
}

pub async fn verify_touch_id(_reason: &str) -> Result<(), FlipErrorPayload> {
    Err(
        FlipError::Keychain("Touch ID vault unlock is currently supported on macOS".into())
            .to_payload(),
    )
}

pub fn reveal_and_activate_window(window: &tauri::WebviewWindow) {
    let _ = window.unminimize();
    let _ = window.show();
    let _ = window.set_focus();
}

pub fn sync_global_hotkey(
    _app: &AppHandle,
    _spec: Option<&str>,
    _quake_mode: bool,
) -> Result<(), FlipErrorPayload> {
    Ok(())
}

pub fn unregister_global_hotkey() {}
