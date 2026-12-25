//! macOS-specific platform integrations (AppKit file pickers, clipboard, Finder, process metrics).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use flip_core::error::{FlipError, FlipErrorPayload};
use tauri::AppHandle;

pub fn open_external_url(url: &str) -> Result<(), FlipErrorPayload> {
    Command::new("/usr/bin/open")
        .arg("--")
        .arg(url)
        .spawn()
        .map_err(|e| FlipError::Io(e).to_payload())?;
    Ok(())
}

pub fn open_local_file(path: &Path) -> Result<(), FlipErrorPayload> {
    Command::new("/usr/bin/open")
        .arg("--")
        .arg(path)
        .spawn()
        .map_err(|e| FlipError::Io(e).to_payload())?;
    Ok(())
}

pub fn reveal_in_file_manager(path: &Path) -> Result<(), FlipErrorPayload> {
    Command::new("/usr/bin/open")
        .arg("-R")
        .arg(path)
        .spawn()
        .map_err(|e| FlipError::Storage(format!("failed to reveal in Finder: {e}")).to_payload())?;
    Ok(())
}

pub async fn clipboard_read_text() -> Result<String, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(|| {
        let out = Command::new("/usr/bin/pbpaste")
            .env("LANG", "en_US.UTF-8")
            .output()
            .map_err(|e| FlipError::Io(e).to_payload())?;
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    })
    .await
    .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
}

pub async fn clipboard_write_text(text: String) -> Result<(), FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(move || {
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
        Ok(())
    })
    .await
    .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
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

pub fn self_rss_mib() -> f64 {
    let pid = std::process::id().to_string();
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default();
    out.trim().parse::<f64>().unwrap_or(0.0) / 1024.0
}

pub async fn pick_local_path(
    app: &AppHandle,
    title: Option<String>,
    resolved_dir: Option<PathBuf>,
    dir_only: bool,
    both: bool,
    hidden: bool,
) -> Result<Option<String>, FlipErrorPayload> {
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<Option<String>, String>>();
    app.run_on_main_thread(move || {
        use objc2::MainThreadMarker;
        use objc2_app_kit::{NSModalResponseOK, NSOpenPanel};
        use objc2_foundation::{NSString, NSURL};

        let Some(mtm) = MainThreadMarker::new() else {
            let _ = tx.send(Err("NSOpenPanel must run on the main thread".into()));
            return;
        };
        let panel = NSOpenPanel::openPanel(mtm);
        panel.setCanChooseFiles(both || !dir_only);
        panel.setCanChooseDirectories(both || dir_only);
        panel.setAllowsMultipleSelection(false);
        panel.setShowsHiddenFiles(hidden);
        panel.setTreatsFilePackagesAsDirectories(true);
        panel.setCanCreateDirectories(both || dir_only);
        if let Some(ref t) = title
            && !t.trim().is_empty()
        {
            let ns_title = NSString::from_str(t.trim());
            panel.setTitle(Some(&ns_title));
        }
        if let Some(ref dir) = resolved_dir {
            let ns_dir = NSString::from_str(&dir.to_string_lossy());
            let url = NSURL::fileURLWithPath_isDirectory(&ns_dir, true);
            panel.setDirectoryURL(Some(&url));
        }
        let response = panel.runModal();
        if response == NSModalResponseOK {
            let picked = panel
                .URL()
                .and_then(|u| u.path())
                .map(|p| p.to_string());
            let _ = tx.send(Ok(picked));
        } else {
            let _ = tx.send(Ok(None));
        }
    })
    .map_err(|e| FlipError::Storage(format!("failed to open file dialog: {e}")).to_payload())?;

    rx.await
        .map_err(|e| FlipError::Storage(format!("file dialog channel closed: {e}")).to_payload())?
        .map_err(|e| FlipError::Storage(e).to_payload())
}

pub async fn pick_local_paths(
    app: &AppHandle,
    title: Option<String>,
    resolved_dir: Option<PathBuf>,
    dir_only: bool,
    both: bool,
    multiple: bool,
    hidden: bool,
) -> Result<Option<Vec<String>>, FlipErrorPayload> {
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<Option<Vec<String>>, String>>();
    app.run_on_main_thread(move || {
        use objc2::MainThreadMarker;
        use objc2_app_kit::{NSModalResponseOK, NSOpenPanel};
        use objc2_foundation::{NSString, NSURL};

        let Some(mtm) = MainThreadMarker::new() else {
            let _ = tx.send(Err("NSOpenPanel must run on the main thread".into()));
            return;
        };
        let panel = NSOpenPanel::openPanel(mtm);
        panel.setCanChooseFiles(both || !dir_only);
        panel.setCanChooseDirectories(both || dir_only);
        panel.setAllowsMultipleSelection(multiple);
        panel.setShowsHiddenFiles(hidden);
        panel.setTreatsFilePackagesAsDirectories(true);
        panel.setCanCreateDirectories(both || dir_only);
        if let Some(ref t) = title
            && !t.trim().is_empty()
        {
            let ns_title = NSString::from_str(t.trim());
            panel.setTitle(Some(&ns_title));
        }
        if let Some(ref dir) = resolved_dir {
            let ns_dir = NSString::from_str(&dir.to_string_lossy());
            let url = NSURL::fileURLWithPath_isDirectory(&ns_dir, true);
            panel.setDirectoryURL(Some(&url));
        }
        let response = panel.runModal();
        if response == NSModalResponseOK {
            let urls = panel.URLs();
            let mut out = Vec::new();
            for u in urls.iter() {
                if let Some(p) = u.path() {
                    out.push(p.to_string());
                }
            }
            let _ = tx.send(Ok(if out.is_empty() { None } else { Some(out) }));
        } else {
            let _ = tx.send(Ok(None));
        }
    })
    .map_err(|e| FlipError::Storage(format!("failed to open file dialog: {e}")).to_payload())?;

    rx.await
        .map_err(|e| FlipError::Storage(format!("file dialog channel closed: {e}")).to_payload())?
        .map_err(|e| FlipError::Storage(e).to_payload())
}
