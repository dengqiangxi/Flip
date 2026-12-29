//! Cross-platform native desktop implementations for Linux and Windows.

use std::path::{Path, PathBuf};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::process::Command;

use flip_core::error::{FlipError, FlipErrorPayload};
use tauri::AppHandle;

fn validate_external_url(raw: &str) -> Result<String, FlipErrorPayload> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(FlipError::InvalidArgument(
            "external URL must not be empty or contain whitespace".into(),
        )
        .to_payload());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("mailto:"))
    {
        return Err(FlipError::InvalidArgument(
            "only http://, https://, and mailto: external URLs are permitted".into(),
        )
        .to_payload());
    }
    Ok(trimmed.to_string())
}

#[cfg(target_os = "windows")]
#[allow(non_camel_case_types, clippy::upper_case_acronyms)]
mod win32_desktop {
    use std::ffi::c_void;

    pub const SW_SHOWNORMAL: i32 = 1;
    pub const CF_UNICODETEXT: u32 = 13;
    pub const GMEM_MOVEABLE: u32 = 0x0002;

    #[repr(C)]
    pub struct PROCESS_MEMORY_COUNTERS {
        pub cb: u32,
        pub page_fault_count: u32,
        pub peak_working_set_size: usize,
        pub working_set_size: usize,
        pub quota_peak_paged_pool_usage: usize,
        pub quota_paged_pool_usage: usize,
        pub quota_peak_non_paged_pool_usage: usize,
        pub quota_non_paged_pool_usage: usize,
        pub pagefile_usage: usize,
        pub peak_pagefile_usage: usize,
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        pub fn ShellExecuteW(
            hwnd: *mut c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        pub fn OpenClipboard(hwnd_new_owner: *mut c_void) -> i32;
        pub fn CloseClipboard() -> i32;
        pub fn EmptyClipboard() -> i32;
        pub fn GetClipboardData(u_format: u32) -> *mut c_void;
        pub fn SetClipboardData(u_format: u32, h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut c_void;
        pub fn GlobalLock(h_mem: *mut c_void) -> *mut c_void;
        pub fn GlobalUnlock(h_mem: *mut c_void) -> i32;
        pub fn GlobalFree(h_mem: *mut c_void) -> *mut c_void;
        pub fn GetCurrentProcess() -> *mut c_void;
        pub fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            ppsmem_counters: *mut PROCESS_MEMORY_COUNTERS,
            cb: u32,
        ) -> i32;
    }

    pub fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn shell_open_target(target: &str) -> Result<(), String> {
        let verb = to_wide_nul("open");
        let file = to_wide_nul(target);
        // SAFETY: `verb` and `file` are valid NUL-terminated UTF-16 buffers.
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if rc <= 32 {
            return Err(format!("ShellExecuteW failed with code {rc}"));
        }
        Ok(())
    }

    pub fn read_clipboard_unicode() -> Result<String, String> {
        // SAFETY: Standard Win32 clipboard sequence paired with CloseClipboard & GlobalUnlock.
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return Err("failed to open Windows clipboard".into());
            }
            let result = (|| -> Result<String, String> {
                let handle = GetClipboardData(CF_UNICODETEXT);
                if handle.is_null() {
                    return Ok(String::new());
                }
                let ptr = GlobalLock(handle).cast::<u16>().cast_const();
                if ptr.is_null() {
                    return Err("failed to lock clipboard buffer".into());
                }
                let mut len = 0usize;
                while *ptr.add(len) != 0 {
                    len += 1;
                    if len > 16 * 1024 * 1024 {
                        break;
                    }
                }
                let slice = std::slice::from_raw_parts(ptr, len);
                let text = String::from_utf16_lossy(slice);
                GlobalUnlock(handle);
                Ok(text)
            })();
            CloseClipboard();
            result
        }
    }

    pub fn write_clipboard_unicode(text: &str) -> Result<(), String> {
        let wide = to_wide_nul(text);
        let byte_len = wide.len() * std::mem::size_of::<u16>();
        // SAFETY: Standard Win32 clipboard write transferring GMEM_MOVEABLE ownership on success.
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return Err("failed to open Windows clipboard".into());
            }
            let res = (|| -> Result<(), String> {
                if EmptyClipboard() == 0 {
                    return Err("failed to empty Windows clipboard".into());
                }
                let h_mem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
                if h_mem.is_null() {
                    return Err("GlobalAlloc failed for clipboard".into());
                }
                let dst = GlobalLock(h_mem).cast::<u16>();
                if dst.is_null() {
                    GlobalFree(h_mem);
                    return Err("GlobalLock failed for clipboard".into());
                }
                std::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
                GlobalUnlock(h_mem);
                if SetClipboardData(CF_UNICODETEXT, h_mem).is_null() {
                    GlobalFree(h_mem);
                    return Err("SetClipboardData failed".into());
                }
                Ok(())
            })();
            CloseClipboard();
            res
        }
    }

    pub fn current_process_rss_mib() -> f64 {
        let mut counters = PROCESS_MEMORY_COUNTERS {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            page_fault_count: 0,
            peak_working_set_size: 0,
            working_set_size: 0,
            quota_peak_paged_pool_usage: 0,
            quota_paged_pool_usage: 0,
            quota_peak_non_paged_pool_usage: 0,
            quota_non_paged_pool_usage: 0,
            pagefile_usage: 0,
            peak_pagefile_usage: 0,
        };
        // SAFETY: `counters.cb` is initialized to the exact struct size.
        let ok =
            unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
        if ok != 0 {
            counters.working_set_size as f64 / (1024.0 * 1024.0)
        } else {
            0.0
        }
    }
}

pub fn open_external_url(url: &str) -> Result<(), FlipErrorPayload> {
    let safe_url = validate_external_url(url)?;
    #[cfg(target_os = "linux")]
    {
        Command::new("xdg-open")
            .arg(&safe_url)
            .spawn()
            .map_err(|e| {
                FlipError::Storage(format!("failed to open URL with xdg-open: {e}")).to_payload()
            })?;
    }
    #[cfg(target_os = "windows")]
    {
        win32_desktop::shell_open_target(&safe_url)
            .map_err(|e| FlipError::Storage(e).to_payload())?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = safe_url;
    }
    Ok(())
}

pub fn open_local_file(path: &Path) -> Result<(), FlipErrorPayload> {
    #[cfg(target_os = "linux")]
    {
        Command::new("xdg-open").arg(path).spawn().map_err(|e| {
            FlipError::Storage(format!("failed to open file with xdg-open: {e}")).to_payload()
        })?;
    }
    #[cfg(target_os = "windows")]
    {
        win32_desktop::shell_open_target(&path.display().to_string())
            .map_err(|e| FlipError::Storage(e).to_payload())?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn percent_encode_file_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::from("file://");
    for b in raw.as_bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~');
        if keep {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn reveal_in_file_manager(path: &Path) -> Result<(), FlipErrorPayload> {
    #[cfg(target_os = "linux")]
    {
        let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let uri = percent_encode_file_uri(&abs);
        let dbus_ok = Command::new("dbus-send")
            .args([
                "--session",
                "--dest=org.freedesktop.FileManager1",
                "--type=method_call",
                "/org/freedesktop/FileManager1",
                "org.freedesktop.FileManager1.ShowItems",
                &format!("array:string:{uri}"),
                "string:",
            ])
            .status()
            .is_ok_and(|s| s.success());
        if !dbus_ok {
            let target = abs.parent().unwrap_or(&abs);
            let _ = Command::new("xdg-open").arg(target).spawn();
        }
    }
    #[cfg(target_os = "windows")]
    {
        let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let clean = abs.display().to_string();
        let clean = clean.strip_prefix(r"\\?\").unwrap_or(&clean);
        Command::new("explorer.exe")
            .arg(format!("/select,{clean}"))
            .spawn()
            .map_err(|e| {
                FlipError::Storage(format!("failed to launch explorer.exe: {e}")).to_payload()
            })?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn command_exists_in_path(bin: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|pv| std::env::split_paths(&pv).any(|d| d.join(bin).is_file()))
}

pub async fn clipboard_read_text() -> Result<String, FlipErrorPayload> {
    #[cfg(target_os = "windows")]
    {
        tauri::async_runtime::spawn_blocking(win32_desktop::read_clipboard_unicode)
            .await
            .map_err(|e| FlipError::Storage(format!("clipboard task error: {e}")).to_payload())?
            .map_err(|e| FlipError::Storage(e).to_payload())
    }
    #[cfg(target_os = "linux")]
    {
        tauri::async_runtime::spawn_blocking(|| -> Result<String, FlipErrorPayload> {
            let is_wayland = std::env::var("WAYLAND_DISPLAY")
                .ok()
                .is_some_and(|v| !v.trim().is_empty());
            let candidates: &[(&str, &[&str])] = if is_wayland {
                &[
                    ("wl-paste", &["--no-newline"]),
                    ("xclip", &["-selection", "clipboard", "-o"]),
                    ("xsel", &["--clipboard", "--output"]),
                ]
            } else {
                &[
                    ("xclip", &["-selection", "clipboard", "-o"]),
                    ("xsel", &["--clipboard", "--output"]),
                    ("wl-paste", &["--no-newline"]),
                ]
            };
            for (bin, args) in candidates {
                if !command_exists_in_path(bin) {
                    continue;
                }
                if let Ok(out) = Command::new(bin).args(*args).output() {
                    if out.status.success() {
                        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
                    }
                    // Empty clipboard often exits 1 with empty stdout
                    if out.stdout.is_empty() && out.stderr.is_empty() {
                        return Ok(String::new());
                    }
                }
            }
            Err(FlipError::NotFound(
                "No Linux clipboard helper found (install wl-clipboard, xclip, or xsel)".into(),
            )
            .to_payload())
        })
        .await
        .map_err(|e| FlipError::Storage(format!("clipboard task error: {e}")).to_payload())?
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err(
            FlipError::NotFound("System clipboard is unavailable on this platform".into())
                .to_payload(),
        )
    }
}

pub async fn clipboard_write_text(text: String) -> Result<(), FlipErrorPayload> {
    #[cfg(target_os = "windows")]
    {
        tauri::async_runtime::spawn_blocking(move || win32_desktop::write_clipboard_unicode(&text))
            .await
            .map_err(|e| FlipError::Storage(format!("clipboard task error: {e}")).to_payload())?
            .map_err(|e| FlipError::Storage(e).to_payload())
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Write;
        use std::process::Stdio;
        tauri::async_runtime::spawn_blocking(move || -> Result<(), FlipErrorPayload> {
            let is_wayland = std::env::var("WAYLAND_DISPLAY")
                .ok()
                .is_some_and(|v| !v.trim().is_empty());
            let candidates: &[(&str, &[&str])] = if is_wayland {
                &[
                    ("wl-copy", &[]),
                    ("xclip", &["-selection", "clipboard", "-i"]),
                    ("xsel", &["--clipboard", "--input"]),
                ]
            } else {
                &[
                    ("xclip", &["-selection", "clipboard", "-i"]),
                    ("xsel", &["--clipboard", "--input"]),
                    ("wl-copy", &[]),
                ]
            };
            for (bin, args) in candidates {
                if !command_exists_in_path(bin) {
                    continue;
                }
                let Ok(mut child) = Command::new(bin)
                    .args(*args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                else {
                    continue;
                };
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                if child.wait().is_ok_and(|s| s.success()) {
                    return Ok(());
                }
            }
            Err(FlipError::NotFound(
                "No Linux clipboard helper found (install wl-clipboard, xclip, or xsel)".into(),
            )
            .to_payload())
        })
        .await
        .map_err(|e| FlipError::Storage(format!("clipboard task error: {e}")).to_payload())?
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = text;
        Err(
            FlipError::NotFound("System clipboard is unavailable on this platform".into())
                .to_payload(),
        )
    }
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
    #[cfg(target_os = "windows")]
    {
        win32_desktop::current_process_rss_mib()
    }
    #[cfg(not(target_os = "windows"))]
    {
        0.0
    }
}

#[cfg(target_os = "windows")]
fn encode_powershell_utf16le_base64(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    // RFC 4648 standard base64 encoder without adding dependencies to src-tauri
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn run_windows_native_picker(
    title: Option<String>,
    resolved_dir: Option<PathBuf>,
    dir_only: bool,
    multiple: bool,
) -> Result<Option<Vec<String>>, FlipErrorPayload> {
    // Static script reading all parameters exclusively from environment variables (zero string interpolation).
    const PS_SCRIPT: &str = r#"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms | Out-Null
$title = $env:FLIP_PICK_TITLE
$initDir = $env:FLIP_PICK_DIR
$dirOnly = $env:FLIP_PICK_DIR_ONLY -eq '1'
$multi = $env:FLIP_PICK_MULTI -eq '1'
if ($dirOnly) {
  $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
  if ($title) { $dlg.Description = $title; $dlg.UseDescriptionForTitle = $true }
  if ($initDir -and (Test-Path -LiteralPath $initDir)) { $dlg.SelectedPath = $initDir }
  if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK -and $dlg.SelectedPath) {
    [Console]::WriteLine($dlg.SelectedPath)
  }
} else {
  $dlg = New-Object System.Windows.Forms.OpenFileDialog
  if ($title) { $dlg.Title = $title }
  if ($initDir -and (Test-Path -LiteralPath $initDir)) { $dlg.InitialDirectory = $initDir }
  $dlg.Multiselect = $multi
  if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    if ($multi) {
      foreach ($f in $dlg.FileNames) { [Console]::WriteLine($f) }
    } elseif ($dlg.FileName) {
      [Console]::WriteLine($dlg.FileName)
    }
  }
}
"#;
    let encoded = encode_powershell_utf16le_base64(PS_SCRIPT);
    let mut cmd = Command::new("powershell.exe");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-STA",
        "-EncodedCommand",
        &encoded,
    ]);
    cmd.env("FLIP_PICK_TITLE", title.unwrap_or_default());
    cmd.env(
        "FLIP_PICK_DIR",
        resolved_dir
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
    );
    cmd.env("FLIP_PICK_DIR_ONLY", if dir_only { "1" } else { "0" });
    cmd.env("FLIP_PICK_MULTI", if multiple { "1" } else { "0" });

    let out = cmd.output().map_err(|e| {
        FlipError::Storage(format!("failed to invoke Windows file picker: {e}")).to_payload()
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(
            FlipError::Storage(format!("Windows file picker failed: {}", stderr.trim()))
                .to_payload(),
        );
    }
    let paths: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if paths.is_empty() {
        Ok(None)
    } else {
        Ok(Some(paths))
    }
}

#[cfg(target_os = "linux")]
fn run_linux_native_picker(
    title: Option<String>,
    resolved_dir: Option<PathBuf>,
    dir_only: bool,
    multiple: bool,
) -> Result<Option<Vec<String>>, FlipErrorPayload> {
    if command_exists_in_path("zenity") {
        let mut cmd = Command::new("zenity");
        cmd.arg("--file-selection");
        if dir_only {
            cmd.arg("--directory");
        }
        if multiple {
            cmd.args(["--multiple", "--separator=\n"]);
        }
        if let Some(t) = title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            cmd.arg(format!("--title={t}"));
        }
        if let Some(dir) = resolved_dir {
            let mut s = dir.display().to_string();
            if dir.is_dir() && !s.ends_with('/') {
                s.push('/');
            }
            cmd.arg(format!("--filename={s}"));
        }
        let out = cmd.output().map_err(|e| {
            FlipError::Storage(format!("failed to launch zenity file picker: {e}")).to_payload()
        })?;
        if !out.status.success() {
            // Exit code 1 or 5 means user cancelled / closed dialog
            return Ok(None);
        }
        let paths: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        return Ok(if paths.is_empty() { None } else { Some(paths) });
    }

    if command_exists_in_path("kdialog") {
        let mut cmd = Command::new("kdialog");
        if dir_only {
            cmd.arg("--getexistingdirectory");
        } else {
            cmd.arg("--getopenfilename");
            if multiple {
                cmd.args(["--multiple", "--separate-output"]);
            }
        }
        if let Some(t) = title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            cmd.args(["--title", t]);
        }
        if let Some(dir) = resolved_dir {
            cmd.arg(dir);
        }
        let out = cmd.output().map_err(|e| {
            FlipError::Storage(format!("failed to launch kdialog file picker: {e}")).to_payload()
        })?;
        if !out.status.success() {
            return Ok(None);
        }
        let paths: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        return Ok(if paths.is_empty() { None } else { Some(paths) });
    }

    Err(FlipError::NotFound(
        "Native Linux file picker requires `zenity` or `kdialog` installed on PATH".into(),
    )
    .to_payload())
}

pub async fn pick_local_path(
    app: &AppHandle,
    title: Option<String>,
    resolved_dir: Option<PathBuf>,
    dir_only: bool,
    both: bool,
    hidden: bool,
) -> Result<Option<String>, FlipErrorPayload> {
    let res = pick_local_paths(app, title, resolved_dir, dir_only, both, false, hidden).await?;
    Ok(res.and_then(|mut v| {
        if v.is_empty() {
            None
        } else {
            Some(v.remove(0))
        }
    }))
}

pub async fn pick_local_paths(
    _app: &AppHandle,
    title: Option<String>,
    resolved_dir: Option<PathBuf>,
    dir_only: bool,
    _both: bool,
    multiple: bool,
    _hidden: bool,
) -> Result<Option<Vec<String>>, FlipErrorPayload> {
    #[cfg(target_os = "windows")]
    {
        tauri::async_runtime::spawn_blocking(move || {
            run_windows_native_picker(title, resolved_dir, dir_only, multiple)
        })
        .await
        .map_err(|e| FlipError::Storage(format!("file picker task error: {e}")).to_payload())?
    }
    #[cfg(target_os = "linux")]
    {
        tauri::async_runtime::spawn_blocking(move || {
            run_linux_native_picker(title, resolved_dir, dir_only, multiple)
        })
        .await
        .map_err(|e| FlipError::Storage(format!("file picker task error: {e}")).to_payload())?
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (title, resolved_dir, dir_only, multiple);
        Err(
            FlipError::InvalidArgument("native file picker is unavailable on this platform".into())
                .to_payload(),
        )
    }
}

pub fn check_biometric_status() -> super::BiometricStatus {
    super::BiometricStatus {
        available: false,
        biometry_type: "none".to_string(),
        message: Some(
            "Biometric vault unlock is currently supported on macOS (OS Keychain is active)"
                .to_string(),
        ),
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
