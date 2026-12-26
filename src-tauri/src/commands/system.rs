#[allow(unused_imports)]
use super::*;
use tauri::Manager;

// =========================================================================
// Bootstrap, Settings, Vault & Workspace
// =========================================================================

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
pub async fn save_settings(
    settings: AppSettings,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<AppSettings, FlipErrorPayload> {
    let prev_settings = state.store.get_settings().ok();
    let prev_hotkey = prev_settings
        .as_ref()
        .and_then(|s| s.terminal.global_hotkey.clone());
    let prev_quake = prev_settings
        .as_ref()
        .map(|s| s.terminal.quake_mode)
        .unwrap_or(false);
    let mut normalized = settings;
    normalized.terminal.font_size = normalized.terminal.font_size.clamp(9, 32);
    normalized.terminal.line_height = normalized.terminal.line_height.clamp(1.0, 2.2);
    normalized.terminal.scrollback = normalized.terminal.scrollback.clamp(500, 100_000);
    normalized.terminal.padding_px = normalized.terminal.padding_px.clamp(4, 28);
    let ac_mode = match normalized.terminal.autocomplete_mode.as_deref() {
        Some("ghost") => "ghost",
        Some("manual") => "manual",
        Some("off") => "off",
        _ => {
            if normalized.terminal.autocomplete_enabled {
                "ghost"
            } else {
                "off"
            }
        }
    };
    normalized.terminal.autocomplete_mode = Some(ac_mode.to_string());
    normalized.terminal.autocomplete_enabled = ac_mode != "off";
    normalized.terminal.paste_confirm_bytes = normalized
        .terminal
        .paste_confirm_bytes
        .clamp(256, 1_048_576);
    normalized.appearance.ui_font_size = normalized.appearance.ui_font_size.clamp(12, 16);
    normalized.highlight.rules.truncate(64);
    if !matches!(
        normalized.appearance.ui_style.as_str(),
        "obsidian" | "quartz" | "braun" | "zen"
    ) {
        normalized.appearance.ui_style = "obsidian".into();
    }
    if !matches!(
        normalized.appearance.ui_density.as_str(),
        "compact" | "comfortable" | "spacious"
    ) {
        normalized.appearance.ui_density = "comfortable".into();
    }
    if !matches!(
        normalized.appearance.tab_style.as_str(),
        "auto" | "pill" | "underline" | "machined"
    ) {
        normalized.appearance.tab_style = "auto".into();
    }
    normalized.ssh.keepalive_interval_secs = normalized.ssh.keepalive_interval_secs.min(600);
    normalized.ssh.keepalive_count_max = normalized.ssh.keepalive_count_max.clamp(1, 30);
    normalized.sftp.max_concurrent_transfers = normalized.sftp.max_concurrent_transfers.clamp(1, 8);
    normalized
        .sftp
        .bookmarks
        .retain(|b| !b.path.trim().is_empty());
    for b in &mut normalized.sftp.bookmarks {
        b.path = b.path.trim().to_string();
        b.label = b.label.trim().to_string();
    }
    normalized.sftp.bookmarks.truncate(64);
    normalized.terminal.global_hotkey = normalized
        .terminal
        .global_hotkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    if let Some(ref spec) = normalized.terminal.global_hotkey
        && crate::platform::parse_global_hotkey_spec(spec).is_none()
    {
        return Err(FlipError::InvalidArgument(format!(
            "invalid global hotkey '{spec}' (use e.g. Option+Space, Ctrl+`, Cmd+Shift+Space, or F12)"
        ))
        .to_payload());
    }
    normalized.recording.retention_days = normalized.recording.retention_days.clamp(1, 3650);
    normalized.recording.max_total_mib = normalized.recording.max_total_mib.clamp(64, 102_400);
    if !matches!(
        normalized.ai.provider.as_str(),
        "openai" | "anthropic" | "ollama" | "custom"
    ) {
        normalized.ai.provider = "openai".into();
    }
    if normalized.ai.api_key_secret_name.trim().is_empty() {
        normalized.ai.api_key_secret_name = "FLIP_AI_API_KEY".into();
    }
    if normalized.ai.enabled {
        normalized.ai.base_url = validate_ai_base_url(&normalized.ai.base_url).map_err(map_err)?;
    }
    let hotkey_changed = normalized.terminal.global_hotkey != prev_hotkey;
    let quake_changed = normalized.terminal.quake_mode != prev_quake;
    if hotkey_changed || quake_changed {
        let app_hk = app.clone();
        let next_hk = normalized.terminal.global_hotkey.clone();
        let next_quake = normalized.terminal.quake_mode;
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<(), FlipErrorPayload>>();
        app.run_on_main_thread(move || {
            let res = crate::platform::sync_global_hotkey(&app_hk, next_hk.as_deref(), next_quake);
            let _ = tx.send(res);
        })
        .map_err(|e| {
            FlipError::Storage(format!("failed to schedule hotkey update: {e}")).to_payload()
        })?;
        if let Ok(Err(err)) = rx.await {
            if hotkey_changed {
                let app_rb = app.clone();
                let _ = app.run_on_main_thread(move || {
                    let _ = crate::platform::sync_global_hotkey(
                        &app_rb,
                        prev_hotkey.as_deref(),
                        prev_quake,
                    );
                });
                return Err(err);
            }
            tracing::warn!(detail = %err.detail, "failed to re-sync existing global hotkey");
        }
    }

    state.store.save_settings(&normalized).map_err(map_err)?;
    state
        .keep_alive_in_tray
        .store(normalized.terminal.keep_alive_in_tray, Ordering::Relaxed);
    state.sessions.refresh_custom_lenses();
    let _ = app.emit("settings_changed", &normalized);
    let app_tray = app.clone();
    let _ = app.run_on_main_thread(move || {
        crate::tray::sync_tray(&app_tray);
    });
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
pub fn check_biometric_status_cmd() -> BiometricStatus {
    crate::platform::check_biometric_status()
}

#[tauri::command]
pub fn lock_vault_cmd(state: State<'_, AppState>) -> VaultStatus {
    state.store.lock_vault()
}

#[tauri::command]
pub async fn unlock_vault_biometric_cmd(
    reason: Option<String>,
    state: State<'_, AppState>,
) -> Result<VaultStatus, FlipErrorPayload> {
    let prompt = reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Unlock Flip credential vault");
    crate::platform::verify_touch_id(prompt).await?;
    let store = Arc::clone(&state.store);
    tauri::async_runtime::spawn_blocking(move || store.unlock_vault_from_keychain())
        .await
        .map_err(|e| FlipError::Keychain(format!("task join error: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub fn take_pending_open_urls_cmd(state: State<'_, AppState>) -> Vec<String> {
    state
        .pending_open_urls
        .lock()
        .map(|mut q| std::mem::take(&mut *q))
        .unwrap_or_default()
}

#[tauri::command]
pub fn list_themes_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<ThemeDefinition>, FlipErrorPayload> {
    state.store.list_themes().map_err(map_err)
}

#[tauri::command]
pub fn import_theme_json_cmd(
    raw_json: String,
    state: State<'_, AppState>,
) -> Result<ThemeDefinition, FlipErrorPayload> {
    let parsed = parse_external_theme_json(&raw_json).map_err(map_err)?;
    state.store.save_custom_theme(&parsed).map_err(map_err)
}

#[tauri::command]
pub fn delete_custom_theme_cmd(
    theme_id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state.store.delete_custom_theme(&theme_id).map_err(map_err)
}

#[tauri::command]
pub fn export_theme_json_cmd(
    theme_id: String,
    dest_path: String,
    state: State<'_, AppState>,
) -> Result<u64, FlipErrorPayload> {
    if dest_path.trim().is_empty() {
        return Err(
            FlipError::InvalidArgument("destination path cannot be empty".into()).to_payload(),
        );
    }
    let theme = state
        .store
        .list_themes()
        .map_err(map_err)?
        .into_iter()
        .find(|t| t.id == theme_id)
        .ok_or_else(|| FlipError::NotFound(format!("theme not found: {theme_id}")))
        .map_err(map_err)?;
    let bytes = serde_json::to_vec_pretty(&theme)
        .map_err(|e| FlipError::Storage(e.to_string()))
        .map_err(map_err)?;
    let dest = expand_user_path(&dest_path);
    write_atomic_0600(&dest, &bytes).map_err(map_err)
}

// =========================================================================
// Safe OS Utilities & Runtime Metrics
// =========================================================================

#[tauri::command]
pub fn open_external_url(url: String) -> Result<(), FlipErrorPayload> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err(FlipError::InvalidArgument(
            "only http:// and https:// URLs may be opened".into(),
        )
        .to_payload());
    }
    crate::platform::open_external_url(trimmed)
}

#[tauri::command]
pub async fn clipboard_read_text() -> Result<String, FlipErrorPayload> {
    crate::platform::clipboard_read_text().await
}

#[tauri::command]
pub async fn clipboard_write_text(text: String) -> Result<(), FlipErrorPayload> {
    crate::platform::clipboard_write_text(text).await
}

#[tauri::command]
pub fn get_uptime_ms(state: State<'_, AppState>) -> f64 {
    (state.boot_time.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0
}

#[tauri::command]
pub async fn get_runtime_metrics(
    state: State<'_, AppState>,
) -> Result<RuntimeMetrics, FlipErrorPayload> {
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
    state.mcp.stop_control_server();
    state.sessions.close_all();
    app.exit(0);
    Ok(())
}

#[tauri::command]
pub fn list_workspace_presets_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<WorkspaceRecord>, FlipErrorPayload> {
    state.store.list_workspace_presets().map_err(map_err)
}

#[tauri::command]
pub fn save_workspace_preset_cmd(
    id: Option<String>,
    name: String,
    layout_json: String,
    state: State<'_, AppState>,
) -> Result<WorkspaceRecord, FlipErrorPayload> {
    state
        .store
        .save_workspace_preset(id.as_deref(), &name, &layout_json)
        .map_err(map_err)
}

#[tauri::command]
pub fn delete_workspace_preset_cmd(
    id: String,
    state: State<'_, AppState>,
) -> Result<(), FlipErrorPayload> {
    state.store.delete_workspace_preset(&id).map_err(map_err)
}

#[tauri::command]
pub fn export_text_file_cmd(dest_path: String, content: String) -> Result<usize, FlipErrorPayload> {
    let trimmed = dest_path.trim();
    if trimmed.is_empty() {
        return Err(
            FlipError::InvalidArgument("destination path cannot be empty".into()).to_payload(),
        );
    }
    let expanded = if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
    {
        home.join(rest)
    } else {
        PathBuf::from(trimmed)
    };
    if expanded
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(
            FlipError::InvalidArgument("destination path cannot contain '..'".into()).to_payload(),
        );
    }
    if let Ok(meta) = std::fs::symlink_metadata(&expanded)
        && meta.file_type().is_symlink()
    {
        return Err(
            FlipError::InvalidArgument("refusing to overwrite symlink destination".into())
                .to_payload(),
        );
    }
    if let Some(parent) = expanded.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let bytes = content.as_bytes();
    write_atomic_0600(&expanded, bytes).map_err(map_err)?;
    Ok(bytes.len())
}

/// Open a native OS file/folder picker dialog with explicit hidden-files visibility (default `true`
/// so dotfiles & `~/.ssh/` private keys are immediately selectable without `Cmd+Shift+.`).
#[tauri::command]
pub async fn pick_local_path_cmd(
    app: AppHandle,
    title: Option<String>,
    default_dir: Option<String>,
    directory_only: Option<bool>,
    allow_both: Option<bool>,
    show_hidden: Option<bool>,
) -> Result<Option<String>, FlipErrorPayload> {
    let dir_only = directory_only.unwrap_or(false);
    let both = allow_both.unwrap_or(false);
    let hidden = show_hidden.unwrap_or(true);
    let resolved_dir: Option<PathBuf> = default_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            if raw == "~" {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(raw))
            } else if let Some(rest) = raw.strip_prefix("~/")
                && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
            {
                home.join(rest)
            } else {
                PathBuf::from(raw)
            }
        })
        .and_then(|p| {
            if p.is_dir() {
                Some(p)
            } else if p.parent().is_some_and(|parent| parent.is_dir()) {
                p.parent().map(PathBuf::from)
            } else {
                std::env::var_os("HOME").map(PathBuf::from)
            }
        });

    crate::platform::pick_local_path(&app, title, resolved_dir, dir_only, both, hidden).await
}

/// Multi-select native OS file/folder picker (used by `trzsz` uploads & downloads).
#[tauri::command]
pub async fn pick_local_paths_cmd(
    app: AppHandle,
    title: Option<String>,
    default_dir: Option<String>,
    directory_only: Option<bool>,
    allow_both: Option<bool>,
    allow_multiple: Option<bool>,
    show_hidden: Option<bool>,
) -> Result<Option<Vec<String>>, FlipErrorPayload> {
    let dir_only = directory_only.unwrap_or(false);
    let both = allow_both.unwrap_or(false);
    let multiple = allow_multiple.unwrap_or(false);
    let hidden = show_hidden.unwrap_or(true);
    let resolved_dir: Option<PathBuf> = default_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            if raw == "~" {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(raw))
            } else if let Some(rest) = raw.strip_prefix("~/")
                && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
            {
                home.join(rest)
            } else {
                PathBuf::from(raw)
            }
        })
        .and_then(|p| {
            if p.is_dir() {
                Some(p)
            } else {
                std::env::var_os("HOME").map(PathBuf::from)
            }
        });

    crate::platform::pick_local_paths(&app, title, resolved_dir, dir_only, both, multiple, hidden)
        .await
}

pub fn parse_hex_rgb(raw: &str) -> Option<(u8, u8, u8)> {
    let cleaned = raw.trim().trim_start_matches('#');
    if !cleaned.is_ascii() {
        return None;
    }
    if cleaned.len() == 6 {
        let r = u8::from_str_radix(&cleaned[0..2], 16).ok()?;
        let g = u8::from_str_radix(&cleaned[2..4], 16).ok()?;
        let b = u8::from_str_radix(&cleaned[4..6], 16).ok()?;
        Some((r, g, b))
    } else if cleaned.len() == 3 {
        let r = u8::from_str_radix(&cleaned[0..1], 16).ok()? * 17;
        let g = u8::from_str_radix(&cleaned[1..2], 16).ok()? * 17;
        let b = u8::from_str_radix(&cleaned[2..3], 16).ok()? * 17;
        Some((r, g, b))
    } else {
        None
    }
}

pub fn is_rgb_light(r: u8, g: u8, b: u8) -> bool {
    let to_linear = |v: u8| {
        let c = (v as f64) / 255.0;
        if c <= 0.03928 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    let lum = 0.2126 * to_linear(r) + 0.7152 * to_linear(g) + 0.0722 * to_linear(b);
    lum > 0.36
}

pub fn apply_native_window_chrome(
    win: &tauri::WebviewWindow,
    ui_bg: &str,
    is_light_override: Option<bool>,
) {
    if let Some((r, g, b)) = parse_hex_rgb(ui_bg) {
        let _ = win.set_background_color(Some(tauri::window::Color(r, g, b, 255)));
        let light = is_light_override.unwrap_or_else(|| is_rgb_light(r, g, b));
        let _ = win.set_theme(Some(if light {
            tauri::Theme::Light
        } else {
            tauri::Theme::Dark
        }));
    }
}

/// Run deferred Keychain vault auto-unlock ONCE after the main window is already visible & active
/// so any macOS `SecurityAgent` prompt appears on top of Flip's window and naturally returns focus
/// to Flip when dismissed.
pub fn trigger_deferred_vault_unlock(app: &AppHandle, window: &tauri::WebviewWindow) {
    let state = app.state::<AppState>();
    if state.deferred_vault_started.swap(true, Ordering::AcqRel) {
        return;
    }
    let require_touch_id = state
        .store
        .get_settings()
        .map(|s| s.terminal.require_touch_id_on_launch)
        .unwrap_or(false);
    if require_touch_id
        && crate::platform::check_biometric_status().available
        && state.store.vault_status().mode == flip_core::crypto::UnlockMode::Keychain
    {
        tracing::info!("skipping auto keychain unlock per require_touch_id_on_launch");
        return;
    }
    let store = Arc::clone(&state.store);
    let app_handle = app.clone();
    let win = window.clone();
    tauri::async_runtime::spawn(async move {
        // Yield briefly so macOS WindowServer finishes mapping Flip's main window on screen first.
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        let res = tauri::async_runtime::spawn_blocking(move || {
            store.ensure_vault_initialized_or_unlocked()
        })
        .await;
        match res {
            Ok(Ok(status)) => {
                let _ = app_handle.emit("vault_status_changed", &status);
                crate::platform::reveal_and_activate_window(&win);
            }
            Ok(Err(err)) => {
                tracing::warn!("deferred vault auto-unlock failed: {err}");
            }
            Err(err) => {
                tracing::warn!("deferred vault auto-unlock join failed: {err}");
            }
        }
    });
}

#[tauri::command]
pub fn show_main_window(window: tauri::WebviewWindow, state: State<'_, AppState>) {
    let was_visible = window.is_visible().unwrap_or(false);
    if !was_visible {
        let uptime_ms = state.boot_time.elapsed().as_secs_f64() * 1000.0;
        tracing::info!(
            uptime_ms = format_args!("{uptime_ms:.1}"),
            "ipc: show_main_window"
        );
    }
    crate::platform::reveal_and_activate_window(&window);
    trigger_deferred_vault_unlock(window.app_handle(), &window);
}

#[tauri::command]
pub fn sync_window_theme(window: tauri::WebviewWindow, ui_bg: String, is_light: bool) {
    apply_native_window_chrome(&window, &ui_bg, Some(is_light));
}

fn encode_url_query_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CursorOutsideWindowCheck {
    pub outside: bool,
    pub cursor_x: f64,
    pub cursor_y: f64,
}

/// Pure helper checking whether a physical cursor coordinate lies outside a window's outer rect
/// by at least `margin_phys` pixels on any edge.
pub fn is_cursor_outside_rect(
    cursor_x: f64,
    cursor_y: f64,
    win_x: f64,
    win_y: f64,
    win_w: f64,
    win_h: f64,
    margin_phys: f64,
) -> bool {
    cursor_x < win_x - margin_phys
        || cursor_x > win_x + win_w + margin_phys
        || cursor_y < win_y - margin_phys
        || cursor_y > win_y + win_h + margin_phys
}

#[tauri::command]
pub fn check_cursor_outside_window_cmd(
    window: tauri::WebviewWindow,
    margin_px: Option<f64>,
) -> Result<CursorOutsideWindowCheck, FlipErrorPayload> {
    let scale = window.scale_factor().unwrap_or(1.0).max(0.5);
    let cursor = window
        .cursor_position()
        .map_err(|e| FlipError::Storage(format!("cursor_position failed: {e}")).to_payload())?;
    let outer_pos = window
        .outer_position()
        .map_err(|e| FlipError::Storage(format!("outer_position failed: {e}")).to_payload())?;
    let outer_size = window
        .outer_size()
        .map_err(|e| FlipError::Storage(format!("outer_size failed: {e}")).to_payload())?;

    let margin_logical = margin_px.unwrap_or(24.0).clamp(0.0, 200.0);
    let outside = is_cursor_outside_rect(
        cursor.x,
        cursor.y,
        outer_pos.x as f64,
        outer_pos.y as f64,
        outer_size.width as f64,
        outer_size.height as f64,
        margin_logical * scale,
    );

    Ok(CursorOutsideWindowCheck {
        outside,
        cursor_x: cursor.x / scale,
        cursor_y: cursor.y / scale,
    })
}

/// Spawn a secondary flip window (either a fresh local terminal window or zero-disconnect
/// attachment to an existing live `detach_session_id` in `SessionManager`).
pub fn spawn_secondary_window(
    app: &AppHandle,
    store: &Store,
    sessions: &SessionManager,
    detach_session_id: Option<String>,
    title: Option<String>,
    pos_x: Option<f64>,
    pos_y: Option<f64>,
) -> FlipResult<String> {
    let label = format!("win-{}", flip_core::store::new_uuid_v7());

    let mut qs = vec!["windowMode=secondary".to_string()];
    if let Some(ref sid) = detach_session_id
        && !sid.trim().is_empty()
    {
        qs.push(format!(
            "detachSession={}",
            encode_url_query_value(sid.trim())
        ));
    }
    if let Some(ref ttl) = title
        && !ttl.trim().is_empty()
    {
        qs.push(format!(
            "detachTitle={}",
            encode_url_query_value(ttl.trim())
        ));
    }

    let url = tauri::WebviewUrl::App(PathBuf::from(format!("index.html?{}", qs.join("&"))));
    let win_title = title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("flip — {s}"))
        .unwrap_or_else(|| "Flip".to_string());

    let mut builder = tauri::WebviewWindowBuilder::new(app, &label, url)
        .title(&win_title)
        .inner_size(1140.0, 740.0)
        .min_inner_size(760.0, 480.0)
        .visible(false)
        .resizable(true);

    if let (Some(x), Some(y)) = (pos_x, pos_y)
        && x.is_finite()
        && y.is_finite()
    {
        builder = builder.position(x, y);
    }

    #[cfg(target_os = "macos")]
    {
        builder = builder
            .title_bar_style(tauri::TitleBarStyle::Overlay)
            .hidden_title(true)
            .accept_first_mouse(true);
    }

    let win = builder
        .build()
        .map_err(|e| FlipError::Storage(format!("failed to create window: {e}")))?;

    if let Some(ref sid) = detach_session_id
        && !sid.trim().is_empty()
    {
        let _ = sessions.transfer_session_owner(sid.trim(), &label);
    }

    let saved_bg = store
        .get_settings()
        .ok()
        .and_then(|cfg| {
            let themes = store.list_themes().ok()?;
            themes
                .into_iter()
                .find(|t| t.id == cfg.appearance.theme_id)
                .map(|t| t.colors.ui_bg)
        })
        .unwrap_or_else(|| "#0c0d10".to_string());
    apply_native_window_chrome(&win, &saved_bg, None);

    let win_fallback = win.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        if !win_fallback.is_visible().unwrap_or(true) {
            crate::platform::reveal_and_activate_window(&win_fallback);
        }
    });

    Ok(label)
}

#[tauri::command]
pub fn open_new_window_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    detach_session_id: Option<String>,
    title: Option<String>,
    x: Option<f64>,
    y: Option<f64>,
) -> Result<String, FlipErrorPayload> {
    spawn_secondary_window(
        &app,
        &state.store,
        &state.sessions,
        detach_session_id,
        title,
        x,
        y,
    )
    .map_err(map_err)
}

#[tauri::command]
pub fn save_live_window_layout(
    seq: u64,
    layout_json: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<LiveWindowLayoutSaveResult, FlipErrorPayload> {
    state
        .sessions
        .save_live_window_layout(window.label(), seq, &layout_json)
        .map_err(map_err)
}

#[tauri::command]
pub fn get_live_window_layout(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> LiveWindowLayoutSnapshot {
    state.sessions.get_live_window_layout(window.label())
}

// =========================================================================
// CLI Installation, Code Signing Diagnostics & Signed Update Check (V1)
// =========================================================================

#[tauri::command]
pub async fn get_cli_install_status_cmd() -> Result<CliInstallStatus, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(get_cli_install_status)
        .await
        .map_err(|e| FlipError::Storage(format!("task join error: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub async fn install_cli_entry_cmd(
    scope: CliInstallScope,
    exe_override: Option<String>,
) -> Result<CliInstallStatus, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(move || {
        let ov = exe_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        install_cli_entry(scope, ov.as_deref())
    })
    .await
    .map_err(|e| FlipError::Storage(format!("task join error: {e}")).to_payload())?
    .map_err(map_err)
}

#[tauri::command]
pub async fn uninstall_cli_entry_cmd(
    scope: CliInstallScope,
) -> Result<CliInstallStatus, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(move || uninstall_cli_entry(scope))
        .await
        .map_err(|e| FlipError::Storage(format!("task join error: {e}")).to_payload())?
        .map_err(map_err)
}

#[tauri::command]
pub async fn check_for_updates_cmd(
    endpoint_override: Option<String>,
    public_key_override: Option<String>,
    state: State<'_, AppState>,
) -> Result<UpdateCheckResult, FlipErrorPayload> {
    let store = Arc::clone(&state.store);
    let cfg = store.get_settings().map_err(map_err)?;
    let endpoint = endpoint_override
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cfg.updates.endpoint_url.clone());
    let pubkey = public_key_override
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cfg.updates.public_key.clone());
    let skipped = cfg.updates.skipped_version.clone();

    let result = check_for_updates_async(
        &endpoint,
        &pubkey,
        env!("CARGO_PKG_VERSION"),
        skipped.as_deref(),
    )
    .await
    .map_err(map_err)?;

    if let Ok(mut latest_cfg) = store.get_settings() {
        latest_cfg.updates.last_checked_at = Some(result.checked_at.clone());
        latest_cfg.updates.last_known_version = Some(result.latest_version.clone());
        let _ = store.save_settings(&latest_cfg);
    }

    Ok(result)
}

#[tauri::command]
pub async fn download_verified_update_cmd(
    endpoint_override: Option<String>,
    public_key_override: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UpdateDownloadResult, FlipErrorPayload> {
    let cfg = state.store.get_settings().map_err(map_err)?;
    let endpoint = endpoint_override
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cfg.updates.endpoint_url.clone());
    let pubkey = public_key_override
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cfg.updates.public_key.clone());

    state.update_cancel.store(false, Ordering::Release);
    let cancel = Arc::clone(&state.update_cancel);
    let app_c = app.clone();
    download_verified_update_async(&endpoint, &pubkey, None, Some(cancel), move |progress| {
        let _ = app_c.emit("update_download_progress", &progress);
    })
    .await
    .map_err(map_err)
}

#[tauri::command]
pub fn cancel_update_download_cmd(state: State<'_, AppState>) {
    state.update_cancel.store(true, Ordering::Release);
}

#[tauri::command]
pub async fn install_verified_update_cmd(
    dmg_path: String,
) -> Result<UpdateInstallResult, FlipErrorPayload> {
    let trimmed = dmg_path.trim().to_string();
    if trimmed.is_empty() {
        return Err(FlipError::InvalidArgument("dmgPath must not be empty".into()).to_payload());
    }
    tauri::async_runtime::spawn_blocking(move || {
        install_verified_update_macos(&PathBuf::from(trimmed))
    })
    .await
    .map_err(|e| FlipError::Storage(format!("install task join error: {e}")).to_payload())?
    .map_err(map_err)
}

#[tauri::command]
pub fn confirm_app_exit(
    quit: bool,
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, AppState>,
) {
    if let Ok(size) = window.inner_size()
        && let Ok(pos) = window.outer_position()
        && size.width >= 760
        && size.height >= 480
    {
        let geo = flip_core::store::settings::WindowGeometry {
            x: pos.x,
            y: pos.y,
            width: size.width,
            height: size.height,
            maximized: window.is_maximized().unwrap_or(false),
        };
        let _ = state.store.save_window_geometry(&geo);
    }
    state.allow_exit.store(true, Ordering::SeqCst);
    if quit {
        app.exit(0);
    } else {
        let _ = window.close();
    }
}

#[tauri::command]
pub fn reveal_in_finder_cmd(path: String) -> Result<(), FlipErrorPayload> {
    let p = PathBuf::from(path.trim());
    if !p.exists() {
        return Err(FlipError::InvalidArgument("target path does not exist".into()).to_payload());
    }
    crate::platform::reveal_in_file_manager(&p)
}

#[cfg(test)]
mod tests {
    use super::is_cursor_outside_rect;

    #[test]
    fn cursor_outside_rect_respects_margin_and_negative_monitors() {
        // Window at (200, 100), size 1200x740, margin 48px
        assert!(!is_cursor_outside_rect(
            600.0, 400.0, 200.0, 100.0, 1200.0, 740.0, 48.0
        ));
        // Slight overshoot within margin should NOT tear off
        assert!(!is_cursor_outside_rect(
            170.0, 400.0, 200.0, 100.0, 1200.0, 740.0, 48.0
        ));
        assert!(!is_cursor_outside_rect(
            600.0, 70.0, 200.0, 100.0, 1200.0, 740.0, 48.0
        ));
        // Clearly dragged outside any edge -> tear off
        assert!(is_cursor_outside_rect(
            100.0, 400.0, 200.0, 100.0, 1200.0, 740.0, 48.0
        ));
        assert!(is_cursor_outside_rect(
            1500.0, 400.0, 200.0, 100.0, 1200.0, 740.0, 48.0
        ));
        assert!(is_cursor_outside_rect(
            600.0, 20.0, 200.0, 100.0, 1200.0, 740.0, 48.0
        ));
        assert!(is_cursor_outside_rect(
            600.0, 920.0, 200.0, 100.0, 1200.0, 740.0, 48.0
        ));
        // Negative X secondary monitor to the left of primary display
        assert!(is_cursor_outside_rect(
            -300.0, 300.0, 200.0, 100.0, 1200.0, 740.0, 48.0
        ));
        assert!(!is_cursor_outside_rect(
            -500.0, 300.0, -1000.0, 100.0, 1200.0, 740.0, 48.0
        ));
    }
}
