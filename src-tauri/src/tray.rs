use std::sync::atomic::Ordering;

use tauri::menu::{Menu, MenuBuilder, MenuItemBuilder, SubmenuBuilder};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager};

use crate::commands::{AppState, count_active_protected_work};

pub const TRAY_ID: &str = "flip-tray";

/// Shared quit flow honoring `confirm_on_close` for both Cmd+Q native menu and Tray Quit.
pub fn handle_request_quit(app: &AppHandle) {
    let state = app.state::<AppState>();
    let confirm_enabled = state
        .store
        .get_settings()
        .map(|s| s.terminal.confirm_on_close)
        .unwrap_or(true);
    let (active_ssh, active_tunnels) = count_active_protected_work(&state);
    if confirm_enabled
        && !state.allow_exit.load(Ordering::SeqCst)
        && (active_ssh > 0 || active_tunnels > 0)
    {
        if let Some(win) = app.get_webview_window("main") {
            crate::platform::reveal_and_activate_window(&win);
        }
        let _ = app.emit_to(
            "main",
            "confirm_close_requested",
            serde_json::json!({
                "activeSshCount": active_ssh,
                "activeTunnelCount": active_tunnels,
                "isQuit": true,
            }),
        );
    } else {
        if let Some(win) = app.get_webview_window("main")
            && let Some(geo) = crate::capture_window_geometry(&win)
        {
            let _ = state.store.save_window_geometry(&geo);
        }
        state.allow_exit.store(true, Ordering::SeqCst);
        app.exit(0);
    }
}

fn show_main_window_now(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        crate::platform::reveal_and_activate_window(&win);
    }
}

fn build_tray_menu(
    app: &AppHandle,
    active_ssh: usize,
    active_tunnels: usize,
    pending_approvals: usize,
    favorites: &[(String, String)],
) -> tauri::Result<Menu<tauri::Wry>> {
    let mut builder = MenuBuilder::new(app)
        .item(&MenuItemBuilder::with_id("tray_show_window", "Show Flip Window").build(app)?)
        .separator()
        .item(
            &MenuItemBuilder::with_id(
                "tray_status_summary",
                format!(
                    "SSH: {active_ssh}  ·  Tunnels: {active_tunnels}  ·  Approvals: {pending_approvals}"
                ),
            )
            .enabled(false)
            .build(app)?,
        );

    if pending_approvals > 0 {
        builder = builder.item(
            &MenuItemBuilder::with_id(
                "tray_open_ai_ops",
                format!("Review Pending Approvals ({pending_approvals})…"),
            )
            .build(app)?,
        );
    }

    if !favorites.is_empty() {
        let mut fav_sub = SubmenuBuilder::new(app, "Favorite Hosts");
        for (host_id, label) in favorites.iter().take(6) {
            fav_sub = fav_sub.item(
                &MenuItemBuilder::with_id(format!("tray_connect_host:{host_id}"), label)
                    .build(app)?,
            );
        }
        builder = builder.item(&fav_sub.build()?);
    }

    builder = builder
        .separator()
        .item(&MenuItemBuilder::with_id("tray_quit", "Quit Flip").build(app)?);

    builder.build()
}

/// Synchronize the optional menu-bar tray icon with current settings and runtime status.
/// When `keep_alive_in_tray` is `false` (default), removes any active tray icon so there is zero footprint.
pub fn sync_tray(app: &AppHandle) {
    let state = app.state::<AppState>();
    let keep_alive = state
        .store
        .get_settings()
        .map(|s| s.terminal.keep_alive_in_tray)
        .unwrap_or(false);
    state
        .keep_alive_in_tray
        .store(keep_alive, Ordering::Relaxed);

    if !keep_alive {
        let _ = app.remove_tray_by_id(TRAY_ID);
        return;
    }

    let (active_ssh, active_tunnels) = count_active_protected_work(&state);
    let pending_approvals = state.mcp.list_pending_approvals().items.len();
    let favorites: Vec<(String, String)> =
        state.store.list_favorite_host_labels().unwrap_or_default();

    let Ok(menu) = build_tray_menu(
        app,
        active_ssh,
        active_tunnels,
        pending_approvals,
        &favorites,
    ) else {
        return;
    };

    let tooltip = format!(
        "Flip — SSH: {active_ssh} · Tunnels: {active_tunnels} · Pending Approvals: {pending_approvals}"
    );
    #[cfg(target_os = "macos")]
    let title_badge = if pending_approvals > 0 {
        format!(" {pending_approvals}")
    } else {
        String::new()
    };

    if let Some(existing) = app.tray_by_id(TRAY_ID) {
        let _ = existing.set_menu(Some(menu));
        let _ = existing.set_tooltip(Some(tooltip));
        #[cfg(target_os = "macos")]
        let _ = existing.set_title(Some(title_badge));
        let _ = existing.set_visible(true);
        return;
    }

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip(&tooltip)
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(|app_handle, event| {
            let id = event.id().as_ref();
            if id == "tray_show_window" {
                show_main_window_now(app_handle);
            } else if id == "tray_open_ai_ops" {
                show_main_window_now(app_handle);
                let _ = app_handle.emit_to("main", "menu_action", "open_ai_ops");
            } else if let Some(host_id) = id.strip_prefix("tray_connect_host:") {
                show_main_window_now(app_handle);
                let _ =
                    app_handle.emit_to("main", "menu_action", format!("connect_host:{host_id}"));
            } else if id == "tray_quit" {
                handle_request_quit(app_handle);
            }
        });

    #[cfg(not(target_os = "macos"))]
    {
        use tauri::tray::{MouseButton, MouseButtonState, TrayIconEvent};
        builder = builder.on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window_now(tray.app_handle());
            }
        });
    }

    #[cfg(target_os = "macos")]
    {
        builder = builder.title(&title_badge);
    }

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    if let Err(e) = builder.build(app) {
        tracing::warn!("failed to create menu-bar tray icon: {e}");
    }
}

/// Fast path for event loops: checks cached `AtomicBool` (zero SQLite hit) and debounces
/// tray rebuilds over a 150ms window so burst session/PF/MCP events coalesce into one refresh.
pub fn refresh_tray_if_enabled(app: &AppHandle) {
    let state = app.state::<AppState>();
    if !state.keep_alive_in_tray.load(Ordering::Relaxed) {
        return;
    }
    let seq = state.tray_refresh_seq.fetch_add(1, Ordering::AcqRel) + 1;
    let seq_counter = std::sync::Arc::clone(&state.tray_refresh_seq);
    let keep_alive_flag = std::sync::Arc::clone(&state.keep_alive_in_tray);
    let app_clone = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        if seq_counter.load(Ordering::Acquire) != seq || !keep_alive_flag.load(Ordering::Relaxed) {
            return;
        }
        let app_for_main = app_clone.clone();
        let _ = app_clone.run_on_main_thread(move || {
            sync_tray(&app_for_main);
        });
    });
}
