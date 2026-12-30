#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod media_preview;
mod platform;
mod tray;

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use flip_core::cli::{CliOutcome, default_keychain_backend, try_dispatch_early};
use flip_core::k8s::{KubeLogStreamManager, KubePortForwardManager};
use flip_core::mcp::control::McpRuntime;
use flip_core::paths::{AdvisoryLock, FlipPaths, set_mode_0600};
use flip_core::pf::PortForwardManager;
use flip_core::recording::{enforce_recording_retention, recover_orphaned_recordings};
use flip_core::recovery::{RecoveryOrchestrator, RecoveryTrigger};
use flip_core::session::{SessionManager, SessionState};
use flip_core::sftp::SftpManager;
use flip_core::store::Store;
use flip_core::store::settings::WindowGeometry;
use flip_core::tmux_cc::TmuxControlManager;
use tauri::menu::{MenuBuilder, MenuItemBuilder, PredefinedMenuItem, SubmenuBuilder};
use tauri::{Emitter, Manager, PhysicalPosition, PhysicalSize, RunEvent, WindowEvent};
use tracing_subscriber::EnvFilter;

use crate::commands::{AppState, count_active_protected_work, list_webkit_pids_and_rss};

fn restore_window_geometry(win: &tauri::WebviewWindow, store: &Store) {
    let Ok(Some(geo)) = store.load_window_geometry() else {
        return;
    };
    let width = geo.width.clamp(760, 7680);
    let height = geo.height.clamp(480, 4320);

    // Multi-monitor safety check: ensure the saved top-left / center falls inside a connected display
    let valid_position = win
        .available_monitors()
        .ok()
        .map(|monitors| {
            if monitors.is_empty() {
                return false;
            }
            let cx = geo.x.saturating_add((width / 2) as i32);
            let cy = geo.y.saturating_add(60);
            monitors.iter().any(|m| {
                let mp = m.position();
                let ms = m.size();
                cx >= mp.x
                    && cx <= mp.x.saturating_add(ms.width as i32)
                    && cy >= mp.y
                    && cy <= mp.y.saturating_add(ms.height as i32)
            })
        })
        .unwrap_or(false);

    if geo.maximized {
        let _ = win.maximize();
    } else {
        let _ = win.set_size(PhysicalSize::new(width, height));
        if valid_position {
            let _ = win.set_position(PhysicalPosition::new(geo.x, geo.y));
        }
    }
}

pub(crate) fn capture_window_geometry(win: &tauri::WebviewWindow) -> Option<WindowGeometry> {
    let maximized = win.is_maximized().unwrap_or(false);
    let size = win.inner_size().ok()?;
    let pos = win.outer_position().ok()?;
    if size.width < 760 || size.height < 480 {
        return None;
    }
    Some(WindowGeometry {
        x: pos.x,
        y: pos.y,
        width: size.width,
        height: size.height,
        maximized,
    })
}

fn build_native_menu(app: &tauri::AppHandle) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    let app_menu = SubmenuBuilder::new(app, "Flip")
        .item(&PredefinedMenuItem::about(app, Some("About Flip"), None)?)
        .separator()
        .item(&MenuItemBuilder::with_id("open_settings", "Settings…").build(app)?)
        .item(&MenuItemBuilder::with_id("check_updates", "Check for Updates…").build(app)?)
        .separator()
        .item(&PredefinedMenuItem::services(app, None)?)
        .separator()
        .item(&PredefinedMenuItem::hide(app, None)?)
        .item(&PredefinedMenuItem::hide_others(app, None)?)
        .item(&PredefinedMenuItem::show_all(app, None)?)
        .separator()
        .item(
            &MenuItemBuilder::with_id("request_quit", "Quit Flip")
                .accelerator("CmdOrCtrl+Q")
                .build(app)?,
        )
        .build()?;

    let file_menu = SubmenuBuilder::new(app, "File")
        .item(&MenuItemBuilder::with_id("new_tab", "New Tab").build(app)?)
        .item(
            &MenuItemBuilder::with_id("new_window", "New Window")
                .accelerator("CmdOrCtrl+Shift+N")
                .build(app)?,
        )
        .item(
            &MenuItemBuilder::with_id("reopen_closed_tab", "Reopen Closed Tab")
                .accelerator("CmdOrCtrl+Shift+T")
                .build(app)?,
        )
        .separator()
        .item(&MenuItemBuilder::with_id("split_right", "Split Right").build(app)?)
        .item(&MenuItemBuilder::with_id("split_down", "Split Down").build(app)?)
        .separator()
        .item(&MenuItemBuilder::with_id("close_pane", "Close Pane / Tab").build(app)?)
        .build()?;

    let edit_menu = SubmenuBuilder::new(app, "Edit")
        .item(&PredefinedMenuItem::undo(app, None)?)
        .item(&PredefinedMenuItem::redo(app, None)?)
        .separator()
        .item(&PredefinedMenuItem::cut(app, None)?)
        .item(&PredefinedMenuItem::copy(app, None)?)
        .item(&PredefinedMenuItem::paste(app, None)?)
        .item(&PredefinedMenuItem::select_all(app, None)?)
        .separator()
        .item(&MenuItemBuilder::with_id("find", "Find in Terminal…").build(app)?)
        .item(
            &MenuItemBuilder::with_id("clear_buffer", "Clear Terminal Buffer")
                .accelerator("CmdOrCtrl+Shift+K")
                .build(app)?,
        )
        .build()?;

    let view_menu = SubmenuBuilder::new(app, "View")
        .item(&MenuItemBuilder::with_id("command_palette", "Command Palette…").build(app)?)
        .item(
            &MenuItemBuilder::with_id("open_ai_assistant", "AI Assistant…")
                .accelerator("CmdOrCtrl+I")
                .build(app)?,
        )
        .item(&MenuItemBuilder::with_id("toggle_sidebar", "Toggle Sidebar").build(app)?)
        .separator()
        .item(
            &MenuItemBuilder::with_id("zoom_in", "Zoom In")
                .accelerator("CmdOrCtrl+=")
                .build(app)?,
        )
        .item(
            &MenuItemBuilder::with_id("zoom_out", "Zoom Out")
                .accelerator("CmdOrCtrl+-")
                .build(app)?,
        )
        .item(
            &MenuItemBuilder::with_id("zoom_reset", "Actual Size")
                .accelerator("CmdOrCtrl+0")
                .build(app)?,
        )
        .separator()
        .item(&MenuItemBuilder::with_id("zoom_pane", "Zoom / Restore Pane").build(app)?)
        .item(&MenuItemBuilder::with_id("reload_webview", "Reload Window UI").build(app)?)
        .item(&PredefinedMenuItem::fullscreen(app, None)?)
        .build()?;

    let window_menu = SubmenuBuilder::new(app, "Window")
        .item(&PredefinedMenuItem::minimize(app, None)?)
        .item(&PredefinedMenuItem::maximize(app, None)?)
        .separator()
        .item(&MenuItemBuilder::with_id("prev_tab", "Previous Tab").build(app)?)
        .item(&MenuItemBuilder::with_id("next_tab", "Next Tab").build(app)?)
        .separator()
        .item(
            &MenuItemBuilder::with_id("close_window", "Close Window")
                .accelerator("CmdOrCtrl+Shift+W")
                .build(app)?,
        )
        .build()?;

    let help_menu = SubmenuBuilder::new(app, "Help")
        .item(&MenuItemBuilder::with_id("open_history", "Command History…").build(app)?)
        .item(&MenuItemBuilder::with_id("open_app_updates", "App Signing & CLI Setup…").build(app)?)
        .build()?;

    MenuBuilder::new(app)
        .items(&[
            &app_menu,
            &file_menu,
            &edit_menu,
            &view_menu,
            &window_menu,
            &help_menu,
        ])
        .build()
}

fn init_logging(paths: &FlipPaths) {
    let log_path = paths.logs_dir.join("flip.log");
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .ok();
    let _ = set_mode_0600(&log_path);

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if let Some(f) = file {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(f))
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    }
}

fn main() {
    // CRITICAL (§6.10): Single-binary early CLI dispatch BEFORE AppKit / Tauri initializes.
    if let CliOutcome::Exit(code) = try_dispatch_early() {
        std::process::exit(code);
    }

    let baseline_webkit_pids: HashSet<u32> =
        if std::env::var("FLIP_M1_SMOKE").ok().as_deref() == Some("1") {
            list_webkit_pids_and_rss()
                .into_iter()
                .map(|(pid, _)| pid)
                .collect()
        } else {
            HashSet::new()
        };
    let boot_time = Instant::now();

    let paths = FlipPaths::resolve().expect("failed to resolve flip data directory");
    paths
        .ensure_dirs()
        .expect("failed to initialize flip data directories");
    init_logging(&paths);
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        data_dir = %paths.data_dir.display(),
        "flip GUI starting"
    );

    let lock = match AdvisoryLock::try_acquire(&paths.lock_path) {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("Cannot acquire Flip data lock: {e}");
            eprintln!("Flip cannot open this data directory: {e}");
            std::process::exit(1);
        }
    };

    let keychain = default_keychain_backend();
    // Defer macOS Keychain access until after NSApplication + main window are visible on screen
    // so any SecurityAgent password prompt floats above Flip and natively returns focus to Flip.
    let store = Arc::new(
        Store::open_deferred_vault(&paths, keychain).expect("failed to open flip SQLite store"),
    );
    let ssh_pool = Arc::new(flip_core::ssh::pool::SshTransportPool::new());
    let sessions = Arc::new(SessionManager::new());
    sessions.set_transport_pool(Arc::clone(&ssh_pool));
    if let Err(e) = sessions.configure_shell_integration(Arc::clone(&store), &paths.data_dir) {
        tracing::warn!("failed to initialize local shell integration scripts: {e}");
    }
    // Recover any crash-orphaned 'recording' rows and enforce retention policy on startup (§6.10)
    if let Ok(rec_count) = recover_orphaned_recordings(&store, &paths.data_dir)
        && rec_count > 0
    {
        tracing::info!(
            recovered = rec_count,
            "marked orphaned recordings as incomplete"
        );
    }
    if let Ok(cfg) = store.get_settings() {
        let _ = enforce_recording_retention(&store, &paths.data_dir, &cfg.recording);
    }
    let sftp = Arc::new(SftpManager::new());
    sftp.set_transport_pool(Arc::clone(&ssh_pool));
    sftp.set_data_dir(paths.data_dir.clone());
    // v0.3 M5: Best-effort local GC of expired SFTP download staging parts (7-day TTL)
    if let Ok(cleaned) = SftpManager::gc_expired_local_checkpoints(&store)
        && cleaned > 0
    {
        tracing::info!(cleaned, "cleaned expired local SFTP resume checkpoints");
    }
    let pf = Arc::new(PortForwardManager::new());
    pf.set_transport_pool(Arc::clone(&ssh_pool));
    let kube_pf = Arc::new(KubePortForwardManager::new());
    let kube_logs = Arc::new(KubeLogStreamManager::new());
    let tmux_cc = Arc::new(TmuxControlManager::new());
    let recovery = Arc::new(RecoveryOrchestrator::new(
        Arc::clone(&store),
        Arc::clone(&sessions),
        Arc::clone(&sftp),
        Arc::clone(&pf),
    ));
    let mcp = McpRuntime::new(
        Arc::clone(&store),
        paths.data_dir.clone(),
        Arc::clone(&sessions),
        Arc::clone(&sftp),
        Arc::clone(&pf),
    );
    let cluster = mcp.cluster();

    let store_boot = Arc::clone(&store);
    let initial_settings = store.get_settings().unwrap_or_default();
    let initial_keep_alive_in_tray = initial_settings.terminal.keep_alive_in_tray;
    let initial_global_hotkey = initial_settings.terminal.global_hotkey.clone();
    let initial_quake_mode = initial_settings.terminal.quake_mode;
    let initial_open_urls: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| flip_core::cli::is_ssh_launch_url(arg))
        .take(8)
        .collect();
    let allow_exit = Arc::new(AtomicBool::new(false));
    let keep_alive_in_tray = Arc::new(AtomicBool::new(initial_keep_alive_in_tray));
    let tray_refresh_seq = Arc::new(AtomicU64::new(0));
    let geo_save_seq = Arc::new(AtomicU64::new(0));
    let ai_gate = Arc::new(flip_core::ai::AiOutboundGate::new());
    let media_previews = Arc::new(media_preview::MediaPreviewStore::new());
    let media_previews_proto = Arc::clone(&media_previews);
    let state = AppState {
        boot_time,
        baseline_webkit_pids,
        paths,
        _lock: lock,
        store,
        sessions: Arc::clone(&sessions),
        sftp: Arc::clone(&sftp),
        pf: Arc::clone(&pf),
        kube_pf: Arc::clone(&kube_pf),
        kube_logs: Arc::clone(&kube_logs),
        tmux_cc: Arc::clone(&tmux_cc),
        recovery: Arc::clone(&recovery),
        mcp: Arc::clone(&mcp),
        cluster: Arc::clone(&cluster),
        ai_gate: Arc::clone(&ai_gate),
        media_previews: Arc::clone(&media_previews),
        allow_exit: Arc::clone(&allow_exit),
        keep_alive_in_tray: Arc::clone(&keep_alive_in_tray),
        tray_refresh_seq: Arc::clone(&tray_refresh_seq),
        update_cancel: Arc::new(AtomicBool::new(false)),
        deferred_vault_started: Arc::new(AtomicBool::new(false)),
        pending_open_urls: Arc::new(std::sync::Mutex::new(initial_open_urls)),
    };

    let app = tauri::Builder::default()
        .register_uri_scheme_protocol("flip-preview", move |ctx, request| {
            media_preview::handle_media_preview_request(
                &media_previews_proto,
                &request,
                Some(ctx.webview_label()),
            )
        })
        .manage(state)
        .menu(build_native_menu)
        .on_menu_event(|app, event| {
            let id = event.id().as_ref();
            let focused_win = app
                .webview_windows()
                .into_values()
                .find(|w| w.is_focused().unwrap_or(false))
                .or_else(|| app.get_webview_window("main"));

            if id == "new_window" {
                let state = app.state::<AppState>();
                let _ = commands::spawn_secondary_window(
                    app,
                    &state.store,
                    &state.sessions,
                    None,
                    None,
                    None,
                    None,
                );
                return;
            }
            if id == "close_window" {
                if let Some(win) = focused_win {
                    let _ = win.close();
                }
                return;
            }
            if id == "request_quit" {
                tray::handle_request_quit(app);
                return;
            }
            if let Some(win) = focused_win {
                let _ = app.emit_to(win.label(), "menu_action", id);
            } else {
                let _ = app.emit("menu_action", id);
            }
        })
        .on_window_event(move |window, event| {
            match event {
                WindowEvent::Resized(_) | WindowEvent::Moved(_) => {
                    if window.label() != "main" {
                        return;
                    }
                    let seq = geo_save_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let seq_ref = Arc::clone(&geo_save_seq);
                    let app_handle = window.app_handle().clone();
                    tauri::async_runtime::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(450)).await;
                        if seq_ref.load(Ordering::SeqCst) != seq {
                            return;
                        }
                        if let Some(win) = app_handle.get_webview_window("main")
                            && let Some(geo) = capture_window_geometry(&win)
                        {
                            let state = app_handle.state::<AppState>();
                            let _ = state.store.save_window_geometry(&geo);
                        }
                    });
                }
                WindowEvent::CloseRequested { api, .. } => {
                    // Secondary windows close independently without triggering app-wide exit guards.
                    if window.label() != "main" {
                        return;
                    }
                    let app_handle = window.app_handle();
                    let state = app_handle.state::<AppState>();
                    if let Some(win) = app_handle.get_webview_window("main")
                        && let Some(geo) = capture_window_geometry(&win)
                    {
                        let _ = state.store.save_window_geometry(&geo);
                    }
                    if state.allow_exit.load(Ordering::SeqCst) {
                        return;
                    }
                    let term_cfg = state
                        .store
                        .get_settings()
                        .map(|s| s.terminal)
                        .unwrap_or_default();
                    if term_cfg.keep_alive_in_tray {
                        api.prevent_close();
                        if term_cfg.close_private_on_hide {
                            let closed_sess = state.sessions.close_private_sessions();
                            let closed_sftp = state.sftp.close_private_sessions();
                            if closed_sess > 0 || closed_sftp > 0 {
                                tracing::info!(
                                    closed_private_sessions = closed_sess,
                                    closed_private_sftp = closed_sftp,
                                    "closed active private sessions upon hiding main window to tray"
                                );
                            }
                        }
                        let _ = window.hide();
                        tray::sync_tray(app_handle);
                        return;
                    }
                    let confirm_enabled = term_cfg.confirm_on_close;
                    let (active_ssh, active_tunnels) = count_active_protected_work(&state);
                    if confirm_enabled && (active_ssh > 0 || active_tunnels > 0) {
                        api.prevent_close();
                        let _ = app_handle.emit_to(
                            "main",
                            "confirm_close_requested",
                            serde_json::json!({
                                "activeSshCount": active_ssh,
                                "activeTunnelCount": active_tunnels,
                                "isQuit": false,
                            }),
                        );
                    }
                }
                WindowEvent::Destroyed => {
                    let state = window.app_handle().state::<AppState>();
                    state.media_previews.release_for_window(window.label());
                    state.sessions.mark_window_closed(window.label());
                    if window.label() != "main" {
                        for cc in state.tmux_cc.list() {
                            if cc.owner_window.as_deref() == Some(window.label()) {
                                state.tmux_cc.detach(&cc.cc_id);
                            }
                        }
                        let closed = state.sessions.close_sessions_for_window(window.label());
                        if closed > 0 {
                            tracing::info!(
                                window = window.label(),
                                closed_sessions = closed,
                                "closed sessions owned by destroyed secondary window"
                            );
                        }
                    }
                }
                _ => {}
            }
        })
        .setup(move |app| {
            // Pre-paint native NSWindow + WKWebView background to the user's saved theme AND restore
            // saved window geometry BEFORE show() so cold start has zero white flash and zero jump.
            if let Some(win) = app.get_webview_window("main") {
                restore_window_geometry(&win, &store_boot);
                let saved_bg = store_boot
                    .get_settings()
                    .ok()
                    .and_then(|cfg| {
                        let themes = store_boot.list_themes().ok()?;
                        themes
                            .into_iter()
                            .find(|t| t.id == cfg.appearance.theme_id)
                            .map(|t| t.colors.ui_bg)
                    })
                    .unwrap_or_else(|| "#0c0d10".to_string());
                commands::apply_native_window_chrome(&win, &saved_bg, None);

                // Hard fail-safe: guarantee the window still reveals within 1500ms even if WebView fails
                let win_fallback = win.clone();
                let app_fallback = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                    if !win_fallback.is_visible().unwrap_or(true) {
                        tracing::warn!("main window reveal fell back to 1500ms timer");
                        platform::reveal_and_activate_window(&win_fallback);
                        commands::trigger_deferred_vault_unlock(&app_fallback, &win_fallback);
                    }
                });
            }

            // Set macOS Dock & Cmd+Tab icon at runtime so even raw-binary launches show the Flip logo,
            // and disable native macOS WKWebView autocorrect / smart substitutions for Flip's app domain.
            #[cfg(target_os = "macos")]
            {
                use objc2::{AnyThread, MainThreadMarker};
                use objc2_app_kit::{NSApplication, NSImage};
                use objc2_foundation::{NSData, NSString, NSUserDefaults};
                let defaults = NSUserDefaults::standardUserDefaults();
                for key in [
                    "WebAutomaticSpellingCorrectionEnabled",
                    "WebContinuousSpellCheckingEnabled",
                    "WebGrammarCheckingEnabled",
                    "NSAutomaticSpellingCorrectionEnabled",
                    "NSAutomaticCapitalizationEnabled",
                    "NSAutomaticTextReplacementEnabled",
                    "NSAutomaticQuoteSubstitutionEnabled",
                    "NSAutomaticDashSubstitutionEnabled",
                    "NSAutomaticPeriodSubstitutionEnabled",
                ] {
                    defaults.setBool_forKey(false, &NSString::from_str(key));
                }
                if let Some(mtm) = MainThreadMarker::new() {
                    let icon_bytes: &[u8] = include_bytes!("../icons/128x128@2x.png");
                    let data = NSData::with_bytes(icon_bytes);
                    if let Some(img) = NSImage::initWithData(NSImage::alloc(), &data) {
                        let ns_app = NSApplication::sharedApplication(mtm);
                        unsafe {
                            ns_app.setApplicationIconImage(Some(&img));
                        }
                    }
                }
            }

            // Sync optional menu-bar tray icon on startup (no-op unless keep_alive_in_tray is enabled)
            tray::sync_tray(app.handle());

            // Register saved macOS global hotkey / Quake toggle if configured
            if let Err(err) = platform::sync_global_hotkey(
                app.handle(),
                initial_global_hotkey.as_deref(),
                initial_quake_mode,
            ) {
                tracing::warn!(detail = %err.detail, "failed to register saved global hotkey on startup");
            }

            // Unified broadcast forwarder that never dies silently on `RecvError::Lagged`.
            fn spawn_broadcast_forwarder<T, F>(
                name: &'static str,
                mut rx: tokio::sync::broadcast::Receiver<T>,
                resync_handle: Option<(tauri::AppHandle, &'static str)>,
                mut on_item: F,
            ) where
                T: Clone + Send + 'static,
                F: FnMut(T) + Send + 'static,
            {
                tauri::async_runtime::spawn(async move {
                    loop {
                        match rx.recv().await {
                            Ok(ev) => on_item(ev),
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                tracing::warn!(
                                    channel = name,
                                    skipped,
                                    "broadcast receiver lagged; continuing forwarder"
                                );
                                if let Some((ref handle, resync_event)) = resync_handle {
                                    let _ = handle.emit(resync_event, skipped);
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                });
            }

            // 1. Forward session state transitions to UI (decoupled from async PF teardown)
            let handle_ev = app.handle().clone();
            spawn_broadcast_forwarder(
                "session_state_changed",
                sessions.subscribe_events(),
                Some((handle_ev.clone(), "session_state_resync_required")),
                move |ev| {
                    let _ = handle_ev.emit("session_state_changed", ev);
                    tray::refresh_tray_if_enabled(&handle_ev);
                },
            );

            // 1a. Independent PF teardown consumer on session state events so async PF stop/suspend
            //     never blocks UI event emission or other subscribers.
            let handle_pf_reaper = app.handle().clone();
            let sessions_ev = Arc::clone(&sessions);
            let pf_ev = Arc::clone(&pf);
            let mut rx_pf_reaper = sessions.subscribe_events();
            tauri::async_runtime::spawn(async move {
                let mut last_seen_epochs: std::collections::HashMap<String, u64> =
                    std::collections::HashMap::new();
                loop {
                    let ev = match rx_pf_reaper.recv().await {
                        Ok(ev) => ev,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(
                                channel = "session_pf_reaper",
                                skipped,
                                "PF reaper lagged on session events; continuing"
                            );
                            continue;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    };
                    let ev_sid = ev.session_id.clone();
                    let ev_state = ev.state;
                    let ev_epoch = ev.ssh_conn_epoch;
                    let disconnected_info = if matches!(
                        ev_state,
                        SessionState::Exited | SessionState::Failed | SessionState::Closed
                    ) {
                        ev.host_id.clone().map(|hid| (hid, ev_state))
                    } else {
                        None
                    };

                    // v0.6.1 P1-05: Immediately reclaim ONLY this session's ephemeral forwards on
                    // disconnect/exit/close OR ssh_conn_epoch rotation without touching sibling sessions.
                    if matches!(
                        ev_state,
                        SessionState::Exited | SessionState::Failed | SessionState::Closed
                    ) {
                        let stopped = pf_ev
                            .stop_ephemeral_rules_for_session(
                                &ev_sid,
                                "Terminal SSH session disconnected or closed",
                            )
                            .await;
                        if !stopped.is_empty() {
                            let _ = handle_pf_reaper.emit("ephemeral_pf_changed", &ev_sid);
                        }
                        if ev_state == SessionState::Closed {
                            last_seen_epochs.remove(&ev_sid);
                        } else if ev_epoch > 0 {
                            last_seen_epochs.insert(ev_sid.clone(), ev_epoch);
                        }
                    } else if ev_epoch > 0 {
                        let prev = last_seen_epochs.insert(ev_sid.clone(), ev_epoch);
                        if prev.is_some_and(|p| p != ev_epoch) {
                            let stopped = pf_ev
                                .stop_ephemeral_rules_for_session_stale_epochs(
                                    &ev_sid,
                                    ev_epoch,
                                    "Terminal SSH connection epoch rotated",
                                )
                                .await;
                            if !stopped.is_empty() {
                                let _ = handle_pf_reaper.emit("ephemeral_pf_changed", &ev_sid);
                            }
                        }
                    }

                    if let Some((hid, st)) = disconnected_info
                        && !sessions_ev.has_running_ssh_for_host(&hid)
                    {
                        if matches!(st, SessionState::Closed | SessionState::Exited) {
                            pf_ev
                                .stop_rules_for_host(&hid, "Host SSH session closed")
                                .await;
                        } else {
                            pf_ev
                                .suspend_rules_for_host(&hid, "Host SSH session disconnected")
                                .await;
                        }
                    }
                }
            });

            // 1b. Forward unified connection recovery progress & in-place SFTP reconnect events (v0.3 M1)
            let handle_rec = app.handle().clone();
            spawn_broadcast_forwarder(
                "recovery_progress",
                recovery.subscribe_progress(),
                None,
                move |ev| {
                    let _ = handle_rec.emit("recovery_progress", ev);
                },
            );

            let handle_sftp_rec = app.handle().clone();
            spawn_broadcast_forwarder(
                "sftp_reconnected",
                recovery.subscribe_sftp_reconnected(),
                None,
                move |ev| {
                    let _ = handle_sftp_rec.emit("sftp_reconnected", ev);
                },
            );

            // 1c. macOS native NSWorkspace sleep/wake observer -> Rust recovery orchestrator (v0.3 M1)
            #[cfg(target_os = "macos")]
            {
                use std::ptr::NonNull;
                use block2::RcBlock;
                use objc2_app_kit::{
                    NSWorkspace, NSWorkspaceDidWakeNotification, NSWorkspaceWillSleepNotification,
                };
                use objc2_foundation::NSNotification;

                let nc = NSWorkspace::sharedWorkspace().notificationCenter();

                let rec_sleep = Arc::clone(&recovery);
                let sleep_block = RcBlock::new(move |_notif: NonNull<NSNotification>| {
                    tracing::info!("macOS NSWorkspaceWillSleepNotification received");
                    rec_sleep.on_system_will_sleep();
                });
                let sleep_obs = unsafe {
                    nc.addObserverForName_object_queue_usingBlock(
                        Some(NSWorkspaceWillSleepNotification),
                        None,
                        None,
                        &sleep_block,
                    )
                };
                std::mem::forget(sleep_obs);

                let rec_wake = Arc::clone(&recovery);
                let wake_block = RcBlock::new(move |_notif: NonNull<NSNotification>| {
                    tracing::info!(
                        "macOS NSWorkspaceDidWakeNotification received; scheduling recovery in 1500ms"
                    );
                    let epoch = rec_wake.on_system_did_wake();
                    let rec_task = Arc::clone(&rec_wake);
                    tauri::async_runtime::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                        if rec_task.current_wake_epoch() != epoch || rec_task.is_sleeping() {
                            return;
                        }
                        let _ = rec_task
                            .run_recovery(RecoveryTrigger::SystemWake, None)
                            .await;
                    });
                });
                let wake_obs = unsafe {
                    nc.addObserverForName_object_queue_usingBlock(
                        Some(NSWorkspaceDidWakeNotification),
                        None,
                        None,
                        &wake_block,
                    )
                };
                std::mem::forget(wake_obs);
            }

            // 1d. Cross-platform (Linux / Windows) suspend/resume detector -> Rust recovery orchestrator
            #[cfg(not(target_os = "macos"))]
            {
                let rec_wake = Arc::clone(&recovery);
                tauri::async_runtime::spawn(async move {
                    let poll_interval = std::time::Duration::from_secs(5);
                    let mut last_wall = std::time::SystemTime::now();
                    let mut last_mono = std::time::Instant::now();
                    loop {
                        tokio::time::sleep(poll_interval).await;
                        let now_wall = std::time::SystemTime::now();
                        let now_mono = std::time::Instant::now();
                        let wall_delta = now_wall
                            .duration_since(last_wall)
                            .unwrap_or_default();
                        let mono_delta = now_mono.saturating_duration_since(last_mono);
                        last_wall = now_wall;
                        last_mono = now_mono;
                        // Detect OS suspend/hibernate: wall clock jumped >= 20s ahead of monotonic tick
                        if wall_delta > mono_delta.saturating_add(std::time::Duration::from_secs(20))
                        {
                            tracing::info!(
                                "System resume detected via wall-clock gap ({}s vs {}s monotonic); scheduling recovery",
                                wall_delta.as_secs(),
                                mono_delta.as_secs()
                            );
                            rec_wake.on_system_will_sleep();
                            let epoch = rec_wake.on_system_did_wake();
                            let rec_task = Arc::clone(&rec_wake);
                            tauri::async_runtime::spawn(async move {
                                tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                                if rec_task.current_wake_epoch() != epoch
                                    || rec_task.is_sleeping()
                                {
                                    return;
                                }
                                let _ = rec_task
                                    .run_recovery(RecoveryTrigger::SystemWake, None)
                                    .await;
                            });
                        }
                    }
                });
            }

            // 2. Forward live connection logs (already redacted in core)
            let handle_log = app.handle().clone();
            spawn_broadcast_forwarder("connection_log", sessions.subscribe_logs(), None, move |ev| {
                let _ = handle_log.emit("connection_log", ev);
            });

            // 3. Forward interactive HostKey / Auth prompt requests
            let handle_pm = app.handle().clone();
            spawn_broadcast_forwarder(
                "auth_prompt_requested",
                sessions.subscribe_prompts(),
                None,
                move |req| {
                    let _ = handle_pm.emit("auth_prompt_requested", req);
                },
            );

            // 4. Forward Shell Integration events (CWD, CommandBlocks, status)
            let handle_si = app.handle().clone();
            spawn_broadcast_forwarder(
                "shell_event",
                sessions.subscribe_shell_events(),
                None,
                move |ev| {
                    let _ = handle_si.emit("shell_event", ev);
                },
            );

            // 4b. Forward trzsz in-terminal file transfer requests & live progress
            let handle_trzsz_req = app.handle().clone();
            spawn_broadcast_forwarder(
                "trzsz_requested",
                sessions.subscribe_trzsz_requests(),
                None,
                move |req| {
                    let _ = handle_trzsz_req.emit("trzsz_requested", req);
                },
            );

            let handle_trzsz_prog = app.handle().clone();
            spawn_broadcast_forwarder(
                "trzsz_progress",
                sessions.subscribe_trzsz_progress(),
                None,
                move |ev| {
                    let _ = handle_trzsz_prog.emit("trzsz_progress", ev);
                },
            );

            // 5. Forward SFTP transfer progress & external-editor auto-sync updates
            let handle_sftp = app.handle().clone();
            spawn_broadcast_forwarder(
                "sftp_progress",
                sftp.subscribe_progress(),
                None,
                move |ev| {
                    let _ = handle_sftp.emit("sftp_progress", ev);
                },
            );

            let handle_sftp_sync = app.handle().clone();
            spawn_broadcast_forwarder(
                "sftp_edit_sync",
                sftp.subscribe_edit_sync(),
                None,
                move |ev| {
                    let _ = handle_sftp_sync.emit("sftp_edit_sync", ev);
                },
            );

            // 6. Forward Port Forwarding runtime state updates
            let handle_pf = app.handle().clone();
            spawn_broadcast_forwarder(
                "pf_state",
                pf.subscribe_states(),
                Some((handle_pf.clone(), "pf_state_resync_required")),
                move |ev| {
                    let _ = handle_pf.emit("pf_state", ev);
                    tray::refresh_tray_if_enabled(&handle_pf);
                },
            );

            // 7. Start MCP loopback control server (127.0.0.1:0 + atomic 0600 control.json)
            //    and forward interactive approval & MCP-opened session events to UI (§6.16A)
            let mcp_ctrl = Arc::clone(&mcp);
            tauri::async_runtime::spawn(async move {
                match mcp_ctrl.start_control_server().await {
                    Ok(ctrl) => {
                        tracing::info!(port = ctrl.port, "MCP loopback control server ready");
                    }
                    Err(e) => {
                        tracing::warn!("failed to start MCP loopback control server: {e}");
                    }
                }
            });

            let handle_mcp_appr = app.handle().clone();
            let store_mcp_appr = Arc::clone(&store_boot);
            spawn_broadcast_forwarder(
                "mcp_approval_requested",
                mcp.subscribe_approvals(),
                Some((handle_mcp_appr.clone(), "mcp_approval_resync_required")),
                move |req| {
                    let presentation = store_mcp_appr
                        .get_settings()
                        .map(|s| s.mcp.approval_presentation)
                        .unwrap_or_else(|_| "hybrid".into());
                    let should_focus = match presentation.as_str() {
                        "modal" => true,
                        "non_invasive" => false,
                        _ => req.priority == flip_core::mcp::control::McpApprovalPriority::High,
                    };
                    if should_focus
                        && let Some(win) = handle_mcp_appr.get_webview_window("main")
                    {
                        platform::reveal_and_activate_window(&win);
                    }
                    let _ = handle_mcp_appr.emit("mcp_approval_requested", req);
                    tray::refresh_tray_if_enabled(&handle_mcp_appr);
                },
            );

            let handle_mcp_appr_resolved = app.handle().clone();
            spawn_broadcast_forwarder(
                "mcp_approval_resolved",
                mcp.subscribe_approval_resolutions(),
                Some((
                    handle_mcp_appr_resolved.clone(),
                    "mcp_approval_resync_required",
                )),
                move |ev| {
                    let _ = handle_mcp_appr_resolved.emit("mcp_approval_resolved", ev);
                    tray::refresh_tray_if_enabled(&handle_mcp_appr_resolved);
                },
            );

            let handle_mcp_sess = app.handle().clone();
            spawn_broadcast_forwarder(
                "mcp_session_opened",
                mcp.subscribe_mcp_sessions(),
                None,
                move |ev| {
                    if ev.bring_to_front
                        && let Some(win) = handle_mcp_sess.get_webview_window("main")
                    {
                        platform::reveal_and_activate_window(&win);
                    }
                    let _ = handle_mcp_sess.emit("mcp_session_opened", ev);
                },
            );

            let handle_mcp_focus = app.handle().clone();
            spawn_broadcast_forwarder(
                "mcp_focus_session",
                mcp.subscribe_mcp_focus(),
                None,
                move |ev| {
                    if ev.bring_to_front
                        && let Some(win) = handle_mcp_focus.get_webview_window("main")
                    {
                        platform::reveal_and_activate_window(&win);
                    }
                    let _ = handle_mcp_focus.emit("mcp_focus_session", ev);
                },
            );

            let handle_mcp_split = app.handle().clone();
            spawn_broadcast_forwarder(
                "mcp_split_group_opened",
                mcp.subscribe_mcp_split_groups(),
                None,
                move |ev| {
                    if ev.bring_to_front
                        && let Some(win) = handle_mcp_split.get_webview_window("main")
                    {
                        platform::reveal_and_activate_window(&win);
                    }
                    let _ = handle_mcp_split.emit("mcp_split_group_opened", ev);
                },
            );

            // 8. Window-isolated cluster task progress summary stream (v0.4.0 M4):
            //    Strictly emits compact progress summaries ONLY to `ev.owner_window` (zero cross-window
            //    leakage and zero global raw-output broadcast).
            let handle_cluster_prog = app.handle().clone();
            spawn_broadcast_forwarder(
                "cluster_task_progress",
                cluster.subscribe_progress(),
                None,
                move |ev| {
                    let target_win = ev.owner_window.clone();
                    if handle_cluster_prog.get_webview_window(&target_win).is_some() {
                        let _ = handle_cluster_prog.emit_to(
                            &target_win,
                            "cluster_task_progress",
                            ev,
                        );
                    }
                },
            );

            // 9. Phase 3: Forward Kubernetes port-forward status, redacted Pod log chunks,
            //    and window-scoped native `tmux -CC` control-mode state transitions.
            let handle_kube_pf = app.handle().clone();
            spawn_broadcast_forwarder(
                "kube_pf_changed",
                kube_pf.subscribe(),
                None,
                move |ev| {
                    let _ = handle_kube_pf.emit("kube_pf_changed", ev);
                },
            );

            let handle_kube_logs = app.handle().clone();
            spawn_broadcast_forwarder(
                "kube_log_chunk",
                kube_logs.subscribe(),
                None,
                move |ev| {
                    let _ = handle_kube_logs.emit("kube_log_chunk", ev);
                },
            );

            let handle_tmux_cc = app.handle().clone();
            spawn_broadcast_forwarder(
                "tmux_cc_state",
                tmux_cc.subscribe(),
                None,
                move |ev| {
                    if let Some(target_win) = ev.state.owner_window.clone() {
                        if handle_tmux_cc.get_webview_window(&target_win).is_some() {
                            let _ = handle_tmux_cc.emit_to(&target_win, "tmux_cc_state", ev);
                        }
                    } else if !ev.state.private_mode {
                        let _ = handle_tmux_cc.emit("tmux_cc_state", ev);
                    }
                },
            );

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_bootstrap_state,
            commands::save_settings,
            commands::save_workspace,
            commands::unlock_vault_passphrase,
            commands::rotate_vault_kek,
            commands::check_biometric_status_cmd,
            commands::lock_vault_cmd,
            commands::unlock_vault_biometric_cmd,
            commands::take_pending_open_urls_cmd,
            commands::list_groups,
            commands::save_group,
            commands::delete_group,
            commands::list_hosts,
            commands::save_host,
            commands::delete_host,
            commands::resolve_host_config,
            commands::list_identities,
            commands::save_identity,
            commands::delete_identity,
            commands::list_ssh_keys,
            commands::import_ssh_key,
            commands::generate_ssh_key,
            commands::delete_ssh_key,
            commands::list_known_hosts,
            commands::delete_known_host,
            commands::list_host_chains,
            commands::save_host_chain,
            commands::delete_host_chain,
            commands::list_snippets,
            commands::save_snippet,
            commands::delete_snippet,
            commands::preview_ssh_config_import,
            commands::apply_ssh_config_import_cmd,
            commands::create_local_session,
            commands::connect_ssh_session,
            commands::reconnect_ssh_session,
            commands::respond_auth_prompt,
            commands::get_connection_logs,
            commands::session_attach,
            commands::session_detach,
            commands::ack_terminal_output,
            commands::send_terminal_input,
            commands::resize_session,
            commands::close_session,
            commands::list_sessions,
            commands::get_command_blocks,
            commands::get_command_block_detail,
            commands::export_command_block_csv,
            commands::search_live_command_blocks,
            commands::tmux_discover_cmd,
            commands::tmux_create_session_cmd,
            commands::tmux_rename_session_cmd,
            commands::tmux_create_window_cmd,
            commands::tmux_detach_client_cmd,
            commands::tmux_kill_session_cmd,
            commands::tmux_detach_session_cmd,
            commands::complete_session_path,
            commands::stat_session_path,
            commands::read_session_text_preview,
            commands::prepare_session_media_preview,
            commands::release_media_preview,
            commands::release_aux_sftp,
            commands::send_terminal_cd,
            commands::read_local_text_preview,
            commands::open_local_file_safe,
            commands::search_command_history,
            commands::delete_command_history_entry,
            commands::sftp_open,
            commands::sftp_close,
            commands::sftp_list_sessions,
            commands::sftp_list_edits,
            commands::sftp_list_remote,
            commands::sftp_list_local,
            commands::sftp_mkdir,
            commands::sftp_rename,
            commands::sftp_delete,
            commands::sftp_chmod,
            commands::sftp_upload,
            commands::sftp_download,
            commands::sftp_upload_path,
            commands::sftp_download_path,
            commands::sftp_read_text,
            commands::sftp_write_text,
            commands::sftp_set_edit_auto_sync,
            commands::sftp_cancel_transfer,
            commands::sftp_prepare_edit,
            commands::sftp_save_edit,
            commands::sftp_discard_edit,
            commands::list_pf_rules,
            commands::save_pf_rule,
            commands::delete_pf_rule,
            commands::list_pf_states,
            commands::start_pf_rule,
            commands::stop_pf_rule,
            commands::start_ephemeral_local_forward,
            commands::stop_ephemeral_local_forward,
            commands::list_session_ephemeral_forwards,
            commands::start_session_recording,
            commands::stop_session_recording,
            commands::list_session_logs_cmd,
            commands::read_session_log_index_cmd,
            commands::read_session_log_events_cmd,
            commands::export_session_log_asciicast_cmd,
            commands::delete_session_log_cmd,
            commands::rename_session_log_cmd,
            commands::delete_empty_session_logs_cmd,
            commands::upsert_recording_group_cmd,
            commands::list_recording_groups_cmd,
            commands::rename_recording_group_cmd,
            commands::delete_recording_group_cmd,
            commands::export_recording_group_html_cmd,
            commands::preview_export_bundle_cmd,
            commands::export_bundle_cmd,
            commands::export_hosts_list_cmd,
            commands::validate_bundle_cmd,
            commands::preview_import_bundle_cmd,
            commands::import_bundle_cmd,
            commands::list_themes_cmd,
            commands::import_theme_json_cmd,
            commands::delete_custom_theme_cmd,
            commands::export_theme_json_cmd,
            commands::preview_putty_import_cmd,
            commands::apply_putty_import_cmd,
            commands::preview_known_hosts_import_cmd,
            commands::apply_known_hosts_import_cmd,
            commands::list_ssh_certificates_cmd,
            commands::save_ssh_certificate_cmd,
            commands::delete_ssh_certificate_cmd,
            commands::expand_snippet_preview_cmd,
            commands::mcp_get_status_cmd,
            commands::mcp_respond_approval_cmd,
            commands::mcp_list_pending_approvals_cmd,
            commands::mcp_deny_all_pending_approvals_cmd,
            commands::mcp_approve_pending_batch_cmd,
            commands::mcp_list_interactive_leases_cmd,
            commands::mcp_revoke_interactive_lease_cmd,
            commands::mcp_list_clients_cmd,
            commands::mcp_update_client_scopes_cmd,
            commands::mcp_revoke_client_cmd,
            commands::mcp_list_audit_logs_cmd,
            commands::mcp_get_runtime_diff_cmd,
            commands::mcp_clear_audit_logs_cmd,
            commands::mcp_generate_client_config_cmd,
            commands::mcp_inspect_client_configs_cmd,
            commands::mcp_preview_client_config_apply_cmd,
            commands::mcp_apply_client_config_cmd,
            commands::mcp_test_handshake_cmd,
            commands::mcp_list_servers_cmd,
            commands::mcp_save_server_cmd,
            commands::mcp_delete_server_cmd,
            commands::mcp_health_check_server_cmd,
            commands::mcp_export_servers_json_cmd,
            commands::mcp_import_servers_json_cmd,
            commands::list_secret_names_cmd,
            commands::set_named_secret_cmd,
            commands::delete_named_secret_cmd,
            commands::check_mosh_availability_cmd,
            commands::connect_mosh_session_cmd,
            commands::list_ssh_agents_cmd,
            commands::list_ssh_certificate_summaries_cmd,
            commands::discover_containers_cmd,
            commands::discover_tailscale_cmd,
            commands::connect_container_session_cmd,
            commands::list_serial_ports_cmd,
            commands::connect_serial_session_cmd,
            commands::get_session_host_stats_cmd,
            commands::list_workspace_presets_cmd,
            commands::save_workspace_preset_cmd,
            commands::delete_workspace_preset_cmd,
            commands::export_text_file_cmd,
            commands::icloud_sync_status_cmd,
            commands::icloud_sync_set_passphrase_cmd,
            commands::icloud_sync_clear_passphrase_cmd,
            commands::icloud_sync_push_cmd,
            commands::icloud_sync_pull_cmd,
            commands::icloud_sync_now_cmd,
            commands::sync_set_transport_secret_cmd,
            commands::sync_clear_transport_secret_cmd,
            commands::sync_test_transport_cmd,
            commands::team_catalog_list_sources_cmd,
            commands::team_catalog_save_source_cmd,
            commands::team_catalog_delete_source_cmd,
            commands::team_catalog_preview_sync_cmd,
            commands::team_catalog_apply_sync_cmd,
            commands::team_catalog_export_snapshot_cmd,
            commands::apply_group_defaults_to_members_cmd,
            commands::pick_local_path_cmd,
            commands::pick_local_paths_cmd,
            commands::respond_trzsz_cmd,
            commands::cancel_trzsz_cmd,
            commands::preview_termius_csv_import_cmd,
            commands::apply_termius_csv_import_cmd,
            commands::export_ssh_private_key_cmd,
            commands::batch_move_hosts_to_group_cmd,
            commands::batch_delete_hosts_cmd,
            commands::toggle_host_favorite_cmd,
            commands::batch_update_host_tags_cmd,
            commands::move_group_cmd,
            commands::clone_group_cmd,
            commands::batch_update_host_ssh_config_cmd,
            commands::probe_hosts_tcp_cmd,
            commands::test_host_connection_cmd,
            commands::render_hosts_ssh_config_cmd,
            commands::trigger_network_recovery_cmd,
            commands::recover_host_interactive_cmd,
            commands::get_recovery_status_cmd,
            commands::dismiss_recovery_status_cmd,
            commands::sftp_list_resume_checkpoints,
            commands::sftp_discard_resume_checkpoint,
            commands::sftp_resume_transfer,
            commands::show_main_window,
            commands::sync_window_theme,
            commands::open_new_window_cmd,
            commands::save_live_window_layout,
            commands::get_live_window_layout,
            commands::check_cursor_outside_window_cmd,
            commands::ai_get_status_cmd,
            commands::ai_set_api_key_cmd,
            commands::ai_clear_api_key_cmd,
            commands::ai_preview_outbound_cmd,
            commands::ai_generate_command_cmd,
            commands::ai_explain_selection_cmd,
            commands::ai_test_connection_cmd,
            commands::ai_list_builtin_tools_cmd,
            commands::ai_run_builtin_tool_cmd,
            commands::build_fault_handoff_cmd,
            commands::dispatch_automated_input,
            commands::set_session_private_mode,
            commands::list_batch_command_history,
            commands::clear_command_history,
            commands::services_database,
            commands::redact_check_text,
            commands::sftp_check_conflicts,
            commands::list_unclassified_hosts_cmd,
            commands::batch_update_host_governance_cmd,
            commands::grant_session_temp_unlock_cmd,
            commands::revoke_session_temp_unlock_cmd,
            commands::get_session_temp_unlock_cmd,
            commands::grant_sftp_temp_unlock_cmd,
            commands::revoke_sftp_temp_unlock_cmd,
            commands::get_sftp_temp_unlock_cmd,
            commands::mcp_update_client_policy_cmd,
            commands::mcp_list_external_tools_cmd,
            commands::mcp_call_external_tool_cmd,
            commands::cluster_list_presets_cmd,
            commands::test_custom_lens_cmd,
            commands::list_custom_lens_templates_cmd,
            commands::cluster_health_check_cmd,
            commands::cluster_run_task_cmd,
            commands::cluster_cancel_task_cmd,
            commands::cluster_get_task_snapshot_cmd,
            commands::cluster_list_history_cmd,
            commands::cluster_clear_history_cmd,
            commands::cluster_export_csv_cmd,
            commands::cluster_list_baselines_cmd,
            commands::cluster_get_baseline_cmd,
            commands::cluster_save_baseline_cmd,
            commands::cluster_delete_baseline_cmd,
            commands::cluster_prepare_patch_cmd,
            commands::cluster_discard_prepared_patch_cmd,
            commands::cluster_execute_patch_cmd,
            commands::cluster_rollback_patch_cmd,
            commands::cluster_persist_rollback_cmd,
            commands::cluster_list_rollbacks_cmd,
            commands::cluster_list_pending_verifies_cmd,
            commands::cluster_verify_unknown_patch_cmd,
            commands::cluster_list_remote_backups_cmd,
            commands::cluster_restore_remote_backup_cmd,
            commands::cluster_list_mcp_rollbacks_cmd,
            commands::cluster_takeover_mcp_rollback_cmd,
            commands::cluster_list_mcp_pending_verifies_cmd,
            commands::cluster_verify_mcp_unknown_patch_cmd,
            commands::get_ops_knowledge_cmd,
            commands::save_ops_knowledge_cmd,
            commands::delete_ops_knowledge_cmd,
            commands::resolve_host_ops_knowledge_cmd,
            commands::get_cli_install_status_cmd,
            commands::install_cli_entry_cmd,
            commands::uninstall_cli_entry_cmd,
            commands::check_for_updates_cmd,
            commands::download_verified_update_cmd,
            commands::cancel_update_download_cmd,
            commands::install_verified_update_cmd,
            commands::confirm_app_exit,
            commands::reveal_in_finder_cmd,
            commands::open_external_url,
            commands::clipboard_read_text,
            commands::clipboard_write_text,
            commands::get_uptime_ms,
            commands::get_runtime_metrics,
            commands::finish_smoke_test,
            commands::list_kube_contexts_cmd,
            commands::kube_pf_list_cmd,
            commands::kube_pf_start_cmd,
            commands::kube_pf_stop_cmd,
            commands::kube_logs_fetch_cmd,
            commands::kube_logs_start_stream_cmd,
            commands::kube_logs_stop_stream_cmd,
            commands::cloud_list_proxy_templates_cmd,
            commands::cloud_cli_status_cmd,
            commands::install_cloud_cli_cmd,
            commands::cloud_discover_instances_cmd,
            commands::cloud_import_instances_cmd,
            commands::tmux_cc_list_cmd,
            commands::tmux_cc_attach_cmd,
            commands::tmux_cc_new_window_cmd,
            commands::tmux_cc_split_pane_cmd,
            commands::tmux_cc_kill_pane_cmd,
            commands::tmux_cc_kill_window_cmd,
            commands::tmux_cc_rename_window_cmd,
            commands::tmux_cc_refresh_size_cmd,
            commands::tmux_cc_detach_cmd,
        ])
        .build(tauri::generate_context!())
        .expect("failed to build flip Tauri application");

    app.run(|app_handle, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen {
            has_visible_windows,
            ..
        } => {
            if !has_visible_windows && let Some(win) = app_handle.get_webview_window("main") {
                platform::reveal_and_activate_window(&win);
            }
        }
        #[cfg(target_os = "macos")]
        RunEvent::Opened { urls } => {
            let ssh_urls: Vec<String> = urls
                .into_iter()
                .filter(|u| u.scheme().eq_ignore_ascii_case("ssh"))
                .map(|u| u.to_string())
                .filter(|s| flip_core::cli::is_ssh_launch_url(s))
                .take(8)
                .collect();
            if !ssh_urls.is_empty() {
                let state = app_handle.state::<AppState>();
                if let Ok(mut pending) = state.pending_open_urls.lock() {
                    for u in &ssh_urls {
                        if pending.len() < 16 && !pending.contains(u) {
                            pending.push(u.clone());
                        }
                    }
                }
                if let Some(win) = app_handle.get_webview_window("main") {
                    platform::reveal_and_activate_window(&win);
                }
                let _ = app_handle.emit_to("main", "open_ssh_url", ());
            }
        }
        RunEvent::Exit => {
            platform::unregister_global_hotkey();
            let state = app_handle.state::<AppState>();
            state.media_previews.clear();
            state.mcp.stop_control_server();
            state.kube_pf.stop_all();
            state.kube_logs.stop_all();
            state.tmux_cc.detach_all();
            tauri::async_runtime::block_on(async {
                flip_core::mcp::client::shutdown_mcp_client_pool().await;
                if state.sessions.shutdown().await.is_err() {
                    tracing::error!("failed to drain command history on exit");
                }
                state.sftp.close_all();
                state.pf.stop_all().await;
            });
        }
        _ => {}
    });
}
