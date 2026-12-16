#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::sync::Arc;
use std::time::Instant;

use flip_core::cli::{CliOutcome, default_keychain_backend, try_dispatch_early};
use flip_core::paths::{AdvisoryLock, FlipPaths, set_mode_0600};
use flip_core::session::SessionManager;
use flip_core::store::Store;
use tauri::{Emitter, Manager, RunEvent};
use tracing_subscriber::EnvFilter;

use crate::commands::{AppState, list_webkit_pids_and_rss};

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
    tracing::info!(version = env!("CARGO_PKG_VERSION"), data_dir = %paths.data_dir.display(), "flip GUI starting");

    let lock = match AdvisoryLock::try_acquire(&paths.lock_path) {
        Ok(l) => Some(l),
        Err(e) => {
            tracing::warn!("advisory lock busy: {e}");
            None
        }
    };

    let keychain = default_keychain_backend();
    let store = Arc::new(Store::open(&paths, keychain).expect("failed to open flip SQLite store"));
    let sessions = Arc::new(SessionManager::new());

    let state = AppState {
        boot_time,
        baseline_webkit_pids,
        paths,
        _lock: lock,
        store,
        sessions: Arc::clone(&sessions),
    };

    let app = tauri::Builder::default()
        .manage(state)
        .setup(move |app| {
            let handle = app.handle().clone();
            let mut rx = sessions.subscribe_events();
            tauri::async_runtime::spawn(async move {
                while let Ok(ev) = rx.recv().await {
                    let _ = handle.emit("session_state_changed", ev);
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_bootstrap_state,
            commands::save_settings,
            commands::save_workspace,
            commands::unlock_vault_passphrase,
            commands::rotate_vault_kek,
            commands::create_local_session,
            commands::session_attach,
            commands::session_detach,
            commands::ack_terminal_output,
            commands::send_terminal_input,
            commands::resize_session,
            commands::close_session,
            commands::list_sessions,
            commands::open_external_url,
            commands::clipboard_read_text,
            commands::clipboard_write_text,
            commands::get_uptime_ms,
            commands::get_runtime_metrics,
            commands::finish_smoke_test,
        ])
        .build(tauri::generate_context!())
        .expect("failed to build flip Tauri application");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            let state = app_handle.state::<AppState>();
            state.sessions.close_all();
        }
    });
}
