use std::ffi::OsString;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use serde::Serialize;

use crate::crypto::VaultStatus;
use crate::keychain::{KeychainBackend, MacOsKeychain, UnavailableKeychain};
use crate::paths::{AdvisoryLock, FlipPaths};
use crate::pty::{detect_default_shell, list_available_shells};
use crate::store::Store;

#[derive(Debug, Parser)]
#[command(
    name = "flip",
    version,
    about = "flip — local-first, zero-telemetry modern terminal & SSH client"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run local environment, storage, permissions, and vault health checks
    Doctor {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect local configuration and data paths
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigAction {
    /// Print resolved data directory and database paths
    Path,
    /// Print current persisted application settings as JSON
    Show,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CliOutcome {
    /// No CLI subcommand/flag given — proceed to launch the GUI window.
    LaunchGui,
    /// CLI command executed cleanly without initializing GUI/AppKit.
    Exit(i32),
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DoctorReport {
    version: &'static str,
    data_dir: String,
    db_path: String,
    data_dir_mode: Option<String>,
    db_file_mode: Option<String>,
    lock_active: bool,
    table_count: i64,
    theme_count: usize,
    vault: VaultStatus,
    default_shell: String,
    available_shells: Vec<String>,
    ok: bool,
}

/// Early single-binary CLI dispatch (§6.10): MUST be called at the very top of `main()`
/// BEFORE Tauri/AppKit initializes so CLI calls exit in milliseconds with zero Dock flash.
pub fn try_dispatch_early() -> CliOutcome {
    try_dispatch_early_from(std::env::args_os())
}

pub fn try_dispatch_early_from<I, T>(args: I) -> CliOutcome
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let mut raw: Vec<OsString> = args.into_iter().map(Into::into).collect();
    if raw.is_empty() {
        return CliOutcome::LaunchGui;
    }

    // Strip macOS LaunchServices `-psn_*` argument passed when launching a `.app` bundle from Finder.
    let bin = raw.remove(0);
    let filtered_tail: Vec<OsString> = raw
        .into_iter()
        .filter(|a| !a.to_string_lossy().starts_with("-psn_"))
        .collect();

    if filtered_tail.is_empty() {
        return CliOutcome::LaunchGui;
    }

    let mut argv = Vec::with_capacity(filtered_tail.len() + 1);
    argv.push(bin);
    argv.extend(filtered_tail);

    match Cli::try_parse_from(argv) {
        Ok(cli) => match cli.command {
            None => CliOutcome::LaunchGui,
            Some(Commands::Doctor { json }) => CliOutcome::Exit(run_doctor(json)),
            Some(Commands::Config { action }) => CliOutcome::Exit(run_config(action)),
        },
        Err(err) => {
            let code = if err.use_stderr() { 2 } else { 0 };
            let _ = err.print();
            CliOutcome::Exit(code)
        }
    }
}

pub fn default_keychain_backend() -> Arc<dyn KeychainBackend> {
    if std::env::var("FLIP_DISABLE_KEYCHAIN")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        Arc::new(UnavailableKeychain)
    } else {
        Arc::new(MacOsKeychain::new_default())
    }
}

fn file_mode_octal(path: &std::path::Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .ok()
            .map(|m| format!("{:04o}", m.permissions().mode() & 0o777))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

fn run_doctor(as_json: bool) -> i32 {
    let paths = match FlipPaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("flip doctor error: {e}");
            return 1;
        }
    };

    if let Err(e) = paths.ensure_dirs() {
        eprintln!("flip doctor failed to prepare data dir: {e}");
        return 1;
    }

    let lock_active = matches!(
        AdvisoryLock::try_acquire(&paths.lock_path),
        Err(crate::error::FlipError::LockConflict(_))
    );

    let kc = default_keychain_backend();
    let store = match Store::open(&paths, kc) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("flip doctor failed to open store: {e}");
            return 1;
        }
    };

    let table_count = store.table_count().unwrap_or(0);
    let theme_count = store.list_themes().map(|t| t.len()).unwrap_or(0);
    let vault = store.vault_status();
    let data_dir_mode = file_mode_octal(&paths.data_dir);
    let db_file_mode = file_mode_octal(&paths.db_path);

    let perms_ok = data_dir_mode.as_deref() == Some("0700")
        && db_file_mode.as_deref() == Some("0600");
    let ok = table_count >= 25 && theme_count >= 4 && perms_ok;

    let report = DoctorReport {
        version: env!("CARGO_PKG_VERSION"),
        data_dir: paths.data_dir.display().to_string(),
        db_path: paths.db_path.display().to_string(),
        data_dir_mode,
        db_file_mode,
        lock_active,
        table_count,
        theme_count,
        vault,
        default_shell: detect_default_shell(),
        available_shells: list_available_shells(),
        ok,
    };

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!("flip doctor v{}", report.version);
        println!(
            "  data_dir   : {} (mode {})",
            report.data_dir,
            report.data_dir_mode.as_deref().unwrap_or("n/a")
        );
        println!(
            "  database   : {} (mode {}, {} tables, {} themes)",
            report.db_path,
            report.db_file_mode.as_deref().unwrap_or("n/a"),
            report.table_count,
            report.theme_count
        );
        println!(
            "  gui_lock   : {}",
            if report.lock_active {
                "active (another flip instance is running)"
            } else {
                "free"
            }
        );
        println!(
            "  vault      : unlocked={} mode={:?} key_version={} keychain_available={}",
            report.vault.unlocked,
            report.vault.mode,
            report.vault.key_version,
            report.vault.keychain_available
        );
        if let Some(ref w) = report.vault.warning {
            println!("  warning    : {w}");
        }
        println!("  shell      : {} (available: {})", report.default_shell, report.available_shells.join(", "));
        println!("  status     : {}", if report.ok { "OK" } else { "CHECK_FAILED" });
    }

    if report.ok { 0 } else { 1 }
}

fn run_config(action: ConfigAction) -> i32 {
    let paths = match FlipPaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("flip config error: {e}");
            return 1;
        }
    };

    match action {
        ConfigAction::Path => {
            println!("data_dir={}", paths.data_dir.display());
            println!("db_path={}", paths.db_path.display());
            println!("logs_dir={}", paths.logs_dir.display());
            0
        }
        ConfigAction::Show => {
            let store = match Store::open(&paths, default_keychain_backend()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("flip config error: {e}");
                    return 1;
                }
            };
            match store.get_settings() {
                Ok(settings) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&settings).unwrap_or_else(|_| "{}".into())
                    );
                    0
                }
                Err(e) => {
                    eprintln!("flip config error: {e}");
                    return 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_dispatch_handles_gui_psn_version_and_invalid_args() {
        assert_eq!(try_dispatch_early_from(["flip"]), CliOutcome::LaunchGui);
        assert_eq!(
            try_dispatch_early_from(["flip", "-psn_0_98765"]),
            CliOutcome::LaunchGui
        );
        assert_eq!(
            try_dispatch_early_from(["flip", "--version"]),
            CliOutcome::Exit(0)
        );
        assert_eq!(
            try_dispatch_early_from(["flip", "--help"]),
            CliOutcome::Exit(0)
        );
        assert_eq!(
            try_dispatch_early_from(["flip", "--unknown-flag-xyz"]),
            CliOutcome::Exit(2)
        );
    }
}
