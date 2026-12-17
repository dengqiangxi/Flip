use std::ffi::OsString;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::bundle::{
    ExportOptions, ImportStrategy, export_bundle, export_hosts_list, import_bundle,
    preview_export_summary, preview_import_bundle, validate_bundle, write_atomic_0600,
};
use crate::crypto::VaultStatus;
use crate::keychain::{KeychainBackend, MacOsKeychain, UnavailableKeychain};
use crate::mcp::config_gen::generate_client_config_snippet;
use crate::mcp::proxy::{probe_running_control, run_mcp_http_proxy, run_mcp_stdio_proxy};
use crate::mcp::ControlFile;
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
    /// Inspect, export, import, or validate local configuration bundles
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Model Context Protocol (MCP) server bridge, client config generator, and status
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },
}

#[derive(Debug, Subcommand)]
enum McpAction {
    /// Start flip MCP bridge (default: stdio via official rmcp SDK; optional loopback --http)
    Serve {
        /// Run MCP server over stdio (default; stdout strictly reserved for JSON-RPC)
        #[arg(long)]
        stdio: bool,
        /// Optional loopback HTTP JSON-RPC listen address (e.g. 127.0.0.1:48321; non-loopback refused)
        #[arg(long)]
        http: Option<String>,
    },
    /// Generate a zero-secret MCP client configuration snippet (claude, cursor, codex, vscode)
    Config {
        /// Target MCP client: claude, cursor, codex, or vscode
        #[arg(long, default_value = "claude")]
        client: String,
        /// Output machine-readable JSON metadata + snippet
        #[arg(long)]
        json: bool,
    },
    /// Check whether flip GUI core and MCP control server are running
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliImportStrategy {
    Merge,
    Replace,
    Skip,
}

impl From<CliImportStrategy> for ImportStrategy {
    fn from(value: CliImportStrategy) -> Self {
        match value {
            CliImportStrategy::Merge => ImportStrategy::Merge,
            CliImportStrategy::Replace => ImportStrategy::Replace,
            CliImportStrategy::Skip => ImportStrategy::Skip,
        }
    }
}

#[derive(Debug, Subcommand)]
enum ConfigAction {
    /// Print resolved data directory and database paths
    Path,
    /// Print current persisted application settings as JSON
    Show,
    /// Export configuration to a .flip bundle (or sanitized plaintext JSON)
    Export {
        /// Output file path (e.g. flip-backup.flip)
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
        /// Export sanitized plaintext JSON instead of a .flip zip bundle (strips all secrets)
        #[arg(long)]
        plaintext: bool,
        /// Include encrypted secrets (passwords, embedded keys, passphrases, named secrets) in secrets.enc
        #[arg(long)]
        with_secrets: bool,
        /// Include command history (secret-filtered)
        #[arg(long)]
        include_history: bool,
        /// Include session recordings (encrypted logs require a passphrase)
        #[arg(long)]
        include_logs: bool,
        /// Read export passphrase from stdin (first line)
        #[arg(long)]
        passphrase_stdin: bool,
        /// Read export passphrase from the named environment variable (default fallback: FLIP_EXPORT_PASSPHRASE)
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Skip interactive confirmation prompt when exporting secrets
        #[arg(short = 'y', long)]
        yes: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Import configuration from a .flip bundle (supports --dry-run preview and conflict strategies)
    Import {
        /// Path to the .flip bundle file
        file: PathBuf,
        /// Preview changes and ID remappings without modifying the database
        #[arg(long)]
        dry_run: bool,
        /// Conflict resolution strategy (default: merge)
        #[arg(long, value_enum, default_value_t = CliImportStrategy::Merge)]
        strategy: CliImportStrategy,
        /// Read bundle passphrase from stdin (first line)
        #[arg(long)]
        passphrase_stdin: bool,
        /// Read bundle passphrase from the named environment variable (default fallback: FLIP_EXPORT_PASSPHRASE)
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Validate integrity, format version, checksums, and optional HMAC/encryption of a .flip bundle
    Validate {
        /// Path to the .flip bundle file
        file: PathBuf,
        /// Read bundle passphrase from stdin (first line)
        #[arg(long)]
        passphrase_stdin: bool,
        /// Read bundle passphrase from the named environment variable (default fallback: FLIP_EXPORT_PASSPHRASE)
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Export sanitized hosts list as JSON or CSV
    ExportHosts {
        /// Output file path
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
        /// Output format: json or csv
        #[arg(long, default_value = "json")]
        format: String,
    },
    /// Export all themes (or custom themes) as JSON
    ExportThemes {
        /// Output file path
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
    },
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

/// Early single-binary CLI dispatch (§6.10/§7.8): MUST be called at the very top of `main()`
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
            Some(Commands::Mcp { action }) => CliOutcome::Exit(run_mcp(action)),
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

fn open_cli_store(paths: &FlipPaths) -> Result<Store, String> {
    let store = Store::open(paths, default_keychain_backend()).map_err(|e| e.to_string())?;
    if !store.vault_status().unlocked
        && let Ok(vp) = std::env::var("FLIP_VAULT_PASSPHRASE")
        && !vp.is_empty()
    {
        let _ = store.unlock_or_init_passphrase(&vp);
    }
    Ok(store)
}

#[cfg(unix)]
fn prompt_tty_passphrase(prompt: &str) -> io::Result<Zeroizing<String>> {
    use std::os::unix::io::AsRawFd;
    let stdin = io::stdin();
    let fd = stdin.as_raw_fd();
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    let has_term = unsafe { libc::tcgetattr(fd, &mut orig) } == 0;
    if has_term {
        let mut noecho = orig;
        noecho.c_lflag &= !libc::ECHO;
        unsafe {
            libc::tcsetattr(fd, libc::TCSANOW, &noecho);
        }
    }
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let mut line = String::new();
    let res = stdin.lock().read_line(&mut line);
    if has_term {
        unsafe {
            libc::tcsetattr(fd, libc::TCSANOW, &orig);
        }
        eprintln!();
    }
    res?;
    Ok(Zeroizing::new(
        line.trim_end_matches(['\r', '\n']).to_string(),
    ))
}

#[cfg(not(unix))]
fn prompt_tty_passphrase(prompt: &str) -> io::Result<Zeroizing<String>> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(Zeroizing::new(
        line.trim_end_matches(['\r', '\n']).to_string(),
    ))
}

fn resolve_cli_passphrase(
    passphrase_stdin: bool,
    passphrase_env: Option<&str>,
    prompt_if_tty: bool,
    prompt_label: &str,
) -> Result<Option<Zeroizing<String>>, String> {
    if passphrase_stdin {
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("failed to read passphrase from stdin: {e}"))?;
        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
        if trimmed.is_empty() {
            return Err("empty passphrase read from stdin".into());
        }
        return Ok(Some(Zeroizing::new(trimmed)));
    }
    if let Some(var_name) = passphrase_env {
        let val = std::env::var(var_name)
            .map_err(|_| format!("environment variable '{var_name}' is not set"))?;
        if val.is_empty() {
            return Err(format!("environment variable '{var_name}' is empty"));
        }
        return Ok(Some(Zeroizing::new(val)));
    }
    if let Ok(val) = std::env::var("FLIP_EXPORT_PASSPHRASE")
        && !val.is_empty()
    {
        return Ok(Some(Zeroizing::new(val)));
    }
    if prompt_if_tty && io::stdin().is_terminal() {
        let pw = prompt_tty_passphrase(prompt_label)
            .map_err(|e| format!("failed to read passphrase: {e}"))?;
        if !pw.is_empty() {
            return Ok(Some(pw));
        }
    }
    Ok(None)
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

    let store = match open_cli_store(&paths) {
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
        println!(
            "  shell      : {} (available: {})",
            report.default_shell,
            report.available_shells.join(", ")
        );
        println!(
            "  status     : {}",
            if report.ok { "OK" } else { "CHECK_FAILED" }
        );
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
            let store = match open_cli_store(&paths) {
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
        ConfigAction::Export {
            output,
            plaintext,
            with_secrets,
            include_history,
            include_logs,
            passphrase_stdin,
            passphrase_env,
            yes,
            json,
        } => {
            let store = match open_cli_store(&paths) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("flip config export error: {e}");
                    return 1;
                }
            };
            let opts = ExportOptions {
                with_secrets,
                include_history,
                include_logs,
                plaintext_json: plaintext,
            };
            let summary = match preview_export_summary(&store, &paths.data_dir, &opts) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("flip config export error: {e}");
                    return 1;
                }
            };

            let needs_pass = with_secrets || (include_logs && summary.encrypted_session_logs > 0);
            if with_secrets && !yes && io::stdin().is_terminal() && !passphrase_stdin {
                eprintln!(
                    "Sensitive items to encrypt ({} total): {} identity passwords, {} proxy passwords, {} embedded keys, {} key passphrases, {} named secrets, {} encrypted log keys.",
                    summary.total_sensitive_items,
                    summary.identity_passwords,
                    summary.proxy_passwords,
                    summary.embedded_private_keys,
                    summary.key_passphrases,
                    summary.named_secrets,
                    summary.encrypted_session_logs
                );
                eprint!("Proceed with encrypted export? [y/N]: ");
                let _ = io::stderr().flush();
                let mut answer = String::new();
                if io::stdin().lock().read_line(&mut answer).is_err()
                    || !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
                {
                    eprintln!("Export cancelled.");
                    return 1;
                }
            }

            let passphrase = match resolve_cli_passphrase(
                passphrase_stdin,
                passphrase_env.as_deref(),
                needs_pass && !plaintext,
                "Export passphrase (min 6 chars): ",
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("flip config export error: {e}");
                    return 1;
                }
            };

            match export_bundle(
                &store,
                &paths.data_dir,
                &output,
                &opts,
                passphrase.as_deref().map(String::as_str),
            ) {
                Ok(res) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".into())
                        );
                    } else {
                        println!(
                            "Exported {} ({} bytes, format={}, encrypted={}, hmac={})",
                            res.output_path,
                            res.bytes_written,
                            res.format,
                            res.encrypted,
                            res.authenticated
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("flip config export failed: {e}");
                    1
                }
            }
        }
        ConfigAction::Import {
            file,
            dry_run,
            strategy,
            passphrase_stdin,
            passphrase_env,
            json,
        } => {
            let store = match open_cli_store(&paths) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("flip config import error: {e}");
                    return 1;
                }
            };
            let passphrase = match resolve_cli_passphrase(
                passphrase_stdin,
                passphrase_env.as_deref(),
                false,
                "Bundle passphrase: ",
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("flip config import error: {e}");
                    return 1;
                }
            };
            let strat: ImportStrategy = strategy.into();

            if dry_run {
                match preview_import_bundle(
                    &store,
                    &file,
                    strat,
                    passphrase.as_deref().map(String::as_str),
                ) {
                    Ok(preview) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&preview)
                                    .unwrap_or_else(|_| "{}".into())
                            );
                        } else {
                            println!(
                                "Dry-run preview ({:?}, formatVersion={}, authenticated={}): +{} add, ~{} update, !{} conflict, ={} skip, -{} delete ({} ID mappings)",
                                preview.strategy,
                                preview.format_version,
                                preview.authenticated,
                                preview.totals.added,
                                preview.totals.updated,
                                preview.totals.conflicts,
                                preview.totals.skipped,
                                preview.totals.deleted,
                                preview.id_mappings_count
                            );
                            for w in &preview.warnings {
                                eprintln!("  warning: {w}");
                            }
                            for w in &preview.file_ref_missing_warnings {
                                eprintln!("  missing file_ref: {w}");
                            }
                        }
                        0
                    }
                    Err(e) => {
                        eprintln!("flip config import preview failed: {e}");
                        1
                    }
                }
            } else {
                // Acquire data-dir advisory lock before mutating SQLite/files (§7.9)
                let _lock = match AdvisoryLock::try_acquire(&paths.lock_path) {
                    Ok(l) => l,
                    Err(e) => {
                        eprintln!(
                            "flip config import blocked (close running flip instance first): {e}"
                        );
                        return 1;
                    }
                };
                match import_bundle(
                    &store,
                    &paths.data_dir,
                    &file,
                    strat,
                    passphrase.as_deref().map(String::as_str),
                ) {
                    Ok(res) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".into())
                            );
                        } else {
                            let t = &res.preview.totals;
                            println!(
                                "Imported {} ({:?}, authenticated={}): +{} added, ~{} updated, !{} conflicts kept local, ={} skipped, -{} deleted",
                                file.display(),
                                res.preview.strategy,
                                res.preview.authenticated,
                                t.added,
                                t.updated,
                                t.conflicts,
                                t.skipped,
                                t.deleted
                            );
                            for w in &res.preview.file_ref_missing_warnings {
                                eprintln!("  missing file_ref: {w}");
                            }
                        }
                        0
                    }
                    Err(e) => {
                        eprintln!("flip config import failed: {e}");
                        1
                    }
                }
            }
        }
        ConfigAction::Validate {
            file,
            passphrase_stdin,
            passphrase_env,
            json,
        } => {
            let passphrase = match resolve_cli_passphrase(
                passphrase_stdin,
                passphrase_env.as_deref(),
                false,
                "Bundle passphrase: ",
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("flip config validate error: {e}");
                    return 1;
                }
            };
            match validate_bundle(&file, passphrase.as_deref().map(String::as_str)) {
                Ok(rep) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())
                        );
                    } else {
                        println!(
                            "VALID bundle {} (formatVersion={}, app={}, files={}, encrypted={}, hmac={})",
                            file.display(),
                            rep.format_version,
                            rep.app_version,
                            rep.file_count,
                            rep.encrypted,
                            rep.authenticated
                        );
                        for w in &rep.warnings {
                            eprintln!("  warning: {w}");
                        }
                    }
                    0
                }
                Err(e) => {
                    eprintln!("INVALID bundle {}: {e}", file.display());
                    1
                }
            }
        }
        ConfigAction::ExportHosts { output, format } => {
            let store = match open_cli_store(&paths) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("flip config export-hosts error: {e}");
                    return 1;
                }
            };
            match export_hosts_list(&store, &output, &format) {
                Ok(n) => {
                    println!("Exported hosts ({format}) to {} ({n} bytes)", output.display());
                    0
                }
                Err(e) => {
                    eprintln!("flip config export-hosts failed: {e}");
                    1
                }
            }
        }
        ConfigAction::ExportThemes { output } => {
            let store = match open_cli_store(&paths) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("flip config export-themes error: {e}");
                    return 1;
                }
            };
            match store.list_themes() {
                Ok(themes) => {
                    let bytes = serde_json::to_vec_pretty(&themes).unwrap_or_default();
                    match write_atomic_0600(&output, &bytes) {
                        Ok(n) => {
                            println!("Exported {} themes to {} ({n} bytes)", themes.len(), output.display());
                            0
                        }
                        Err(e) => {
                            eprintln!("flip config export-themes failed: {e}");
                            1
                        }
                    }
                }
                Err(e) => {
                    eprintln!("flip config export-themes error: {e}");
                    1
                }
            }
        }
    }
}

fn run_mcp(action: McpAction) -> i32 {
    match action {
        McpAction::Serve { stdio, http } => {
            if stdio && http.is_some() {
                eprintln!("flip mcp serve error: --stdio and --http cannot be used together");
                return 2;
            }
            let paths = match FlipPaths::resolve() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("flip mcp serve error: {e}");
                    return 1;
                }
            };
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("flip mcp serve runtime init failed: {e}");
                    return 1;
                }
            };
            let res = if let Some(addr) = http {
                rt.block_on(run_mcp_http_proxy(paths.data_dir, &addr))
            } else {
                rt.block_on(run_mcp_stdio_proxy(paths.data_dir))
            };
            match res {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("flip mcp serve error: {e}");
                    1
                }
            }
        }
        McpAction::Config { client, json } => match generate_client_config_snippet(&client) {
            Ok(cfg) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&cfg).unwrap_or_else(|_| "{}".into())
                    );
                } else {
                    eprintln!(
                        "# flip MCP client config for '{}' (suggested file: {})",
                        cfg.client, cfg.target_file_hint
                    );
                    println!("{}", cfg.snippet);
                }
                0
            }
            Err(e) => {
                eprintln!("flip mcp config error: {e}");
                2
            }
        },
        McpAction::Status { json } => {
            let paths = match FlipPaths::resolve() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("flip mcp status error: {e}");
                    return 1;
                }
            };
            let control_path = ControlFile::path_in(&paths.data_dir).display().to_string();
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("flip mcp status runtime error: {e}");
                    return 1;
                }
            };
            match rt.block_on(probe_running_control(&paths.data_dir)) {
                Ok((ctrl, health)) => {
                    if json {
                        let out = serde_json::json!({
                            "running": true,
                            "serverEnabled": health.server_enabled,
                            "pid": health.pid,
                            "version": health.version,
                            "port": ctrl.port,
                            "controlPath": control_path,
                        });
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
                        );
                    } else {
                        println!(
                            "flip running (pid={}, version={}, control=127.0.0.1:{}, mcpServerEnabled={})",
                            health.pid,
                            health.version,
                            ctrl.port,
                            health.server_enabled
                        );
                    }
                    0
                }
                Err(e) => {
                    if json {
                        let out = serde_json::json!({
                            "running": false,
                            "serverEnabled": false,
                            "controlPath": control_path,
                            "error": e.to_string(),
                        });
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
                        );
                    } else {
                        eprintln!("flip not running: {e}");
                    }
                    1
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
            try_dispatch_early_from(["flip", "config", "--help"]),
            CliOutcome::Exit(0)
        );
        assert_eq!(
            try_dispatch_early_from(["flip", "mcp", "--help"]),
            CliOutcome::Exit(0)
        );
        assert_eq!(
            try_dispatch_early_from(["flip", "mcp", "config", "--client", "claude", "--json"]),
            CliOutcome::Exit(0)
        );
        assert_eq!(
            try_dispatch_early_from(["flip", "--unknown-flag-xyz"]),
            CliOutcome::Exit(2)
        );
    }
}
