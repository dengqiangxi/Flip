mod standalone;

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
use crate::cli_install::{
    CliInstallScope, get_cli_install_status, install_cli_entry, uninstall_cli_entry,
};
use crate::crypto::VaultStatus;
use crate::keychain::{KeychainBackend, MacOsKeychain, UnavailableKeychain};
use crate::mcp::ControlFile;
use crate::mcp::config_gen::generate_client_config;
use crate::mcp::proxy::{probe_running_control, run_mcp_http_proxy, run_mcp_stdio_proxy};
use crate::paths::{AdvisoryLock, FlipPaths};
use crate::pty::{detect_default_shell, list_available_shells};
use crate::store::Store;
use crate::updater::{
    UpdateManifest, check_for_updates, current_platform_key, download_verified_update,
    parse_public_key, parse_secret_key, save_update_keypair_files, sign_release_artifact,
    verify_manifest,
};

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
    /// Inspect UTF-8 terminal output on stdin offline. Nothing is executed or stored
    Inspect {
        /// Original command label to select a parser, e.g. "df -Pk" (omit secrets)
        #[arg(long, default_value = "")]
        command: String,
        /// Exit code of the original command, assuming success if omitted
        #[arg(long, default_value_t = 0)]
        exit_code: i32,
        /// Mark input incomplete and skip structured analysis
        #[arg(long)]
        truncated: bool,
    },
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
    /// Install, inspect, or remove the `flip` command-line symlink in PATH
    Cli {
        #[command(subcommand)]
        action: CliManageAction,
    },
    /// Check for signed updates (`latest.json`), verify Ed25519 manifests, or sign release artifacts
    Update {
        #[command(subcommand)]
        action: UpdateAction,
    },
}

#[derive(Debug, Subcommand)]
enum CliManageAction {
    /// Inspect `/usr/local/bin/flip`, `~/.local/bin/flip`, and macOS code-signing status
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Install a `flip` symlink into `/usr/local/bin/flip` (default) or `~/.local/bin/flip` (`--user`)
    Install {
        /// Install into user-writable `~/.local/bin/flip` (no admin password required)
        #[arg(long)]
        user: bool,
        /// Override target binary path (defaults to `/Applications/Flip.app/...` if present, else current exe)
        #[arg(long)]
        target_exe: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove the `flip` CLI symlink from `/usr/local/bin/flip` or `~/.local/bin/flip`
    Uninstall {
        /// Remove from `~/.local/bin/flip` instead of `/usr/local/bin/flip`
        #[arg(long)]
        user: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum UpdateAction {
    /// Fetch and cryptographically verify a signed `latest.json` manifest
    Check {
        /// Override `latest.json` URL (HTTPS, or local `file://` / loopback `http://127.0.0.1`)
        #[arg(long)]
        endpoint: Option<String>,
        /// Override Ed25519 public key (Base64 raw 32B or Minisign `RW...` format)
        #[arg(long)]
        pubkey: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Download the update artifact for this platform and verify SHA-256 + Ed25519 signature
    Download {
        /// Override `latest.json` URL
        #[arg(long)]
        endpoint: Option<String>,
        /// Override Ed25519 public key
        #[arg(long)]
        pubkey: Option<String>,
        /// Destination directory (defaults to ~/Downloads)
        #[arg(short = 'o', long = "output-dir")]
        output_dir: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Generate a new Ed25519 release signing keypair (secret key saved with mode 0600)
    Keygen {
        /// Output path for the secret key (mode 0600)
        #[arg(long)]
        out_secret: PathBuf,
        /// Output path for the public key
        #[arg(long)]
        out_public: PathBuf,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Sign a built release artifact (.dmg/.tar.gz) and write/update a signed `latest.json`
    Sign {
        /// Release semantic version (e.g. 0.2.0)
        #[arg(long)]
        version: String,
        /// Platform key (defaults to current host platform, e.g. darwin-aarch64)
        #[arg(long)]
        platform: Option<String>,
        /// Path to the built release artifact file
        #[arg(long)]
        artifact: PathBuf,
        /// Public download URL embedded in `latest.json`
        #[arg(long)]
        url: String,
        /// Path to Ed25519 secret key generated by `flip update keygen`
        #[arg(long)]
        secret_key: PathBuf,
        /// Release notes markdown string (or read from `--notes-file`)
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        notes: String,
        /// Optional path to a markdown file with release notes
        #[arg(long)]
        notes_file: Option<PathBuf>,
        /// Output `latest.json` path (if it already exists and `--merge` is set, merges platform entry)
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
        /// Merge into an existing `latest.json` (useful when signing both arm64 and x86_64)
        #[arg(long)]
        merge: bool,
    },
    /// Verify a local `latest.json` manifest against an Ed25519 public key
    Verify {
        /// Path to `latest.json`
        #[arg(long)]
        manifest: PathBuf,
        /// Ed25519 public key (Base64 / Minisign) or path to a `.pub` file
        #[arg(long)]
        pubkey: String,
    },
}

#[derive(Debug, Subcommand)]
enum McpAction {
    /// Start flip MCP bridge (default: stdio via official rmcp SDK; optional loopback --http)
    Serve {
        /// Run MCP server over stdio (default; stdout strictly reserved for JSON-RPC)
        #[arg(long)]
        stdio: bool,
        /// Offline stdio tools for supplied text only, without Flip Desktop or host access
        #[arg(long, conflicts_with = "http")]
        standalone: bool,
        /// Optional loopback HTTP JSON-RPC listen address (e.g. 127.0.0.1:48321; non-loopback refused)
        #[arg(long)]
        http: Option<String>,
    },
    /// Generate a zero-secret MCP client configuration snippet (claude, cursor, codex, vscode, antigravity)
    Config {
        /// Target MCP client: claude, cursor, codex, or vscode
        #[arg(long, default_value = "claude")]
        client: String,
        /// Generate config for the independent offline server
        #[arg(long)]
        standalone: bool,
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
    cli_in_path: Option<String>,
    code_sign_kind: String,
    code_sign_authority: Option<String>,
    keychain_acl_stable: bool,
    ok: bool,
}

/// Early single-binary CLI dispatch (§6.10/§7.8): MUST be called at the very top of `main()`
/// BEFORE Tauri/AppKit initializes so CLI calls exit in milliseconds with zero Dock flash.
pub fn try_dispatch_early() -> CliOutcome {
    try_dispatch_early_from(std::env::args_os())
}

pub fn is_ssh_launch_url(raw: &str) -> bool {
    raw.len() <= 512
        && !raw.chars().any(|c| c.is_control() || c.is_whitespace())
        && raw
            .get(..6)
            .is_some_and(|s| s.eq_ignore_ascii_case("ssh://"))
        && reqwest::Url::parse(raw)
            .is_ok_and(|url| url.has_host() && url.password().is_none() && url.port() != Some(0))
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

    if filtered_tail.len() <= 8
        && filtered_tail
            .iter()
            .all(|arg| arg.to_str().is_some_and(is_ssh_launch_url))
    {
        return CliOutcome::LaunchGui;
    }

    // Avoid echoing an invalid launch URL (which might contain credentials) in clap errors.
    if filtered_tail.iter().any(|a| {
        a.to_str().is_some_and(|s| {
            s.get(..6)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ssh://"))
        })
    }) {
        eprintln!("Invalid SSH launch URL or unexpected additional arguments");
        return CliOutcome::Exit(2);
    }
    let mut argv = Vec::with_capacity(filtered_tail.len() + 1);
    argv.push(bin);
    argv.extend(filtered_tail);

    match Cli::try_parse_from(argv) {
        Ok(cli) => match cli.command {
            None => CliOutcome::LaunchGui,
            Some(Commands::Inspect {
                command,
                exit_code,
                truncated,
            }) => CliOutcome::Exit(standalone::inspect_stdin(command, exit_code, truncated)),
            Some(Commands::Doctor { json }) => CliOutcome::Exit(run_doctor(json)),
            Some(Commands::Config { action }) => CliOutcome::Exit(run_config(action)),
            Some(Commands::Mcp { action }) => CliOutcome::Exit(run_mcp(action)),
            Some(Commands::Cli { action }) => CliOutcome::Exit(run_cli_manage(action)),
            Some(Commands::Update { action }) => CliOutcome::Exit(run_update(action)),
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
fn prompt_tty_passphrase(_prompt: &str) -> io::Result<Zeroizing<String>> {
    Err(io::Error::other(
        "Use --passphrase-stdin from a secure pipe or --passphrase-env",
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

    let perms_ok =
        data_dir_mode.as_deref() == Some("0700") && db_file_mode.as_deref() == Some("0600");
    let ok = table_count >= 25 && theme_count >= 4 && perms_ok;

    let cli_info = get_cli_install_status().ok();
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
        cli_in_path: cli_info.as_ref().and_then(|c| c.resolved_in_path.clone()),
        code_sign_kind: cli_info
            .as_ref()
            .map(|c| c.code_sign.kind.clone())
            .unwrap_or_else(|| "unknown".into()),
        code_sign_authority: cli_info
            .as_ref()
            .and_then(|c| c.code_sign.authority.clone()),
        keychain_acl_stable: cli_info
            .as_ref()
            .map(|c| c.code_sign.keychain_acl_stable)
            .unwrap_or(false),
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
            "  cli_path   : {}",
            report
                .cli_in_path
                .as_deref()
                .unwrap_or("not in PATH (run `flip cli install`)")
        );
        println!(
            "  codesign   : {} (authority={}, keychain_acl_stable={})",
            report.code_sign_kind,
            report.code_sign_authority.as_deref().unwrap_or("none"),
            report.keychain_acl_stable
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
                    1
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
                    println!(
                        "Exported hosts ({format}) to {} ({n} bytes)",
                        output.display()
                    );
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
                            println!(
                                "Exported {} themes to {} ({n} bytes)",
                                themes.len(),
                                output.display()
                            );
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
        McpAction::Serve {
            stdio,
            http,
            standalone,
        } => {
            if stdio && http.is_some() {
                eprintln!("flip mcp serve error: --stdio and --http cannot be used together");
                return 2;
            }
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
            let res = if standalone {
                rt.block_on(standalone::serve())
            } else {
                FlipPaths::resolve().and_then(|paths| match http {
                    Some(addr) => rt.block_on(run_mcp_http_proxy(paths.data_dir, &addr)),
                    None => rt.block_on(run_mcp_stdio_proxy(paths.data_dir)),
                })
            };
            match res {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("flip mcp serve error: {e}");
                    1
                }
            }
        }
        McpAction::Config {
            client,
            json,
            standalone,
        } => match generate_client_config(&client, standalone) {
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
                            health.pid, health.version, ctrl.port, health.server_enabled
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

fn run_cli_manage(action: CliManageAction) -> i32 {
    match action {
        CliManageAction::Status { json } => match get_cli_install_status() {
            Ok(st) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&st).unwrap_or_else(|_| "{}".into())
                    );
                } else {
                    println!("flip CLI & Signing Status");
                    println!("  current_exe  : {}", st.current_exe_path);
                    println!(
                        "  app_bundle   : {}",
                        st.app_bundle_exe_path
                            .as_deref()
                            .unwrap_or("not installed in /Applications/Flip.app")
                    );
                    println!(
                        "  in_PATH      : {}",
                        st.resolved_in_path.as_deref().unwrap_or("not found")
                    );
                    println!(
                        "  /usr/local/bin/flip : exists={} target={}",
                        st.system_target.exists,
                        st.system_target.points_to.as_deref().unwrap_or("-")
                    );
                    println!(
                        "  ~/.local/bin/flip   : exists={} target={} (in_path={})",
                        st.user_target.exists,
                        st.user_target.points_to.as_deref().unwrap_or("-"),
                        st.user_target.dir_in_path
                    );
                    println!(
                        "  codesign     : {} (authority={}, id={}, keychain_acl_stable={})",
                        st.code_sign.kind,
                        st.code_sign.authority.as_deref().unwrap_or("none"),
                        st.code_sign.identifier.as_deref().unwrap_or("none"),
                        st.code_sign.keychain_acl_stable
                    );
                }
                0
            }
            Err(e) => {
                eprintln!("flip cli status error: {e}");
                1
            }
        },
        CliManageAction::Install {
            user,
            target_exe,
            json,
        } => {
            let scope = if user {
                CliInstallScope::User
            } else {
                CliInstallScope::System
            };
            match install_cli_entry(scope, target_exe.as_deref()) {
                Ok(st) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&st).unwrap_or_else(|_| "{}".into())
                        );
                    } else {
                        let t = if user {
                            &st.user_target
                        } else {
                            &st.system_target
                        };
                        println!(
                            "Installed flip CLI symlink: {} -> {}",
                            t.path,
                            t.points_to.as_deref().unwrap_or(&st.recommended_exe_path)
                        );
                        if !t.dir_in_path {
                            println!(
                                "Note: add `{}` to your shell PATH to invoke `flip` directly.",
                                std::path::Path::new(&t.path)
                                    .parent()
                                    .map(|p| p.display().to_string())
                                    .unwrap_or_default()
                            );
                        }
                    }
                    0
                }
                Err(e) => {
                    eprintln!("flip cli install error: {e}");
                    1
                }
            }
        }
        CliManageAction::Uninstall { user, json } => {
            let scope = if user {
                CliInstallScope::User
            } else {
                CliInstallScope::System
            };
            match uninstall_cli_entry(scope) {
                Ok(st) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&st).unwrap_or_else(|_| "{}".into())
                        );
                    } else {
                        let p = if user {
                            &st.user_target.path
                        } else {
                            &st.system_target.path
                        };
                        println!("Removed flip CLI symlink: {p}");
                    }
                    0
                }
                Err(e) => {
                    eprintln!("flip cli uninstall error: {e}");
                    1
                }
            }
        }
    }
}

fn load_update_defaults() -> (String, String, Option<String>) {
    let Ok(paths) = FlipPaths::resolve() else {
        return (String::new(), String::new(), None);
    };
    let Ok(store) = open_cli_store(&paths) else {
        return (String::new(), String::new(), None);
    };
    match store.get_settings() {
        Ok(cfg) => (
            cfg.updates.endpoint_url,
            cfg.updates.public_key,
            cfg.updates.skipped_version,
        ),
        Err(_) => (String::new(), String::new(), None),
    }
}

fn run_update(action: UpdateAction) -> i32 {
    match action {
        UpdateAction::Check {
            endpoint,
            pubkey,
            json,
        } => {
            let (def_ep, def_pk, skipped) = if endpoint.is_none() || pubkey.is_none() {
                load_update_defaults()
            } else {
                (String::new(), String::new(), None)
            };
            let ep = endpoint.unwrap_or(def_ep);
            let pk = pubkey.unwrap_or(def_pk);
            match check_for_updates(&ep, &pk, env!("CARGO_PKG_VERSION"), skipped.as_deref()) {
                Ok(res) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".into())
                        );
                    } else {
                        println!(
                            "flip update check: current=v{} latest=v{} status={:?} signature_verified={}",
                            res.current_version,
                            res.latest_version,
                            res.status,
                            res.signature_verified
                        );
                        if let Some(ref asset) = res.asset {
                            println!("  platform : {}", res.platform);
                            println!("  url      : {}", asset.url);
                            println!("  sha256   : {}", asset.sha256);
                            println!("  size     : {} bytes", asset.size);
                        }
                        if !res.notes.trim().is_empty() {
                            println!("  notes    :\n{}", res.notes);
                        }
                    }
                    0
                }
                Err(e) => {
                    eprintln!("flip update check failed: {e}");
                    1
                }
            }
        }
        UpdateAction::Download {
            endpoint,
            pubkey,
            output_dir,
            json,
        } => {
            let (def_ep, def_pk, _) = if endpoint.is_none() || pubkey.is_none() {
                load_update_defaults()
            } else {
                (String::new(), String::new(), None)
            };
            let ep = endpoint.unwrap_or(def_ep);
            let pk = pubkey.unwrap_or(def_pk);
            match download_verified_update(&ep, &pk, output_dir.as_deref()) {
                Ok(dl) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&dl).unwrap_or_else(|_| "{}".into())
                        );
                    } else {
                        println!(
                            "Verified update downloaded: {} ({} bytes, sha256={})",
                            dl.saved_path, dl.bytes, dl.sha256
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("flip update download failed: {e}");
                    1
                }
            }
        }
        UpdateAction::Keygen {
            out_secret,
            out_public,
            json,
        } => match save_update_keypair_files(&out_secret, &out_public) {
            Ok(kp) => {
                if json {
                    let out = serde_json::json!({
                        "secretPath": out_secret.display().to_string(),
                        "publicPath": out_public.display().to_string(),
                        "publicKey": kp.public_key_base64,
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
                    );
                } else {
                    println!("Generated Ed25519 release signing keypair:");
                    println!("  secret (0600): {}", out_secret.display());
                    println!("  public       : {}", out_public.display());
                    println!("  publicKey    : {}", kp.public_key_base64);
                }
                0
            }
            Err(e) => {
                eprintln!("flip update keygen failed: {e}");
                1
            }
        },
        UpdateAction::Sign {
            version,
            platform,
            artifact,
            url,
            secret_key,
            notes,
            notes_file,
            output,
            merge,
        } => {
            let raw_sk = match std::fs::read_to_string(&secret_key) {
                Ok(s) => Zeroizing::new(s),
                Err(e) => {
                    eprintln!("failed to read secret key {}: {e}", secret_key.display());
                    return 1;
                }
            };
            let sk = match parse_secret_key(&raw_sk) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("invalid secret key: {e}");
                    return 1;
                }
            };
            let resolved_notes = if let Some(nf) = notes_file {
                match std::fs::read_to_string(&nf) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("failed to read notes file {}: {e}", nf.display());
                        return 1;
                    }
                }
            } else {
                notes
            };
            let existing = if merge && output.is_file() {
                std::fs::read(&output)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<UpdateManifest>(&b).ok())
            } else {
                None
            };
            let plat = platform.unwrap_or_else(|| current_platform_key().to_string());
            match sign_release_artifact(
                &version,
                &plat,
                &artifact,
                &url,
                &resolved_notes,
                &sk,
                existing,
            ) {
                Ok(manifest) => {
                    if let Some(parent) = output.parent()
                        && !parent.as_os_str().is_empty()
                        && let Err(e) = std::fs::create_dir_all(parent)
                    {
                        eprintln!("failed to create output dir: {e}");
                        return 1;
                    }
                    let bytes = match serde_json::to_vec_pretty(&manifest) {
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!("failed to serialize manifest: {e}");
                            return 1;
                        }
                    };
                    if let Err(e) = std::fs::write(&output, bytes) {
                        eprintln!("failed to write {}: {e}", output.display());
                        return 1;
                    }
                    println!(
                        "Signed release manifest v{} ({}) -> {}",
                        manifest.version,
                        plat,
                        output.display()
                    );
                    0
                }
                Err(e) => {
                    eprintln!("flip update sign failed: {e}");
                    1
                }
            }
        }
        UpdateAction::Verify { manifest, pubkey } => {
            let pk_text = if std::path::Path::new(&pubkey).is_file() {
                match std::fs::read_to_string(&pubkey) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("failed to read pubkey file: {e}");
                        return 1;
                    }
                }
            } else {
                pubkey
            };
            let vk = match parse_public_key(&pk_text) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("invalid public key: {e}");
                    return 1;
                }
            };
            let raw = match std::fs::read(&manifest) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("failed to read manifest {}: {e}", manifest.display());
                    return 1;
                }
            };
            let parsed: UpdateManifest = match serde_json::from_slice(&raw) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("invalid manifest JSON: {e}");
                    return 1;
                }
            };
            match verify_manifest(&parsed, &vk) {
                Ok(()) => {
                    println!(
                        "OK: manifest v{} Ed25519 signature verified ({} platform(s))",
                        parsed.version,
                        parsed.platforms.len()
                    );
                    0
                }
                Err(e) => {
                    eprintln!("VERIFY FAILED: {e}");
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
            try_dispatch_early_from(["flip", "ssh://user@example.invalid:2222"]),
            CliOutcome::LaunchGui
        );
        for arg in [
            "ssh://",
            "ssh://bad host",
            "ssh://bad\nurl",
            "ssh://host:bad",
            "ssh://user:pwd@host",
        ] {
            assert!(matches!(
                try_dispatch_early_from(["flip", arg]),
                CliOutcome::Exit(_)
            ));
        }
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
            try_dispatch_early_from(["flip", "cli", "--help"]),
            CliOutcome::Exit(0)
        );
        assert_eq!(
            try_dispatch_early_from(["flip", "update", "--help"]),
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
