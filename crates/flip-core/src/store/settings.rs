use serde::{Deserialize, Serialize};

use flip_primitives::constants::DEFAULT_UPDATE_ENDPOINT;
use flip_primitives::lens::CustomLensRule;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalSettings {
    pub font_family: String,
    pub font_size: u16,
    pub line_height: f32,
    /// Default 10,000 lines per E4 benchmark (~40 MiB/tab); max 100,000 (§6.4 v1.6).
    pub scrollback: u32,
    pub cursor_style: String,
    pub cursor_blink: bool,
    pub bell: bool,
    pub renderer: String, // "webgl" | "dom"
    pub custom_shell: Option<String>,
    pub right_click_paste: bool,
    pub mac_option_is_meta: bool,
    pub osc52_clipboard: bool,
    pub paste_confirm_bytes: usize,
    #[serde(default = "default_true_term")]
    pub shell_integration_enabled: bool,
    #[serde(default)]
    pub skip_runtime_shells: bool,
    #[serde(default = "default_term_padding")]
    pub padding_px: u16,
    #[serde(default = "default_true_term")]
    pub autocomplete_enabled: bool,
    /// Terminal completion mode: "ghost" (inline ghost text + Ctrl+Space popup),
    /// "manual" (Ctrl+Space popup only), or "off" (no Flip completion UI).
    /// `None` migrates automatically from `autocomplete_enabled` (`true` -> "ghost", `false` -> "off").
    #[serde(default)]
    pub autocomplete_mode: Option<String>,
    /// Opt-in: intercept plain Tab to show Flip's remote path-completion popup (waits for echo and
    /// lists the remote directory before falling back to the shell). Default `false`: Tab is sent
    /// to the shell immediately for native, zero-latency completion. Ignored when mode is "off".
    #[serde(default)]
    pub tab_path_completion: bool,
    /// Copy selected terminal text to clipboard automatically upon mouse selection release.
    #[serde(default)]
    pub copy_on_select: bool,
    /// Prompt before closing/quitting while active SSH sessions or port-forward tunnels are running.
    #[serde(default = "default_true_term")]
    pub confirm_on_close: bool,
    /// Show subtle completion badge / toast when a long (>5s) command finishes in a background tab.
    #[serde(default = "default_true_term")]
    pub notify_background_command: bool,
    /// Allow terminal OSC 9/99/777 notifications as in-app toasts and parked badges (redacted, rate-limited).
    #[serde(default = "default_true_term")]
    pub osc_notifications_enabled: bool,
    /// Optional v0.5.x menu-bar keep-alive: closing the main window hides it to the tray instead of exiting.
    /// Defaults to `false` to preserve standard close behavior.
    #[serde(default)]
    pub keep_alive_in_tray: bool,
    /// When `keep_alive_in_tray` hides the main window, automatically terminate active private terminal & SFTP sessions.
    #[serde(default = "default_true_term")]
    pub close_private_on_hide: bool,
    /// Enable programming font ligatures via lazily loaded `@xterm/addon-ligatures`.
    #[serde(default)]
    pub enable_ligatures: bool,
    /// Enable inline terminal images (Sixel / iTerm2 OSC 1337) via lazily loaded `@xterm/addon-image`.
    #[serde(default)]
    pub enable_inline_images: bool,
    /// Pin the active OSC 133 command header at the top of the viewport while scrolling long output.
    #[serde(default = "default_true_term")]
    pub sticky_command_header: bool,
    /// Optional macOS system-wide global hotkey to show/hide Flip (e.g. `Option+Space`). Off by default.
    #[serde(default)]
    pub global_hotkey: Option<String>,
    /// Position Flip as a top-edge Quake drop-down window when toggled by `global_hotkey`.
    #[serde(default)]
    pub quake_mode: bool,
    /// Require macOS Touch ID / biometric verification on launch to unlock the Vault.
    #[serde(default)]
    pub require_touch_id_on_launch: bool,
}

fn default_true_term() -> bool {
    true
}

fn default_term_padding() -> u16 {
    12
}

impl Default for TerminalSettings {
    fn default() -> Self {
        Self {
            font_family: "SF Mono, Menlo, Monaco, monospace".into(),
            font_size: 13,
            line_height: 1.32,
            scrollback: 10_000,
            cursor_style: "bar".into(),
            cursor_blink: true,
            bell: false,
            renderer: "webgl".into(),
            custom_shell: None,
            right_click_paste: false,
            mac_option_is_meta: false,
            osc52_clipboard: false,
            paste_confirm_bytes: 4096,
            shell_integration_enabled: true,
            skip_runtime_shells: false,
            padding_px: default_term_padding(),
            autocomplete_enabled: true,
            autocomplete_mode: Some("ghost".into()),
            tab_path_completion: false,
            copy_on_select: false,
            confirm_on_close: true,
            notify_background_command: true,
            osc_notifications_enabled: true,
            keep_alive_in_tray: false,
            close_private_on_hide: true,
            enable_ligatures: false,
            enable_inline_images: false,
            sticky_command_header: true,
            global_hotkey: None,
            quake_mode: false,
            require_touch_id_on_launch: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowGeometry {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub maximized: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppearanceSettings {
    pub theme_id: String,
    pub language: String, // "zh-CN" | "en"
    /// Startup defaults to minimalist 52px icon rail (`true`), persisted across reloads.
    #[serde(default = "default_true")]
    pub sidebar_collapsed: bool,
    /// Orthogonal UI aesthetic skeleton: "obsidian" | "quartz" | "braun" | "zen"
    #[serde(default = "default_ui_style")]
    pub ui_style: String,
    /// Layout density: "compact" | "comfortable" | "spacious"
    #[serde(default = "default_ui_density")]
    pub ui_density: String,
    /// UI font family preset ("system" | "mono") or custom CSS font-family name
    #[serde(default = "default_ui_font_family")]
    pub ui_font_family: String,
    /// Base UI font size in px (12..=16)
    #[serde(default = "default_ui_font_size")]
    pub ui_font_size: u16,
    /// Tab chrome style override: "auto" | "pill" | "underline" | "machined"
    #[serde(default = "default_tab_style")]
    pub tab_style: String,
    /// Quiet 26px bottom telemetry status bar
    #[serde(default = "default_true")]
    pub show_status_bar: bool,
    /// Explicit reduced motion override (in addition to OS prefers-reduced-motion)
    #[serde(default)]
    pub reduce_motion: bool,
    /// Explicit high-contrast mode (enforces stronger borders and disables idle sidebar dimming)
    #[serde(default)]
    pub high_contrast: bool,
}

fn default_ui_style() -> String {
    "obsidian".into()
}
fn default_ui_density() -> String {
    "comfortable".into()
}
fn default_ui_font_family() -> String {
    "system".into()
}
fn default_ui_font_size() -> u16 {
    13
}
fn default_tab_style() -> String {
    "auto".into()
}

impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            theme_id: "flip-dark".into(),
            language: "zh-CN".into(),
            sidebar_collapsed: true,
            ui_style: default_ui_style(),
            ui_density: default_ui_density(),
            ui_font_family: default_ui_font_family(),
            ui_font_size: default_ui_font_size(),
            tab_style: default_tab_style(),
            show_status_bar: true,
            reduce_motion: false,
            high_contrast: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshGlobalSettings {
    #[serde(default = "default_true")]
    pub strict_host_key_checking: bool,
    #[serde(default)]
    pub sync_system_known_hosts: bool,
    #[serde(default = "default_keepalive")]
    pub keepalive_interval_secs: u32,
    #[serde(default = "default_keepalive_max")]
    pub keepalive_count_max: u32,
    #[serde(default)]
    pub auto_reconnect: bool,
    #[serde(default = "default_true")]
    pub remote_shell_integration: bool,
}

fn default_true() -> bool {
    true
}

fn default_keepalive() -> u32 {
    30
}

fn default_keepalive_max() -> u32 {
    3
}

impl Default for SshGlobalSettings {
    fn default() -> Self {
        Self {
            strict_host_key_checking: true,
            sync_system_known_hosts: false,
            keepalive_interval_secs: 30,
            keepalive_count_max: 3,
            auto_reconnect: false,
            remote_shell_integration: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpBookmark {
    pub id: String,
    #[serde(default)]
    pub host_id: Option<String>,
    pub label: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpSettings {
    #[serde(default)]
    pub default_local_dir: Option<String>,
    #[serde(default = "default_true")]
    pub follow_cwd: bool,
    #[serde(default = "default_sftp_concurrency")]
    pub max_concurrent_transfers: u8,
    #[serde(default = "default_editor_cmd")]
    pub editor_command: String,
    /// Remote auto-backup policy for editor saves: `"prod_and_unknown"` (default) | `"prod_only"` | `"always"` | `"never"`.
    #[serde(default = "default_auto_backup_on_edit")]
    pub auto_backup_on_edit: String,
    /// Maximum number of `.flip-bak.<name>.<ts>` backups retained per edited file (default 5).
    #[serde(default = "default_max_remote_backups")]
    pub max_remote_backups_per_file: u8,
    /// Saved host-scoped or global SFTP quick-jump directory bookmarks.
    #[serde(default)]
    pub bookmarks: Vec<SftpBookmark>,
}

fn default_sftp_concurrency() -> u8 {
    4
}

fn default_editor_cmd() -> String {
    "open -t".into()
}

fn default_auto_backup_on_edit() -> String {
    "prod_and_unknown".into()
}

fn default_max_remote_backups() -> u8 {
    5
}

impl Default for SftpSettings {
    fn default() -> Self {
        Self {
            default_local_dir: None,
            follow_cwd: true,
            max_concurrent_transfers: 4,
            editor_command: "open -t".into(),
            auto_backup_on_edit: default_auto_backup_on_edit(),
            max_remote_backups_per_file: default_max_remote_backups(),
            bookmarks: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingSettings {
    /// Privacy-first default: recording is OFF until explicitly enabled (§6.10).
    #[serde(default)]
    pub enabled: bool,
    /// Input capture is OFF by default; enabling requires explicit user confirmation.
    #[serde(default)]
    pub record_input: bool,
    /// Encrypted FLIPCAST1 + HKDF sidecar ON by default.
    #[serde(default = "default_true")]
    pub encrypt: bool,
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    #[serde(default = "default_max_total_mib")]
    pub max_total_mib: u64,
    #[serde(default)]
    pub confirmed_first_enable: bool,
}

fn default_retention_days() -> u32 {
    30
}

fn default_max_total_mib() -> u64 {
    2048
}

impl Default for RecordingSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            record_input: false,
            encrypt: true,
            retention_days: 30,
            max_total_mib: 2048,
            confirmed_first_enable: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortcutSettings {
    #[serde(default = "default_sc_new_tab")]
    pub new_tab: String,
    #[serde(default = "default_sc_close_tab")]
    pub close_tab: String,
    #[serde(default = "default_sc_palette")]
    pub command_palette: String,
    #[serde(default = "default_sc_search")]
    pub terminal_search: String,
    #[serde(default = "default_sc_settings")]
    pub settings: String,
    #[serde(default = "default_sc_sidebar")]
    pub toggle_sidebar: String,
    #[serde(default = "default_sc_split_v")]
    pub split_vertical: String,
    #[serde(default = "default_sc_split_h")]
    pub split_horizontal: String,
    #[serde(default = "default_sc_history")]
    pub history_search: String,
    #[serde(default = "default_sc_next_tab")]
    pub next_tab: String,
    #[serde(default = "default_sc_prev_tab")]
    pub prev_tab: String,
}

fn default_sc_new_tab() -> String {
    "Mod+T".into()
}
fn default_sc_close_tab() -> String {
    "Mod+W".into()
}
fn default_sc_palette() -> String {
    "Mod+K".into()
}
fn default_sc_search() -> String {
    "Mod+F".into()
}
fn default_sc_settings() -> String {
    "Mod+,".into()
}
fn default_sc_sidebar() -> String {
    "Mod+B".into()
}
fn default_sc_split_v() -> String {
    "Mod+D".into()
}
fn default_sc_split_h() -> String {
    "Mod+Shift+D".into()
}
fn default_sc_history() -> String {
    "Mod+R".into()
}
fn default_sc_next_tab() -> String {
    "Mod+Shift+]".into()
}
fn default_sc_prev_tab() -> String {
    "Mod+Shift+[".into()
}

impl Default for ShortcutSettings {
    fn default() -> Self {
        Self {
            new_tab: default_sc_new_tab(),
            close_tab: default_sc_close_tab(),
            command_palette: default_sc_palette(),
            terminal_search: default_sc_search(),
            settings: default_sc_settings(),
            toggle_sidebar: default_sc_sidebar(),
            split_vertical: default_sc_split_v(),
            split_horizontal: default_sc_split_h(),
            history_search: default_sc_history(),
            next_tab: default_sc_next_tab(),
            prev_tab: default_sc_prev_tab(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSettings {
    /// Disabled by default for strict security (§6.16).
    #[serde(default)]
    pub server_enabled: bool,
    #[serde(default)]
    pub auto_launch: bool,
    #[serde(default = "default_mcp_approval_timeout")]
    pub approval_timeout_secs: u64,
    #[serde(default = "default_mcp_max_lines")]
    pub max_output_lines: usize,
    #[serde(default = "default_mcp_max_bytes")]
    pub max_output_bytes: usize,
    #[serde(default = "default_mcp_max_sftp_bytes")]
    pub max_sftp_read_bytes: usize,
    #[serde(default = "default_mcp_cmd_timeout")]
    pub command_timeout_secs: u64,
    /// High-risk config export/import tools are NOT exposed by default (§6.16A).
    #[serde(default)]
    pub expose_config_tools: bool,
    /// Approval policy for scope-authorized MCP clients:
    /// - `"strict"`: prompt on every write/connect/exec operation
    /// - `"smart"` (default): auto-approve connections & safe read-only commands; prompt on mutations & file writes
    /// - `"auto"`: auto-approve all scope-authorized operations except catastrophic commands (`rm -rf /`, `mkfs`, `reboot`, etc.)
    #[serde(default = "default_mcp_approval_policy")]
    pub approval_policy: String,
    /// Automatically group sequential MCP `connect_host` tabs from the same host group into one split-pane tab.
    #[serde(default = "default_true_mcp_setting")]
    pub auto_split_same_group: bool,
    /// Approval presentation mode (v0.5.0 D1):
    /// - `"hybrid"` (default): routine non-PROD approvals enter non-invasive queue silently without focusing window;
    ///   PROD mutations/exec, unknown-env batch mutations, dangerous ops, and first-time client auth surface top card.
    /// - `"non_invasive"`: all approval requests enter queue/badge silently without stealing focus.
    /// - `"modal"`: legacy mode — every approval focuses main window and surfaces modal card.
    #[serde(default = "default_mcp_approval_presentation")]
    pub approval_presentation: String,
}

fn default_mcp_approval_timeout() -> u64 {
    60
}
fn default_mcp_max_lines() -> usize {
    2000
}
fn default_mcp_max_bytes() -> usize {
    256 * 1024
}
fn default_mcp_max_sftp_bytes() -> usize {
    1024 * 1024
}
fn default_mcp_cmd_timeout() -> u64 {
    30
}
fn default_mcp_approval_policy() -> String {
    "smart".into()
}
fn default_true_mcp_setting() -> bool {
    true
}
fn default_mcp_approval_presentation() -> String {
    "hybrid".into()
}

impl Default for McpSettings {
    fn default() -> Self {
        Self {
            server_enabled: false,
            auto_launch: false,
            approval_timeout_secs: default_mcp_approval_timeout(),
            max_output_lines: default_mcp_max_lines(),
            max_output_bytes: default_mcp_max_bytes(),
            max_sftp_read_bytes: default_mcp_max_sftp_bytes(),
            command_timeout_secs: default_mcp_cmd_timeout(),
            expose_config_tools: false,
            approval_policy: default_mcp_approval_policy(),
            auto_split_same_group: default_true_mcp_setting(),
            approval_presentation: default_mcp_approval_presentation(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HighlightRule {
    pub id: String,
    pub name: String,
    pub pattern: String,
    pub color: String,
    #[serde(default)]
    pub bold: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional host scope (`None` applies globally).
    #[serde(default)]
    pub host_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HighlightSettings {
    /// Disabled by default for zero overhead on cold start; toggleable in Settings / Cmd+K.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_highlight_rules")]
    pub rules: Vec<HighlightRule>,
}

pub fn default_highlight_rules() -> Vec<HighlightRule> {
    vec![
        HighlightRule {
            id: "hl-error".into(),
            name: "Errors & Fatals".into(),
            pattern: r"\b(ERROR|FATAL|CRITICAL|PANIC|EXCEPTION|FAILED)\b".into(),
            color: "#f87171".into(),
            bold: true,
            enabled: true,
            host_id: None,
        },
        HighlightRule {
            id: "hl-warn".into(),
            name: "Warnings".into(),
            pattern: r"\b(WARN|WARNING|DEPRECATED|TIMEOUT)\b".into(),
            color: "#fbbf24".into(),
            bold: true,
            enabled: true,
            host_id: None,
        },
        HighlightRule {
            id: "hl-http-err".into(),
            name: "HTTP 4xx / 5xx".into(),
            pattern: r"\b(40[0-9]|429|50[0-9])\b".into(),
            color: "#fb7185".into(),
            bold: false,
            enabled: true,
            host_id: None,
        },
        HighlightRule {
            id: "hl-ipv4".into(),
            name: "IPv4 Addresses".into(),
            pattern: r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b".into(),
            color: "#38bdf8".into(),
            bold: false,
            enabled: true,
            host_id: None,
        },
        HighlightRule {
            id: "hl-latency".into(),
            name: "Latency (ms / s)".into(),
            pattern: r"\b\d+(?:\.\d+)?(?:ms|µs|us)\b".into(),
            color: "#34d399".into(),
            bold: false,
            enabled: true,
            host_id: None,
        },
    ]
}

impl Default for HighlightSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            rules: default_highlight_rules(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncTransportKind {
    #[default]
    Folder,
    Git,
    Webdav,
    S3,
}

impl SyncTransportKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Folder => "folder",
            Self::Git => "git",
            Self::Webdav => "webdav",
            Self::S3 => "s3",
        }
    }
}

fn default_git_sync_branch() -> String {
    "main".into()
}

fn default_sync_bundle_file() -> String {
    "flip-sync.flip".into()
}

fn default_webdav_auth_mode() -> String {
    "basic".into()
}

fn default_s3_region() -> String {
    "auto".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitSyncConfig {
    #[serde(default)]
    pub repo_url: String,
    #[serde(default = "default_git_sync_branch")]
    pub branch: String,
    #[serde(default = "default_sync_bundle_file")]
    pub file_path: String,
    #[serde(default)]
    pub ssh_key_path: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
}

impl Default for GitSyncConfig {
    fn default() -> Self {
        Self {
            repo_url: String::new(),
            branch: default_git_sync_branch(),
            file_path: default_sync_bundle_file(),
            ssh_key_path: None,
            username: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebDavSyncConfig {
    #[serde(default)]
    pub endpoint_url: String,
    #[serde(default = "default_sync_bundle_file")]
    pub remote_path: String,
    #[serde(default)]
    pub username: Option<String>,
    /// `"basic"` | `"bearer"`
    #[serde(default = "default_webdav_auth_mode")]
    pub auth_mode: String,
}

impl Default for WebDavSyncConfig {
    fn default() -> Self {
        Self {
            endpoint_url: String::new(),
            remote_path: default_sync_bundle_file(),
            username: None,
            auth_mode: default_webdav_auth_mode(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct S3SyncConfig {
    #[serde(default)]
    pub endpoint_url: String,
    #[serde(default = "default_s3_region")]
    pub region: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default = "default_sync_bundle_file")]
    pub object_key: String,
    #[serde(default)]
    pub access_key_id: String,
    #[serde(default = "default_true")]
    pub force_path_style: bool,
}

impl Default for S3SyncConfig {
    fn default() -> Self {
        Self {
            endpoint_url: String::new(),
            region: default_s3_region(),
            bucket: String::new(),
            object_key: default_sync_bundle_file(),
            access_key_id: String::new(),
            force_path_style: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IcloudSyncSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub transport: SyncTransportKind,
    #[serde(default = "default_icloud_sync_folder")]
    pub folder_path: String,
    #[serde(default)]
    pub git: GitSyncConfig,
    #[serde(default)]
    pub webdav: WebDavSyncConfig,
    #[serde(default)]
    pub s3: S3SyncConfig,
    #[serde(default)]
    pub auto_sync: bool,
    #[serde(default = "default_true")]
    pub include_secrets: bool,
    #[serde(default)]
    pub include_history: bool,
    #[serde(default)]
    pub last_sync_at: Option<String>,
    #[serde(default)]
    pub last_sync_status: Option<String>,
    #[serde(default)]
    pub last_bundle_sha256: Option<String>,
}

pub fn default_icloud_sync_folder() -> String {
    if let Some(home) = dirs::home_dir() {
        #[cfg(target_os = "macos")]
        {
            return home
                .join("Library")
                .join("Mobile Documents")
                .join("com~apple~CloudDocs")
                .join("FlipSync")
                .display()
                .to_string();
        }
        #[cfg(not(target_os = "macos"))]
        {
            return home.join("FlipSync").display().to_string();
        }
    }
    #[cfg(target_os = "macos")]
    {
        "~/Library/Mobile Documents/com~apple~CloudDocs/FlipSync".into()
    }
    #[cfg(not(target_os = "macos"))]
    {
        "~/FlipSync".into()
    }
}

impl Default for IcloudSyncSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            transport: SyncTransportKind::Folder,
            folder_path: default_icloud_sync_folder(),
            git: GitSyncConfig::default(),
            webdav: WebDavSyncConfig::default(),
            s3: S3SyncConfig::default(),
            auto_sync: false,
            include_secrets: true,
            include_history: false,
            last_sync_at: None,
            last_sync_status: None,
            last_bundle_sha256: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSettings {
    /// Master toggle; when false, Flip never initiates update checks.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Strictly OFF by default to guarantee zero unsolicited network traffic on launch (§7.8).
    #[serde(default)]
    pub auto_check_on_launch: bool,
    /// HTTPS (or local file://) URL pointing to a signed `latest.json` manifest.
    #[serde(default)]
    pub endpoint_url: String,
    /// Ed25519 public key (raw 32-byte Base64 or Minisign `RW...` format).
    /// Empty uses the built-in release verification key if compiled in.
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub skipped_version: Option<String>,
    #[serde(default)]
    pub last_checked_at: Option<String>,
    #[serde(default)]
    pub last_known_version: Option<String>,
}

impl Default for UpdateSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_check_on_launch: false,
            endpoint_url: DEFAULT_UPDATE_ENDPOINT.into(),
            public_key: String::new(),
            skipped_version: None,
            last_checked_at: None,
            last_known_version: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiProviderProfile {
    pub id: String,
    pub name: String,
    /// Provider protocol preset: "openai" | "anthropic" | "ollama" | "custom"
    #[serde(default = "default_ai_provider")]
    pub provider: String,
    #[serde(default = "default_ai_base_url")]
    pub base_url: String,
    #[serde(default = "default_ai_model")]
    pub model: String,
    #[serde(default = "default_ai_secret_name")]
    pub api_key_secret_name: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiSettings {
    /// Strictly OFF by default (zero unsolicited network traffic; BYO-Key opt-in).
    #[serde(default)]
    pub enabled: bool,
    /// Provider protocol preset: "openai" | "anthropic" | "ollama" | "custom"
    #[serde(default = "default_ai_provider")]
    pub provider: String,
    /// API base URL (HTTPS required for remote endpoints; plaintext http:// allowed for loopback only).
    #[serde(default = "default_ai_base_url")]
    pub base_url: String,
    /// Model name (e.g. "gpt-4o-mini", "claude-3-5-sonnet-latest", "qwen2.5-coder:7b").
    #[serde(default = "default_ai_model")]
    pub model: String,
    /// Vault secret name storing the provider API key (NEVER plaintext in settings JSON).
    #[serde(default = "default_ai_secret_name")]
    pub api_key_secret_name: String,
    /// Allow AI assistant to discover enabled external MCP tools and suggest tool calls
    /// (every external tool execution still requires explicit per-call user confirmation).
    #[serde(default)]
    pub enable_external_mcp_tools: bool,
    /// Optional multi-provider profiles (backward-compatible with legacy flat settings).
    #[serde(default)]
    pub profiles: Vec<AiProviderProfile>,
    /// Optional active profile ID selecting one entry from `profiles`.
    #[serde(default)]
    pub active_profile_id: Option<String>,
}

fn default_ai_provider() -> String {
    "openai".into()
}

fn default_ai_base_url() -> String {
    "https://api.openai.com/v1".into()
}

fn default_ai_model() -> String {
    "gpt-4o-mini".into()
}

fn default_ai_secret_name() -> String {
    "FLIP_AI_API_KEY".into()
}

impl Default for AiSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: default_ai_provider(),
            base_url: default_ai_base_url(),
            model: default_ai_model(),
            api_key_secret_name: default_ai_secret_name(),
            enable_external_mcp_tools: false,
            profiles: Vec::new(),
            active_profile_id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    #[serde(default)]
    pub terminal: TerminalSettings,
    #[serde(default)]
    pub appearance: AppearanceSettings,
    #[serde(default)]
    pub ssh: SshGlobalSettings,
    #[serde(default)]
    pub sftp: SftpSettings,
    #[serde(default)]
    pub recording: RecordingSettings,
    #[serde(default)]
    pub shortcuts: ShortcutSettings,
    #[serde(default)]
    pub mcp: McpSettings,
    #[serde(default)]
    pub highlight: HighlightSettings,
    #[serde(default)]
    pub icloud_sync: IcloudSyncSettings,
    #[serde(default)]
    pub updates: UpdateSettings,
    #[serde(default)]
    pub ai: AiSettings,
    /// User-defined linear-time declarative Command Lenses (max 32 rules, <= 64 KiB).
    #[serde(default)]
    pub custom_lenses: Vec<CustomLensRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThemeColors {
    pub ui_bg: String,
    pub ui_surface: String,
    pub ui_surface_alt: String,
    pub ui_border: String,
    pub ui_text: String,
    pub ui_text_muted: String,
    pub ui_accent: String,
    pub ui_danger: String,
    pub term_background: String,
    pub term_foreground: String,
    pub term_cursor: String,
    pub term_selection: String,
    pub ansi: [String; 16],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThemeDefinition {
    pub id: String,
    pub name: String,
    pub is_builtin: bool,
    pub colors: ThemeColors,
}

pub const BUILTIN_THEME_IDS: &[&str] = &[
    "flip-dark",
    "flip-light",
    "quartz-dark",
    "braun-dark",
    "braun-light",
    "solarized-dark",
    "tokyo-night",
];

pub fn builtin_themes() -> Vec<ThemeDefinition> {
    vec![
        ThemeDefinition {
            id: "flip-dark".into(),
            name: "Obsidian Dark".into(),
            is_builtin: true,
            colors: ThemeColors {
                ui_bg: "#0c0d10".into(),
                ui_surface: "#14151a".into(),
                ui_surface_alt: "#1b1d24".into(),
                ui_border: "#262830".into(),
                ui_text: "#ededf0".into(),
                ui_text_muted: "#989aa6".into(),
                ui_accent: "#38bdf8".into(),
                ui_danger: "#fb7185".into(),
                term_background: "#09090b".into(),
                term_foreground: "#ededf0".into(),
                term_cursor: "#38bdf8".into(),
                term_selection: "rgba(56, 189, 248, 0.24)".into(),
                ansi: [
                    "#18181b".into(),
                    "#f43f5e".into(),
                    "#34d399".into(),
                    "#f59e0b".into(),
                    "#38bdf8".into(),
                    "#a78bfa".into(),
                    "#2dd4bf".into(),
                    "#d4d4d8".into(),
                    "#52525b".into(),
                    "#fb7185".into(),
                    "#6ee7b7".into(),
                    "#fbbf24".into(),
                    "#7dd3fc".into(),
                    "#c4b5fd".into(),
                    "#5eead4".into(),
                    "#fafafa".into(),
                ],
            },
        },
        ThemeDefinition {
            id: "flip-light".into(),
            name: "Alabaster Light".into(),
            is_builtin: true,
            colors: ThemeColors {
                ui_bg: "#f6f6f4".into(),
                ui_surface: "#ffffff".into(),
                ui_surface_alt: "#ecece8".into(),
                ui_border: "#deded8".into(),
                ui_text: "#141413".into(),
                ui_text_muted: "#5c5c58".into(),
                ui_accent: "#0369a1".into(),
                ui_danger: "#be123c".into(),
                term_background: "#ffffff".into(),
                term_foreground: "#141413".into(),
                term_cursor: "#0284c7".into(),
                term_selection: "rgba(2, 132, 199, 0.18)".into(),
                ansi: [
                    "#18181b".into(),
                    "#e11d48".into(),
                    "#059669".into(),
                    "#d97706".into(),
                    "#0284c7".into(),
                    "#7c3aed".into(),
                    "#0d9488".into(),
                    "#52525b".into(),
                    "#71717a".into(),
                    "#f43f5e".into(),
                    "#10b981".into(),
                    "#f59e0b".into(),
                    "#0ea5e9".into(),
                    "#8b5cf6".into(),
                    "#14b8a6".into(),
                    "#27272a".into(),
                ],
            },
        },
        ThemeDefinition {
            id: "quartz-dark".into(),
            name: "Quartz Slate".into(),
            is_builtin: true,
            colors: ThemeColors {
                ui_bg: "#0e121b".into(),
                ui_surface: "#151b28".into(),
                ui_surface_alt: "#1d2536".into(),
                ui_border: "#2a3449".into(),
                ui_text: "#f1f5f9".into(),
                ui_text_muted: "#94a3b8".into(),
                ui_accent: "#7dd3fc".into(),
                ui_danger: "#fb7185".into(),
                term_background: "#0b0d13".into(),
                term_foreground: "#f1f5f9".into(),
                term_cursor: "#7dd3fc".into(),
                term_selection: "rgba(125, 211, 252, 0.24)".into(),
                ansi: [
                    "#1e293b".into(),
                    "#fb7185".into(),
                    "#34d399".into(),
                    "#fbbf24".into(),
                    "#7dd3fc".into(),
                    "#c4b5fd".into(),
                    "#5eead4".into(),
                    "#cbd5e1".into(),
                    "#64748b".into(),
                    "#fda4af".into(),
                    "#6ee7b7".into(),
                    "#fde68a".into(),
                    "#bae6fd".into(),
                    "#ddd6fe".into(),
                    "#99f6e4".into(),
                    "#f8fafc".into(),
                ],
            },
        },
        ThemeDefinition {
            id: "braun-dark".into(),
            name: "Braun Graphite".into(),
            is_builtin: true,
            colors: ThemeColors {
                ui_bg: "#141412".into(),
                ui_surface: "#1c1c19".into(),
                ui_surface_alt: "#252521".into(),
                ui_border: "#32322d".into(),
                ui_text: "#ecebe4".into(),
                ui_text_muted: "#9d9b90".into(),
                ui_accent: "#ff5a1f".into(),
                ui_danger: "#f87171".into(),
                term_background: "#0f0f0d".into(),
                term_foreground: "#ecebe4".into(),
                term_cursor: "#ff5a1f".into(),
                term_selection: "rgba(255, 90, 31, 0.25)".into(),
                ansi: [
                    "#20201d".into(),
                    "#ef4444".into(),
                    "#4ade80".into(),
                    "#facc15".into(),
                    "#60a5fa".into(),
                    "#c084fc".into(),
                    "#2dd4bf".into(),
                    "#d6d4cb".into(),
                    "#636259".into(),
                    "#f87171".into(),
                    "#86efac".into(),
                    "#fde047".into(),
                    "#93c5fd".into(),
                    "#d8b4fe".into(),
                    "#5eead4".into(),
                    "#faf9f5".into(),
                ],
            },
        },
        ThemeDefinition {
            id: "braun-light".into(),
            name: "Braun Bone".into(),
            is_builtin: true,
            colors: ThemeColors {
                ui_bg: "#eeece4".into(),
                ui_surface: "#f5f3ec".into(),
                ui_surface_alt: "#e3e0d5".into(),
                ui_border: "#cfcbc0".into(),
                ui_text: "#181714".into(),
                ui_text_muted: "#5b5951".into(),
                ui_accent: "#ad2e05".into(),
                ui_danger: "#b91c1c".into(),
                term_background: "#faf9f5".into(),
                term_foreground: "#181714".into(),
                term_cursor: "#e5430b".into(),
                term_selection: "rgba(229, 67, 11, 0.18)".into(),
                ansi: [
                    "#181714".into(),
                    "#dc2626".into(),
                    "#15803d".into(),
                    "#b45309".into(),
                    "#1d4ed8".into(),
                    "#7e22ce".into(),
                    "#0f766e".into(),
                    "#5b5951".into(),
                    "#8c897f".into(),
                    "#ef4444".into(),
                    "#16a34a".into(),
                    "#d97706".into(),
                    "#2563eb".into(),
                    "#9333ea".into(),
                    "#0d9488".into(),
                    "#2c2b26".into(),
                ],
            },
        },
        ThemeDefinition {
            id: "tokyo-night".into(),
            name: "Tokyo Night".into(),
            is_builtin: true,
            colors: ThemeColors {
                ui_bg: "#16161e".into(),
                ui_surface: "#1a1b26".into(),
                ui_surface_alt: "#24283b".into(),
                ui_border: "#2f354d".into(),
                ui_text: "#c0caf5".into(),
                ui_text_muted: "#9aa5ce".into(),
                ui_accent: "#7aa2f7".into(),
                ui_danger: "#f7768e".into(),
                term_background: "#1a1b26".into(),
                term_foreground: "#c0caf5".into(),
                term_cursor: "#c0caf5".into(),
                term_selection: "rgba(122, 162, 247, 0.28)".into(),
                ansi: [
                    "#15161e".into(),
                    "#f7768e".into(),
                    "#9ece6a".into(),
                    "#e0af68".into(),
                    "#7aa2f7".into(),
                    "#bb9af7".into(),
                    "#7dcfff".into(),
                    "#a9b1d6".into(),
                    "#414868".into(),
                    "#f7768e".into(),
                    "#9ece6a".into(),
                    "#e0af68".into(),
                    "#7aa2f7".into(),
                    "#bb9af7".into(),
                    "#7dcfff".into(),
                    "#c0caf5".into(),
                ],
            },
        },
        ThemeDefinition {
            id: "solarized-dark".into(),
            name: "Solarized Dark".into(),
            is_builtin: true,
            colors: ThemeColors {
                ui_bg: "#00212b".into(),
                ui_surface: "#002b36".into(),
                ui_surface_alt: "#073642".into(),
                ui_border: "#164652".into(),
                ui_text: "#eee8d5".into(),
                ui_text_muted: "#93a1a1".into(),
                ui_accent: "#32bfb5".into(),
                ui_danger: "#f87171".into(),
                term_background: "#002b36".into(),
                term_foreground: "#93a1a1".into(),
                term_cursor: "#2aa198".into(),
                term_selection: "rgba(42, 161, 152, 0.28)".into(),
                ansi: [
                    "#073642".into(),
                    "#dc322f".into(),
                    "#859900".into(),
                    "#b58900".into(),
                    "#268bd2".into(),
                    "#d33682".into(),
                    "#2aa198".into(),
                    "#eee8d5".into(),
                    "#586e75".into(),
                    "#cb4b16".into(),
                    "#586e75".into(),
                    "#657b83".into(),
                    "#839496".into(),
                    "#6c71c4".into(),
                    "#93a1a1".into(),
                    "#fdf6e3".into(),
                ],
            },
        },
    ]
}

fn sanitize_theme_id(name: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        "custom-theme".into()
    } else {
        format!("custom-{slug}")
    }
}

fn parse_hex_rgb(color: &str) -> Option<(u8, u8, u8)> {
    let hex = color.trim().strip_prefix('#')?;
    if hex.is_ascii() && hex.len() == 6 {
        let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
        let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
        let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
        Some((r, g, b))
    } else {
        None
    }
}

fn shift_hex(color: &str, delta: i16) -> String {
    if let Some((r, g, b)) = parse_hex_rgb(color) {
        let adj = |v: u8| -> u8 { (v as i16 + delta).clamp(0, 255) as u8 };
        format!("#{:02x}{:02x}{:02x}", adj(r), adj(g), adj(b))
    } else {
        color.to_string()
    }
}

fn is_light_hex(color: &str) -> bool {
    parse_hex_rgb(color)
        .map(|(r, g, b)| (r as u32 * 299 + g as u32 * 587 + b as u32 * 114) / 1000 > 140)
        .unwrap_or(false)
}

pub fn validate_css_color(val: &str) -> crate::error::FlipResult<()> {
    let s = val.trim();
    if s.is_empty() || s.len() > 64 {
        return Err(crate::error::FlipError::InvalidArgument(format!(
            "invalid CSS color length: '{s}'"
        )));
    }
    if let Some(hex) = s.strip_prefix('#') {
        if matches!(hex.len(), 3 | 4 | 6 | 8) && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(());
        }
        return Err(crate::error::FlipError::InvalidArgument(format!(
            "invalid hex color: '{s}'"
        )));
    }
    let lower = s.to_ascii_lowercase();
    let is_func = (lower.starts_with("rgb(")
        || lower.starts_with("rgba(")
        || lower.starts_with("hsl(")
        || lower.starts_with("hsla("))
        && lower.ends_with(')');
    if is_func {
        let inner = &s[s.find('(').unwrap() + 1..s.len() - 1];
        if !inner.is_empty()
            && inner
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, ' ' | ',' | '.' | '%' | '/'))
        {
            return Ok(());
        }
    }
    Err(crate::error::FlipError::InvalidArgument(format!(
        "disallowed CSS color value: '{s}'"
    )))
}

pub fn validate_theme_colors(colors: &ThemeColors) -> crate::error::FlipResult<()> {
    for c in [
        colors.ui_bg.as_str(),
        colors.ui_surface.as_str(),
        colors.ui_surface_alt.as_str(),
        colors.ui_border.as_str(),
        colors.ui_text.as_str(),
        colors.ui_text_muted.as_str(),
        colors.ui_accent.as_str(),
        colors.ui_danger.as_str(),
        colors.term_background.as_str(),
        colors.term_foreground.as_str(),
        colors.term_cursor.as_str(),
        colors.term_selection.as_str(),
    ] {
        validate_css_color(c)?;
    }
    for c in &colors.ansi {
        validate_css_color(c)?;
    }
    Ok(())
}

/// Parse a Flip native ThemeDefinition JSON OR Windows Terminal / xterm 16-color JSON theme (§6.13).
pub fn parse_external_theme_json(raw: &str) -> crate::error::FlipResult<ThemeDefinition> {
    let val: serde_json::Value = serde_json::from_str(raw).map_err(|e| {
        crate::error::FlipError::InvalidArgument(format!("invalid theme JSON: {e}"))
    })?;

    // 1. Native Flip ThemeDefinition JSON (`{ id?, name, colors: { termBackground, ansi: [...] } }`)
    if val
        .get("colors")
        .and_then(|c| c.get("termBackground"))
        .is_some()
    {
        let mut def: ThemeDefinition = serde_json::from_value(val).map_err(|e| {
            crate::error::FlipError::InvalidArgument(format!("invalid Flip theme schema: {e}"))
        })?;
        def.is_builtin = false;
        if def.id.trim().is_empty() || BUILTIN_THEME_IDS.contains(&def.id.as_str()) {
            def.id = sanitize_theme_id(&def.name);
        }
        validate_theme_colors(&def.colors)?;
        return Ok(def);
    }

    // 2. Windows Terminal / xterm JSON (`{ name, background, foreground, black..brightWhite }`)
    let obj = val.as_object().ok_or_else(|| {
        crate::error::FlipError::InvalidArgument("theme JSON must be an object".into())
    })?;

    let str_any = |keys: &[&str], fallback: &str| -> String {
        for k in keys {
            if let Some(s) = obj.get(*k).and_then(|v| v.as_str()) {
                let t = s.trim();
                if !t.is_empty() {
                    return t.to_string();
                }
            }
        }
        fallback.to_string()
    };

    let bg = str_any(&["background", "termBackground"], "");
    let fg = str_any(&["foreground", "termForeground"], "");
    if bg.is_empty() || fg.is_empty() {
        return Err(crate::error::FlipError::InvalidArgument(
            "theme JSON requires 'background' and 'foreground' colors (or Flip 'colors' object)"
                .into(),
        ));
    }
    let name = str_any(&["name", "title"], "Imported Theme");
    let light = is_light_hex(&bg);
    let accent = str_any(&["blue", "brightBlue", "cursorColor", "cursor"], "#58a6ff");
    let danger = str_any(&["red", "brightRed"], "#f85149");
    let cursor = str_any(&["cursorColor", "cursor", "termCursor"], &accent);
    let selection = str_any(
        &["selectionBackground", "selection", "termSelection"],
        if light {
            "rgba(9, 105, 218, 0.22)"
        } else {
            "rgba(88, 166, 255, 0.28)"
        },
    );

    let ansi_defaults = if light {
        &builtin_themes()[1].colors.ansi
    } else {
        &builtin_themes()[0].colors.ansi
    };

    let ansi = [
        str_any(&["black", "color0"], &ansi_defaults[0]),
        str_any(&["red", "color1"], &ansi_defaults[1]),
        str_any(&["green", "color2"], &ansi_defaults[2]),
        str_any(&["yellow", "color3"], &ansi_defaults[3]),
        str_any(&["blue", "color4"], &ansi_defaults[4]),
        str_any(&["purple", "magenta", "color5"], &ansi_defaults[5]),
        str_any(&["cyan", "color6"], &ansi_defaults[6]),
        str_any(&["white", "color7"], &ansi_defaults[7]),
        str_any(&["brightBlack", "color8"], &ansi_defaults[8]),
        str_any(&["brightRed", "color9"], &ansi_defaults[9]),
        str_any(&["brightGreen", "color10"], &ansi_defaults[10]),
        str_any(&["brightYellow", "color11"], &ansi_defaults[11]),
        str_any(&["brightBlue", "color12"], &ansi_defaults[12]),
        str_any(
            &["brightPurple", "brightMagenta", "color13"],
            &ansi_defaults[13],
        ),
        str_any(&["brightCyan", "color14"], &ansi_defaults[14]),
        str_any(&["brightWhite", "color15"], &ansi_defaults[15]),
    ];

    let ui_bg = if light {
        shift_hex(&bg, -8)
    } else {
        shift_hex(&bg, -6)
    };
    let ui_surface = bg.clone();
    let ui_surface_alt = if light {
        shift_hex(&bg, -14)
    } else {
        shift_hex(&bg, 10)
    };
    let ui_border = if light {
        shift_hex(&bg, -34)
    } else {
        shift_hex(&bg, 26)
    };
    let ui_text_muted = str_any(
        &["brightBlack", "color8"],
        if light { "#5f6b7d" } else { "#8a94a8" },
    );

    let colors = ThemeColors {
        ui_bg,
        ui_surface,
        ui_surface_alt,
        ui_border,
        ui_text: fg.clone(),
        ui_text_muted,
        ui_accent: accent,
        ui_danger: danger,
        term_background: bg,
        term_foreground: fg,
        term_cursor: cursor,
        term_selection: selection,
        ansi,
    };
    validate_theme_colors(&colors)?;

    Ok(ThemeDefinition {
        id: sanitize_theme_id(&name),
        name,
        is_builtin: false,
        colors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appearance_defaults_and_legacy_deserialization_preserve_minimal_rail() {
        let def = AppSettings::default();
        assert!(def.appearance.sidebar_collapsed);
        assert_eq!(def.appearance.ui_style, "obsidian");
        assert_eq!(def.appearance.ui_density, "comfortable");
        assert_eq!(def.appearance.ui_font_size, 13);
        assert_eq!(def.appearance.tab_style, "auto");
        assert!(def.appearance.show_status_bar);
        assert!(!def.appearance.high_contrast);
        assert_eq!(def.terminal.padding_px, 12);
        assert_eq!(def.terminal.autocomplete_mode.as_deref(), Some("ghost"));

        // Legacy M5 JSON missing new UI/UE fields deserializes cleanly with defaults
        let legacy = r#"{"themeId":"flip-dark","language":"zh-CN","sidebarCollapsed":false}"#;
        let parsed: AppearanceSettings = serde_json::from_str(legacy).unwrap();
        assert!(!parsed.sidebar_collapsed);
        assert_eq!(parsed.ui_style, "obsidian");
        assert_eq!(parsed.ui_density, "comfortable");
        assert_eq!(parsed.ui_font_size, 13);
        assert!(parsed.show_status_bar);
        assert!(!parsed.high_contrast);

        // Explicit highContrast round-trips via camelCase serde
        let hc_json = r#"{"themeId":"flip-light","language":"en","sidebarCollapsed":true,"highContrast":true}"#;
        let parsed_hc: AppearanceSettings = serde_json::from_str(hc_json).unwrap();
        assert!(parsed_hc.high_contrast);
        let serialized = serde_json::to_value(&parsed_hc).unwrap();
        assert_eq!(serialized["highContrast"], serde_json::Value::Bool(true));

        // Legacy TerminalSettings JSON without autocompleteMode keeps autocompleteEnabled intact
        let mut legacy_term_val = serde_json::to_value(TerminalSettings::default()).unwrap();
        let legacy_obj = legacy_term_val.as_object_mut().unwrap();
        legacy_obj.remove("autocompleteMode");
        legacy_obj.remove("tabPathCompletion");
        legacy_term_val["autocompleteEnabled"] = serde_json::Value::Bool(false);
        let parsed_term: TerminalSettings = serde_json::from_value(legacy_term_val).unwrap();
        assert!(!parsed_term.autocomplete_enabled);
        assert_eq!(parsed_term.autocomplete_mode, None);
        // Pre-existing settings (no `tabPathCompletion`) fall back to native shell Tab.
        assert!(!parsed_term.tab_path_completion);
        assert!(!def.terminal.tab_path_completion);
    }

    fn relative_luminance(hex: &str) -> f64 {
        let (r, g, b) = parse_hex_rgb(hex).expect("built-in theme color must be 6-digit hex");
        let linear = |channel: u8| -> f64 {
            let v = channel as f64 / 255.0;
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
    }

    fn contrast_ratio(fg: &str, bg: &str) -> f64 {
        let l1 = relative_luminance(fg);
        let l2 = relative_luminance(bg);
        let (lighter, darker) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (lighter + 0.05) / (darker + 0.05)
    }

    #[test]
    fn builtin_themes_meet_wcag_aa_text_contrast() {
        let themes = builtin_themes();
        assert_eq!(themes.len(), BUILTIN_THEME_IDS.len());

        for theme in &themes {
            let c = &theme.colors;
            let surfaces = [
                ("ui_bg", c.ui_bg.as_str()),
                ("ui_surface", c.ui_surface.as_str()),
                ("ui_surface_alt", c.ui_surface_alt.as_str()),
            ];
            let foregrounds = [
                ("ui_text", c.ui_text.as_str()),
                ("ui_text_muted", c.ui_text_muted.as_str()),
                ("ui_accent", c.ui_accent.as_str()),
                ("ui_danger", c.ui_danger.as_str()),
            ];

            for (fg_name, fg_hex) in foregrounds {
                for (bg_name, bg_hex) in surfaces {
                    let ratio = contrast_ratio(fg_hex, bg_hex);
                    assert!(
                        ratio >= 4.5,
                        "theme '{}' fails WCAG 1.4.3 AA: {} ({}) on {} ({}) = {:.2}:1 (< 4.5:1)",
                        theme.id,
                        fg_name,
                        fg_hex,
                        bg_name,
                        bg_hex,
                        ratio
                    );
                }
            }
        }
    }

    #[test]
    fn tokyo_night_muted_text_differs_from_accent() {
        let tokyo = builtin_themes()
            .into_iter()
            .find(|t| t.id == "tokyo-night")
            .expect("tokyo-night builtin theme must exist");
        assert_ne!(
            tokyo.colors.ui_text_muted.to_lowercase(),
            tokyo.colors.ui_accent.to_lowercase(),
            "tokyo-night ui_text_muted must not duplicate ui_accent"
        );
    }

    #[test]
    fn reimporting_any_builtin_theme_renames_id_away_from_builtin() {
        for builtin in builtin_themes() {
            assert!(BUILTIN_THEME_IDS.contains(&builtin.id.as_str()));
            let raw = serde_json::to_string(&builtin).unwrap();
            let imported = parse_external_theme_json(&raw).unwrap();
            assert!(!imported.is_builtin);
            assert!(
                !BUILTIN_THEME_IDS.contains(&imported.id.as_str()),
                "imported theme '{}' retained builtin id '{}'",
                builtin.name,
                imported.id
            );
        }
    }
}
