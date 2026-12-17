use serde::{Deserialize, Serialize};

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
}

fn default_true_term() -> bool {
    true
}

impl Default for TerminalSettings {
    fn default() -> Self {
        Self {
            font_family: "SF Mono, Menlo, Monaco, monospace".into(),
            font_size: 13,
            line_height: 1.25,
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
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppearanceSettings {
    pub theme_id: String,
    pub language: String, // "zh-CN" | "en"
    pub sidebar_collapsed: bool,
}

impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            theme_id: "flip-dark".into(),
            language: "zh-CN".into(),
            sidebar_collapsed: false,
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
        }
    }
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
}

fn default_sftp_concurrency() -> u8 {
    4
}

fn default_editor_cmd() -> String {
    "open -t".into()
}

impl Default for SftpSettings {
    fn default() -> Self {
        Self {
            default_local_dir: None,
            follow_cwd: true,
            max_concurrent_transfers: 4,
            editor_command: "open -t".into(),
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

pub fn builtin_themes() -> Vec<ThemeDefinition> {
    vec![
        ThemeDefinition {
            id: "flip-dark".into(),
            name: "flip Dark".into(),
            is_builtin: true,
            colors: ThemeColors {
                ui_bg: "#0b0d12".into(),
                ui_surface: "#12151e".into(),
                ui_surface_alt: "#181c28".into(),
                ui_border: "#252b3b".into(),
                ui_text: "#e6eaf2".into(),
                ui_text_muted: "#8a94a8".into(),
                ui_accent: "#58a6ff".into(),
                ui_danger: "#f85149".into(),
                term_background: "#0d1017".into(),
                term_foreground: "#e6edf3".into(),
                term_cursor: "#58a6ff".into(),
                term_selection: "rgba(88, 166, 255, 0.28)".into(),
                ansi: [
                    "#1b1f2a".into(), "#ff7b72".into(), "#3fb950".into(), "#d29922".into(),
                    "#58a6ff".into(), "#bc8cff".into(), "#39c5cf".into(), "#b1bac4".into(),
                    "#6e7681".into(), "#ffa198".into(), "#56d364".into(), "#e3b341".into(),
                    "#79c0ff".into(), "#d2a8ff".into(), "#56d4dd".into(), "#f0f6fc".into(),
                ],
            },
        },
        ThemeDefinition {
            id: "flip-light".into(),
            name: "flip Light".into(),
            is_builtin: true,
            colors: ThemeColors {
                ui_bg: "#f5f7fa".into(),
                ui_surface: "#ffffff".into(),
                ui_surface_alt: "#eef1f6".into(),
                ui_border: "#d8dee9".into(),
                ui_text: "#1f2430".into(),
                ui_text_muted: "#5f6b7d".into(),
                ui_accent: "#0969da".into(),
                ui_danger: "#cf222e".into(),
                term_background: "#ffffff".into(),
                term_foreground: "#1f2328".into(),
                term_cursor: "#0969da".into(),
                term_selection: "rgba(9, 105, 218, 0.22)".into(),
                ansi: [
                    "#24292f".into(), "#cf222e".into(), "#116329".into(), "#9a6700".into(),
                    "#0969da".into(), "#8250df".into(), "#1b7c83".into(), "#6e7781".into(),
                    "#57606a".into(), "#a40e26".into(), "#1a7f37".into(), "#bf8700".into(),
                    "#218bff".into(), "#a475f9".into(), "#3192aa".into(), "#8c959f".into(),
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
                ui_text_muted: "#839496".into(),
                ui_accent: "#2aa198".into(),
                ui_danger: "#dc322f".into(),
                term_background: "#002b36".into(),
                term_foreground: "#93a1a1".into(),
                term_cursor: "#2aa198".into(),
                term_selection: "rgba(42, 161, 152, 0.28)".into(),
                ansi: [
                    "#073642".into(), "#dc322f".into(), "#859900".into(), "#b58900".into(),
                    "#268bd2".into(), "#d33682".into(), "#2aa198".into(), "#eee8d5".into(),
                    "#586e75".into(), "#cb4b16".into(), "#586e75".into(), "#657b83".into(),
                    "#839496".into(), "#6c71c4".into(), "#93a1a1".into(), "#fdf6e3".into(),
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
                ui_text_muted: "#7aa2f7".into(),
                ui_accent: "#7aa2f7".into(),
                ui_danger: "#f7768e".into(),
                term_background: "#1a1b26".into(),
                term_foreground: "#c0caf5".into(),
                term_cursor: "#c0caf5".into(),
                term_selection: "rgba(122, 162, 247, 0.28)".into(),
                ansi: [
                    "#15161e".into(), "#f7768e".into(), "#9ece6a".into(), "#e0af68".into(),
                    "#7aa2f7".into(), "#bb9af7".into(), "#7dcfff".into(), "#a9b1d6".into(),
                    "#414868".into(), "#f7768e".into(), "#9ece6a".into(), "#e0af68".into(),
                    "#7aa2f7".into(), "#bb9af7".into(), "#7dcfff".into(), "#c0caf5".into(),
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
    if hex.len() == 6 {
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
    if val.get("colors").and_then(|c| c.get("termBackground")).is_some() {
        let mut def: ThemeDefinition = serde_json::from_value(val).map_err(|e| {
            crate::error::FlipError::InvalidArgument(format!("invalid Flip theme schema: {e}"))
        })?;
        def.is_builtin = false;
        let builtins = ["flip-dark", "flip-light", "solarized-dark", "tokyo-night"];
        if def.id.trim().is_empty() || builtins.contains(&def.id.as_str()) {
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
        str_any(&["brightPurple", "brightMagenta", "color13"], &ansi_defaults[13]),
        str_any(&["brightCyan", "color14"], &ansi_defaults[14]),
        str_any(&["brightWhite", "color15"], &ansi_defaults[15]),
    ];

    let ui_bg = if light { shift_hex(&bg, -8) } else { shift_hex(&bg, -6) };
    let ui_surface = bg.clone();
    let ui_surface_alt = if light { shift_hex(&bg, -14) } else { shift_hex(&bg, 10) };
    let ui_border = if light { shift_hex(&bg, -34) } else { shift_hex(&bg, 26) };
    let ui_text_muted = str_any(&["brightBlack", "color8"], if light { "#5f6b7d" } else { "#8a94a8" });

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
