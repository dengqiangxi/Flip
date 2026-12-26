#[cfg(target_os = "macos")]
mod macos;
#[cfg(not(target_os = "macos"))]
mod other;

#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(not(target_os = "macos"))]
pub use other::*;

use serde::{Deserialize, Serialize};

/// Biometric / local device authentication capability reported to the frontend.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BiometricStatus {
    pub available: bool,
    pub biometry_type: String,
    pub message: Option<String>,
}

/// Carbon modifier masks shared across parser tests and macOS Carbon registration.
pub const HOTKEY_MOD_CMD: u32 = 1 << 8;
pub const HOTKEY_MOD_SHIFT: u32 = 1 << 9;
pub const HOTKEY_MOD_OPTION: u32 = 1 << 11;
pub const HOTKEY_MOD_CONTROL: u32 = 1 << 12;

/// Parse a user-supplied global hotkey shortcut (e.g. `"Option+Space"`, `"Ctrl+`"`, `"Cmd+Shift+Space"`, `"F12"`)
/// into `(carbon_keycode, carbon_modifiers)`.
///
/// Requires at least one modifier unless the key is a function key (`F1`–`F12`), so plain characters
/// can never hijack global typing.
pub fn parse_global_hotkey_spec(raw: &str) -> Option<(u32, u32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut modifiers: u32 = 0;
    let mut key_token: Option<&str> = None;

    for part in trimmed.split('+') {
        let tok = part.trim();
        if tok.is_empty() {
            return None;
        }
        let lower = tok.to_ascii_lowercase();
        match lower.as_str() {
            "cmd" | "command" | "meta" | "super" | "cmdorctrl" | "⌘" => {
                modifiers |= HOTKEY_MOD_CMD;
            }
            "ctrl" | "control" | "⌃" => {
                modifiers |= HOTKEY_MOD_CONTROL;
            }
            "alt" | "opt" | "option" | "⌥" => {
                modifiers |= HOTKEY_MOD_OPTION;
            }
            "shift" | "⇧" => {
                modifiers |= HOTKEY_MOD_SHIFT;
            }
            _ => {
                if key_token.is_some() {
                    return None;
                }
                key_token = Some(tok);
            }
        }
    }

    let key = key_token?;
    let (keycode, is_fn_key) = map_key_token_to_carbon_keycode(key)?;
    if modifiers == 0 && !is_fn_key {
        return None;
    }
    Some((keycode, modifiers))
}

fn map_key_token_to_carbon_keycode(key: &str) -> Option<(u32, bool)> {
    let lower = key.trim().to_ascii_lowercase();
    let code = match lower.as_str() {
        "a" => (0, false),
        "s" => (1, false),
        "d" => (2, false),
        "f" => (3, false),
        "h" => (4, false),
        "g" => (5, false),
        "z" => (6, false),
        "x" => (7, false),
        "c" => (8, false),
        "v" => (9, false),
        "b" => (11, false),
        "q" => (12, false),
        "w" => (13, false),
        "e" => (14, false),
        "r" => (15, false),
        "y" => (16, false),
        "t" => (17, false),
        "1" => (18, false),
        "2" => (19, false),
        "3" => (20, false),
        "4" => (21, false),
        "6" => (22, false),
        "5" => (23, false),
        "=" | "equal" => (24, false),
        "9" => (25, false),
        "7" => (26, false),
        "-" | "minus" => (27, false),
        "8" => (28, false),
        "0" => (29, false),
        "]" | "bracketright" => (30, false),
        "o" => (31, false),
        "u" => (32, false),
        "[" | "bracketleft" => (33, false),
        "i" => (34, false),
        "p" => (35, false),
        "enter" | "return" => (36, false),
        "l" => (37, false),
        "j" => (38, false),
        "'" | "quote" => (39, false),
        "k" => (40, false),
        ";" | "semicolon" => (41, false),
        "\\" | "backslash" => (42, false),
        "," | "comma" => (43, false),
        "/" | "slash" => (44, false),
        "n" => (45, false),
        "m" => (46, false),
        "." | "period" => (47, false),
        "tab" => (48, false),
        "space" => (49, false),
        "`" | "~" | "backquote" | "grave" => (50, false),
        "esc" | "escape" => (53, false),
        "f1" => (122, true),
        "f2" => (120, true),
        "f3" => (99, true),
        "f4" => (118, true),
        "f5" => (96, true),
        "f6" => (97, true),
        "f7" => (98, true),
        "f8" => (100, true),
        "f9" => (101, true),
        "f10" => (109, true),
        "f11" => (103, true),
        "f12" => (111, true),
        _ => return None,
    };
    Some(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_global_hotkey_accepts_valid_combos_and_fn_keys() {
        assert_eq!(
            parse_global_hotkey_spec("Option+Space"),
            Some((49, HOTKEY_MOD_OPTION))
        );
        assert_eq!(
            parse_global_hotkey_spec("Ctrl+`"),
            Some((50, HOTKEY_MOD_CONTROL))
        );
        assert_eq!(
            parse_global_hotkey_spec("Cmd+Shift+T"),
            Some((17, HOTKEY_MOD_CMD | HOTKEY_MOD_SHIFT))
        );
        assert_eq!(parse_global_hotkey_spec("F12"), Some((111, 0)));
    }

    #[test]
    fn parse_global_hotkey_rejects_unmodified_typing_keys_and_invalid_specs() {
        assert_eq!(parse_global_hotkey_spec(""), None);
        assert_eq!(parse_global_hotkey_spec("a"), None);
        assert_eq!(parse_global_hotkey_spec("Space"), None);
        assert_eq!(parse_global_hotkey_spec("Cmd+"), None);
        assert_eq!(parse_global_hotkey_spec("Cmd+A+B"), None);
        assert_eq!(parse_global_hotkey_spec("Cmd+UnknownKey"), None);
    }
}
