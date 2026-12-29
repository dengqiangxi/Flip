//! Pure `tmux -CC` Native Control Mode protocol parser, layout AST parser, and safe command encoder.
//!
//! Reference: tmux Control Mode protocol (`tmux(1)` CONTROL MODE).
//! - All input bytes sent to remote panes use `send-keys -H -t %<pane_id> <hex...>` so arbitrary
//!   UTF-8, escape sequences, and control bytes never undergo shell/tmux token expansion.
//! - `%output` / `%extended-output` payloads are decoded byte-for-byte from tmux's `\ooo` octal
//!   escaping so multi-byte UTF-8 and ANSI/OSC sequences arrive verbatim at Flip's xterm.js & OSC
//!   block tracker.

use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};
use crate::tmux::{
    TmuxAttachConfig, TmuxCapabilities, build_tmux_preamble, shell_escape_single_quoted,
    validate_tmux_existing_session_name, validate_tmux_session_id, validate_tmux_session_name,
    validate_tmux_window_id, validate_tmux_window_name,
};

/// Maximum raw input bytes encoded into a single `send-keys -H` command line.
const SEND_KEYS_CHUNK_BYTES: usize = 128;

pub fn validate_tmux_pane_id(raw: &str) -> FlipResult<String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('%')
        && !rest.is_empty()
        && rest.len() <= 16
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return Ok(trimmed.to_string());
    }
    Err(FlipError::InvalidArgument(format!(
        "invalid tmux pane id '{raw}' (expected %<digits>)"
    )))
}

/// Build the remote POSIX `exec tmux -CC ...` command for a Control Mode SSH exec channel.
/// Uses `-CC` (double-C, non-echoing control mode) so raw control protocol lines stream cleanly
/// over an SSH exec channel without visual PTY redraw noise.
pub fn build_control_mode_exec_command(cfg: &TmuxAttachConfig) -> FlipResult<String> {
    let (preamble, sock) =
        build_tmux_preamble(cfg.binary_path.as_deref(), cfg.socket_name.as_deref())?;
    let caps = TmuxCapabilities::from_version(cfg.tmux_version);

    let target_arg = if let Some(ref sid) = cfg.session_id {
        validate_tmux_session_id(sid)?
    } else {
        let name = if cfg.create_if_missing {
            validate_tmux_session_name(&cfg.session_name)?
        } else {
            validate_tmux_existing_session_name(&cfg.session_name)?
        };
        if !cfg.create_if_missing && caps.supports_exact_name_prefix {
            format!("={name}")
        } else {
            name
        }
    };
    let target_esc = shell_escape_single_quoted(&target_arg);

    if cfg.create_if_missing && !cfg.read_only && cfg.session_id.is_none() {
        return Ok(format!(
            r#"{preamble}; exec "$TMUX_BIN" -CC{sock} new-session -A -s {target_esc}"#
        ));
    }

    let mut flags = String::new();
    if cfg.read_only {
        flags.push_str(" -r");
        if caps.supports_attach_no_env {
            flags.push_str(" -E");
        }
    }

    Ok(format!(
        r#"{preamble}; exec "$TMUX_BIN" -CC{sock} attach-session{flags} -t {target_esc}"#
    ))
}

/// Decode tmux control mode octal-escaped `%output` bytes (`\ooo`, e.g. `\015\012`, `\033`, `\134`).
pub fn unescape_tmux_control_output(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 3 < raw.len() {
            let d0 = raw[i + 1];
            let d1 = raw[i + 2];
            let d2 = raw[i + 3];
            if (b'0'..=b'3').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TmuxLayoutOrientation {
    /// Side-by-side (`{...}` in tmux layout, left | right).
    Horizontal,
    /// Stacked (`[...]` in tmux layout, top / bottom).
    Vertical,
}

/// Recursive AST of a tmux window layout descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TmuxLayoutNode {
    Pane {
        #[serde(rename = "paneId")]
        pane_id: String,
        width: u32,
        height: u32,
        x: u32,
        y: u32,
    },
    Split {
        orientation: TmuxLayoutOrientation,
        width: u32,
        height: u32,
        x: u32,
        y: u32,
        children: Vec<TmuxLayoutNode>,
    },
}

impl TmuxLayoutNode {
    /// Collect all `%<id>` pane IDs in left-to-right / top-to-bottom traversal order.
    pub fn collect_pane_ids(&self, out: &mut Vec<String>) {
        match self {
            Self::Pane { pane_id, .. } => out.push(pane_id.clone()),
            Self::Split { children, .. } => {
                for ch in children {
                    ch.collect_pane_ids(out);
                }
            }
        }
    }
}

struct LayoutCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> LayoutCursor<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn eat(&mut self, expected: u8) -> FlipResult<()> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            other => Err(FlipError::InvalidArgument(format!(
                "expected '{}' in tmux layout at byte {}, got {:?}",
                expected as char,
                self.pos,
                other.map(|b| b as char)
            ))),
        }
    }

    fn parse_u32(&mut self) -> FlipResult<u32> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(FlipError::InvalidArgument(format!(
                "expected integer in tmux layout at byte {}",
                self.pos
            )));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| FlipError::InvalidArgument("non-ASCII integer in tmux layout".into()))?;
        s.parse::<u32>()
            .map_err(|e| FlipError::InvalidArgument(format!("invalid integer in tmux layout: {e}")))
    }

    fn parse_node(&mut self, depth: usize) -> FlipResult<TmuxLayoutNode> {
        if depth > 64 {
            return Err(FlipError::Constraint(
                "tmux layout nesting exceeds 64 levels".into(),
            ));
        }
        let width = self.parse_u32()?;
        self.eat(b'x')?;
        let height = self.parse_u32()?;
        self.eat(b',')?;
        let x = self.parse_u32()?;
        self.eat(b',')?;
        let y = self.parse_u32()?;

        match self.peek() {
            Some(b'{') => {
                self.pos += 1;
                let mut children = Vec::new();
                loop {
                    children.push(self.parse_node(depth + 1)?);
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                        }
                        Some(b'}') => {
                            self.pos += 1;
                            break;
                        }
                        _ => {
                            return Err(FlipError::InvalidArgument(format!(
                                "expected ',' or '}}' in tmux horizontal layout at byte {}",
                                self.pos
                            )));
                        }
                    }
                }
                Ok(TmuxLayoutNode::Split {
                    orientation: TmuxLayoutOrientation::Horizontal,
                    width,
                    height,
                    x,
                    y,
                    children,
                })
            }
            Some(b'[') => {
                self.pos += 1;
                let mut children = Vec::new();
                loop {
                    children.push(self.parse_node(depth + 1)?);
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                        }
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        _ => {
                            return Err(FlipError::InvalidArgument(format!(
                                "expected ',' or ']' in tmux vertical layout at byte {}",
                                self.pos
                            )));
                        }
                    }
                }
                Ok(TmuxLayoutNode::Split {
                    orientation: TmuxLayoutOrientation::Vertical,
                    width,
                    height,
                    x,
                    y,
                    children,
                })
            }
            Some(b',') => {
                self.pos += 1;
                let pane_num = self.parse_u32()?;
                Ok(TmuxLayoutNode::Pane {
                    pane_id: format!("%{pane_num}"),
                    width,
                    height,
                    x,
                    y,
                })
            }
            _ => Err(FlipError::InvalidArgument(format!(
                "unexpected token in tmux layout at byte {}",
                self.pos
            ))),
        }
    }
}

/// Parse a tmux layout string (with or without leading 4-hex-digit checksum, e.g.
/// `bb62,159x48,0,0{79x48,0,0,0,79x48,80,0[79x24,80,0,1,79x23,80,25,2]}`).
pub fn parse_tmux_layout(raw: &str) -> FlipResult<TmuxLayoutNode> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(FlipError::InvalidArgument(
            "empty tmux layout string".into(),
        ));
    }
    // Strip optional `<4-hex-checksum>,` prefix
    let body = if let Some((prefix, rest)) = trimmed.split_once(',') {
        if prefix.len() == 4
            && prefix.bytes().all(|b| b.is_ascii_hexdigit())
            && !prefix.contains('x')
        {
            rest
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let mut cursor = LayoutCursor::new(body);
    let node = cursor.parse_node(0)?;
    if cursor.pos != cursor.bytes.len() {
        return Err(FlipError::InvalidArgument(format!(
            "trailing characters in tmux layout at byte {}",
            cursor.pos
        )));
    }
    Ok(node)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TmuxControlEvent {
    /// Live terminal output bytes for one pane (`%output` or `%extended-output`).
    Output {
        pane_id: String,
        data: Vec<u8>,
    },
    /// Completed response block (`%begin` .. `%end` or `%error`).
    CommandResponse {
        cmd_number: u64,
        /// `true` when `%begin <ts> <num> <flags>` has bit 0 set (`flags & 1 != 0`), meaning
        /// tmux executed this command from our control-mode stdin rather than startup/keybindings.
        from_client_stdin: bool,
        is_error: bool,
        lines: Vec<String>,
    },
    WindowAdd {
        window_id: String,
    },
    WindowClose {
        window_id: String,
    },
    WindowRenamed {
        window_id: String,
        name: String,
    },
    LayoutChange {
        window_id: String,
        layout: String,
    },
    SessionChanged {
        session_id: String,
        session_name: String,
    },
    WindowPaneChanged {
        window_id: String,
        pane_id: String,
    },
    Exit {
        reason: Option<String>,
    },
}

struct ActiveBlock {
    cmd_number: u64,
    from_client_stdin: bool,
    lines: Vec<String>,
}

/// Streaming byte-to-event parser for a `tmux -CC` control channel.
#[derive(Default)]
pub struct TmuxControlLineParser {
    pending: Vec<u8>,
    active_block: Option<ActiveBlock>,
}

impl TmuxControlLineParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed arbitrary SSH chunk bytes and extract all complete `TmuxControlEvent`s.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<TmuxControlEvent> {
        let mut events = Vec::new();
        self.pending.extend_from_slice(chunk);

        while let Some(nl_pos) = self.pending.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = self.pending.drain(..=nl_pos).collect();
            // Pop '\n' and optional '\r'
            if line.last() == Some(&b'\n') {
                line.pop();
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            // Strip optional leading DCS control mode introducer (`\x1bP1000p`) or ST (`\x1b\\`)
            let clean = strip_dcs_wrapper(&line);
            if let Some(ev) = self.process_line(clean) {
                events.push(ev);
            }
        }
        events
    }

    fn process_line(&mut self, line: &[u8]) -> Option<TmuxControlEvent> {
        // Inside an active `%begin` block, accumulate lines until matching `%end` / `%error`.
        if let Some(ref mut block) = self.active_block {
            if let Some(rest) = line.strip_prefix(b"%end ")
                && parse_block_header(rest).map(|(n, _)| n) == Some(block.cmd_number)
            {
                let finished = self.active_block.take()?;
                return Some(TmuxControlEvent::CommandResponse {
                    cmd_number: finished.cmd_number,
                    from_client_stdin: finished.from_client_stdin,
                    is_error: false,
                    lines: finished.lines,
                });
            }
            if let Some(rest) = line.strip_prefix(b"%error ")
                && parse_block_header(rest).map(|(n, _)| n) == Some(block.cmd_number)
            {
                let finished = self.active_block.take()?;
                return Some(TmuxControlEvent::CommandResponse {
                    cmd_number: finished.cmd_number,
                    from_client_stdin: finished.from_client_stdin,
                    is_error: true,
                    lines: finished.lines,
                });
            }
            if block.lines.len() < 4096 {
                block.lines.push(String::from_utf8_lossy(line).into_owned());
            }
            return None;
        }

        if let Some(rest) = line.strip_prefix(b"%begin ") {
            if let Some((cmd_num, flags)) = parse_block_header(rest) {
                self.active_block = Some(ActiveBlock {
                    cmd_number: cmd_num,
                    from_client_stdin: (flags & 1) != 0,
                    lines: Vec::new(),
                });
            }
            return None;
        }

        if let Some(rest) = line.strip_prefix(b"%output ") {
            if let Some(sp) = rest.iter().position(|&b| b == b' ') {
                let pane_id = String::from_utf8_lossy(&rest[..sp]).into_owned();
                let payload = unescape_tmux_control_output(&rest[sp + 1..]);
                return Some(TmuxControlEvent::Output {
                    pane_id,
                    data: payload,
                });
            }
            return None;
        }

        // tmux >= 3.2: `%extended-output %<pane> <age> ... : <octal-escaped>`
        if let Some(rest) = line.strip_prefix(b"%extended-output ") {
            if let Some(sp) = rest.iter().position(|&b| b == b' ') {
                let pane_id = String::from_utf8_lossy(&rest[..sp]).into_owned();
                let tail = &rest[sp + 1..];
                if let Some(colon_pos) = find_subslice(tail, b" : ") {
                    let payload = unescape_tmux_control_output(&tail[colon_pos + 3..]);
                    return Some(TmuxControlEvent::Output {
                        pane_id,
                        data: payload,
                    });
                }
            }
            return None;
        }

        let text = String::from_utf8_lossy(line);
        if let Some(rest) = text.strip_prefix("%window-add ") {
            let wid = rest.trim();
            if !wid.is_empty() {
                return Some(TmuxControlEvent::WindowAdd {
                    window_id: wid.to_string(),
                });
            }
        } else if let Some(rest) = text
            .strip_prefix("%window-close ")
            .or_else(|| text.strip_prefix("%unlinked-window-close "))
        {
            let wid = rest.trim();
            if !wid.is_empty() {
                return Some(TmuxControlEvent::WindowClose {
                    window_id: wid.to_string(),
                });
            }
        } else if let Some(rest) = text
            .strip_prefix("%window-renamed ")
            .or_else(|| text.strip_prefix("%unlinked-window-renamed "))
        {
            if let Some((wid, name)) = rest.split_once(' ') {
                return Some(TmuxControlEvent::WindowRenamed {
                    window_id: wid.trim().to_string(),
                    name: name.to_string(),
                });
            }
        } else if let Some(rest) = text.strip_prefix("%layout-change ") {
            let mut parts = rest.split_whitespace();
            if let (Some(wid), Some(layout)) = (parts.next(), parts.next()) {
                return Some(TmuxControlEvent::LayoutChange {
                    window_id: wid.to_string(),
                    layout: layout.to_string(),
                });
            }
        } else if let Some(rest) = text.strip_prefix("%session-changed ") {
            if let Some((sid, name)) = rest.split_once(' ') {
                return Some(TmuxControlEvent::SessionChanged {
                    session_id: sid.trim().to_string(),
                    session_name: name.to_string(),
                });
            }
        } else if let Some(rest) = text.strip_prefix("%window-pane-changed ") {
            let mut parts = rest.split_whitespace();
            if let (Some(wid), Some(pid)) = (parts.next(), parts.next()) {
                return Some(TmuxControlEvent::WindowPaneChanged {
                    window_id: wid.to_string(),
                    pane_id: pid.to_string(),
                });
            }
        } else if text == "%exit" || text.starts_with("%exit ") {
            let reason = text
                .strip_prefix("%exit")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            return Some(TmuxControlEvent::Exit { reason });
        }

        None
    }
}

fn strip_dcs_wrapper(line: &[u8]) -> &[u8] {
    let mut s = line;
    if let Some(rest) = s.strip_prefix(b"\x1bP1000p") {
        s = rest;
    }
    if let Some(rest) = s.strip_suffix(b"\x1b\\") {
        s = rest;
    }
    s
}

fn parse_block_header(rest: &[u8]) -> Option<(u64, u32)> {
    let s = std::str::from_utf8(rest).ok()?;
    let mut parts = s.split_whitespace();
    let _timestamp = parts.next()?;
    let cmd_num = parts.next()?.parse::<u64>().ok()?;
    let flags = parts
        .next()
        .and_then(|f| f.parse::<u32>().ok())
        .unwrap_or(1);
    Some((cmd_num, flags))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Encode raw user input bytes into chunked `send-keys -H -t %<pane> <hex...>` control lines.
pub fn encode_send_keys_hex(pane_id: &str, data: &[u8]) -> FlipResult<Vec<String>> {
    let valid_pane = validate_tmux_pane_id(pane_id)?;
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let mut cmds = Vec::new();
    for chunk in data.chunks(SEND_KEYS_CHUNK_BYTES) {
        let mut line = format!("send-keys -H -t {valid_pane}");
        for &b in chunk {
            line.push_str(&format!(" {b:02x}"));
        }
        line.push('\n');
        cmds.push(line);
    }
    Ok(cmds)
}

pub fn encode_refresh_client_size(cols: u16, rows: u16) -> String {
    let c = cols.clamp(20, 1000);
    let r = rows.clamp(5, 400);
    format!("refresh-client -C {c},{r}\n")
}

pub fn encode_split_window(pane_id: &str, horizontal: bool) -> FlipResult<String> {
    let valid_pane = validate_tmux_pane_id(pane_id)?;
    let flag = if horizontal { "-h" } else { "-v" };
    Ok(format!("split-window {flag} -t {valid_pane}\n"))
}

pub fn encode_new_window(window_name: Option<&str>) -> FlipResult<String> {
    if let Some(raw) = window_name.map(str::trim).filter(|s| !s.is_empty()) {
        let valid = validate_tmux_window_name(raw)?;
        Ok(format!(
            "new-window -n {}\n",
            shell_escape_single_quoted(&valid)
        ))
    } else {
        Ok("new-window\n".into())
    }
}

pub fn encode_kill_pane(pane_id: &str) -> FlipResult<String> {
    let valid_pane = validate_tmux_pane_id(pane_id)?;
    Ok(format!("kill-pane -t {valid_pane}\n"))
}

pub fn encode_kill_window(window_id: &str) -> FlipResult<String> {
    let valid_win = validate_tmux_window_id(window_id)?;
    Ok(format!("kill-window -t {valid_win}\n"))
}

pub fn encode_rename_window(window_id: &str, new_name: &str) -> FlipResult<String> {
    let valid_win = validate_tmux_window_id(window_id)?;
    let valid_name = validate_tmux_window_name(new_name)?;
    Ok(format!(
        "rename-window -t {valid_win} {}\n",
        shell_escape_single_quoted(&valid_name)
    ))
}

pub fn encode_resize_pane(pane_id: &str, cols: u16, rows: u16) -> FlipResult<String> {
    let valid_pane = validate_tmux_pane_id(pane_id)?;
    let c = cols.clamp(10, 1000);
    let r = rows.clamp(3, 400);
    Ok(format!("resize-pane -t {valid_pane} -x {c} -y {r}\n"))
}

pub fn encode_capture_pane(pane_id: &str) -> FlipResult<String> {
    let valid_pane = validate_tmux_pane_id(pane_id)?;
    Ok(format!("capture-pane -p -e -J -S -500 -t {valid_pane}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unescapes_octal_ansi_utf8_and_backslash_bytes() {
        // ESC[32m + "中" (\344\270\255) + "\" (\134) + CRLF (\015\012)
        let input = br"\033[32m\344\270\255\134\015\012";
        let out = unescape_tmux_control_output(input);
        assert_eq!(out, b"\x1b[32m\xe4\xb8\xad\\\r\n");
    }

    #[test]
    fn parses_nested_horizontal_and_vertical_tmux_layout_descriptors() {
        let layout = "bb62,159x48,0,0{79x48,0,0,0,79x48,80,0[79x24,80,0,1,79x23,80,25,2]}";
        let tree = parse_tmux_layout(layout).unwrap();
        let mut panes = Vec::new();
        tree.collect_pane_ids(&mut panes);
        assert_eq!(panes, vec!["%0", "%1", "%2"]);

        match tree {
            TmuxLayoutNode::Split {
                orientation,
                children,
                ..
            } => {
                assert_eq!(orientation, TmuxLayoutOrientation::Horizontal);
                assert_eq!(children.len(), 2);
                assert!(matches!(
                    &children[0],
                    TmuxLayoutNode::Pane { pane_id, width: 79, .. } if pane_id == "%0"
                ));
                assert!(matches!(
                    &children[1],
                    TmuxLayoutNode::Split {
                        orientation: TmuxLayoutOrientation::Vertical,
                        children: sub,
                        ..
                    } if sub.len() == 2
                ));
            }
            _ => panic!("expected top-level horizontal split"),
        }
    }

    #[test]
    fn control_line_parser_handles_chunks_blocks_output_and_layout_events() {
        let mut parser = TmuxControlLineParser::new();
        let stream = concat!(
            "\x1bP1000p%begin 1700000000 1 1\n",
            "@1::main::bb62,80x24,0,0,0\n",
            "%end 1700000000 1 1\n",
            "%output %0 hello\\015\\012\n",
            "%extended-output %0 12 : world\\012\n",
            "%window-add @2\n",
            "%window-renamed @2 logs\n",
            "%layout-change @1 bb62,160x48,0,0{80x48,0,0,0,79x48,81,0,3} bb62,160x48,0,0{80x48,0,0,0,79x48,81,0,3} *\n",
            "%exit detached\n"
        );
        // Feed in small irregular slices to verify incremental buffering
        let mut all = Vec::new();
        for chunk in stream.as_bytes().chunks(13) {
            all.extend(parser.feed(chunk));
        }

        assert!(matches!(
            &all[0],
            TmuxControlEvent::CommandResponse { cmd_number: 1, from_client_stdin: true, is_error: false, lines }
                if lines == &vec!["@1::main::bb62,80x24,0,0,0".to_string()]
        ));
        assert_eq!(
            all[1],
            TmuxControlEvent::Output {
                pane_id: "%0".into(),
                data: b"hello\r\n".to_vec(),
            }
        );
        assert_eq!(
            all[2],
            TmuxControlEvent::Output {
                pane_id: "%0".into(),
                data: b"world\n".to_vec(),
            }
        );
        assert_eq!(
            all[3],
            TmuxControlEvent::WindowAdd {
                window_id: "@2".into()
            }
        );
        assert_eq!(
            all[4],
            TmuxControlEvent::WindowRenamed {
                window_id: "@2".into(),
                name: "logs".into()
            }
        );
        assert!(matches!(
            &all[5],
            TmuxControlEvent::LayoutChange { window_id, .. } if window_id == "@1"
        ));
        assert_eq!(
            all[6],
            TmuxControlEvent::Exit {
                reason: Some("detached".into())
            }
        );
    }

    #[test]
    fn encodes_hex_send_keys_and_validates_pane_ids() {
        let cmds = encode_send_keys_hex("%12", b"ls\r").unwrap();
        assert_eq!(cmds, vec!["send-keys -H -t %12 6c 73 0d\n"]);
        assert!(encode_send_keys_hex("; rm -rf /", b"x").is_err());
        assert!(encode_kill_pane("%abc").is_err());
    }
}
