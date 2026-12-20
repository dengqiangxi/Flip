use std::time::Instant;

use data_encoding::BASE64;
use serde::{Deserialize, Serialize};

use crate::store::{new_uuid_v7, now_iso_utc};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandSource {
    Osc1337,
    InputFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellIntegrationStatus {
    Disabled,
    Injecting,
    Active,
    Unsupported,
    Limited,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandBlock {
    pub id: String,
    pub block_seq: u64,
    pub session_id: String,
    pub host_id: Option<String>,
    pub command: String,
    pub command_source: CommandSource,
    pub cwd: String,
    pub exit_code: Option<i32>,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub duration_ms: u64,
    pub shell: Option<String>,
    pub secret_filtered: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ShellEvent {
    IntegrationStatus {
        status: ShellIntegrationStatus,
        shell: Option<String>,
        hint: Option<String>,
    },
    CwdChanged {
        cwd: String,
    },
    CommandStarted {
        block: CommandBlock,
    },
    CommandFinished {
        block: CommandBlock,
    },
}

enum ParseState {
    Normal,
    Esc,
    Osc { buf: Vec<u8> },
    OscEsc { buf: Vec<u8> },
}

const MAX_OSC_LEN: usize = 16 * 1024;
const MAX_RETAINED_BLOCKS: usize = 500;

/// Lightweight core-side OSC 133/7/1337 + 4545 bypass parser (verified E5.1–E5.7).
/// Authoritative owner of per-session `CommandBlock` list, monotonic `block_seq`,
/// cwd tracking (preserving cwd on normal non-zero exit and reverting only on failed `cd`),
/// and secret redaction.
pub struct CoreOscTracker {
    session_id: String,
    host_id: Option<String>,
    state: ParseState,
    pub blocks: Vec<CommandBlock>,
    pub current_cwd: String,
    last_valid_cwd: String,
    pub current_shell: Option<String>,
    pending_command: Option<String>,
    cmd_started_at: Option<Instant>,
    next_block_seq: u64,
    active_block_idx: Option<usize>,
    prompt_ready: bool,
    dirty_prompt_input: bool,
    pub status: ShellIntegrationStatus,
}

impl CoreOscTracker {
    pub fn new(session_id: String, host_id: Option<String>, initial_status: ShellIntegrationStatus) -> Self {
        Self {
            session_id,
            host_id,
            state: ParseState::Normal,
            blocks: Vec::new(),
            current_cwd: String::new(),
            last_valid_cwd: String::new(),
            current_shell: None,
            pending_command: None,
            cmd_started_at: None,
            next_block_seq: 1,
            active_block_idx: None,
            prompt_ready: false,
            dirty_prompt_input: false,
            status: initial_status,
        }
    }

    pub fn is_active(&self) -> bool {
        self.status == ShellIntegrationStatus::Active
    }

    /// Mark that keystrokes/input were written to the PTY since the last prompt marker,
    /// so `Auto` PTY fallback will not inject into an uncommitted half-typed command line.
    pub fn mark_prompt_input_dirty(&mut self) {
        self.dirty_prompt_input = true;
    }

    /// True ONLY when Shell Integration is active, a fresh prompt marker (`OSC 133;A` / `4545;ShellPromptBegins`)
    /// has been observed, no command block is currently executing, and no uncommitted user input has been typed
    /// since the prompt appeared.
    pub fn is_at_idle_prompt(&self) -> bool {
        self.status == ShellIntegrationStatus::Active
            && self.prompt_ready
            && self.active_block_idx.is_none()
            && !self.dirty_prompt_input
    }

    pub fn feed(&mut self, bytes: &[u8]) -> (Vec<ShellEvent>, bool) {
        let mut emitted = Vec::new();
        let mut started_new_block = false;

        for &b in bytes {
            let next = match std::mem::replace(&mut self.state, ParseState::Normal) {
                ParseState::Normal => {
                    if b == 0x1b {
                        ParseState::Esc
                    } else {
                        ParseState::Normal
                    }
                }
                ParseState::Esc => {
                    if b == b']' {
                        ParseState::Osc {
                            buf: Vec::with_capacity(128),
                        }
                    } else if b == 0x1b {
                        ParseState::Esc
                    } else {
                        ParseState::Normal
                    }
                }
                ParseState::Osc { mut buf } => {
                    if b == 0x07 {
                        if self.handle_osc(&buf, &mut emitted) {
                            started_new_block = true;
                        }
                        ParseState::Normal
                    } else if b == 0x1b {
                        ParseState::OscEsc { buf }
                    } else if buf.len() < MAX_OSC_LEN {
                        buf.push(b);
                        ParseState::Osc { buf }
                    } else {
                        ParseState::Normal
                    }
                }
                ParseState::OscEsc { mut buf } => {
                    if b == b'\\' {
                        if self.handle_osc(&buf, &mut emitted) {
                            started_new_block = true;
                        }
                        ParseState::Normal
                    } else if b == b']' {
                        ParseState::Osc {
                            buf: Vec::with_capacity(128),
                        }
                    } else {
                        if buf.len() + 2 <= MAX_OSC_LEN {
                            buf.push(0x1b);
                            buf.push(b);
                        }
                        ParseState::Osc { buf }
                    }
                }
            };
            self.state = next;
        }

        (emitted, started_new_block)
    }

    fn handle_osc(&mut self, raw: &[u8], emitted: &mut Vec<ShellEvent>) -> bool {
        let Ok(text) = std::str::from_utf8(raw) else {
            return false;
        };
        let Some((code, body)) = text.split_once(';') else {
            return false;
        };
        match code {
            "133" => self.handle_osc_133(body, emitted),
            "7" => {
                if let Some(path) = parse_osc7_file_uri(body) {
                    self.set_cwd(path, emitted);
                }
                false
            }
            "1337" => {
                if let Some(rest) = body.strip_prefix("SetUserVar=")
                    && let Some((k, v_b64)) = rest.split_once('=')
                {
                    let decoded = BASE64
                        .decode(v_b64.trim().as_bytes())
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
                        .unwrap_or_default();
                    if k == "flip_command" {
                        self.pending_command = Some(decoded);
                    } else if k == "flip_shell" {
                        self.current_shell = Some(decoded);
                    }
                }
                false
            }
            "4545" => self.handle_osc_4545(body, emitted),
            _ => false,
        }
    }

    fn handle_osc_133(&mut self, body: &str, emitted: &mut Vec<ShellEvent>) -> bool {
        let mut parts = body.split(';');
        match parts.next() {
            Some("A") => {
                self.mark_active(emitted);
                self.prompt_ready = true;
                self.dirty_prompt_input = false;
                false
            }
            Some("B") => {
                self.mark_active(emitted);
                if self.active_block_idx.is_none() {
                    self.prompt_ready = true;
                }
                false
            }
            Some("C") => self.start_command(emitted),
            Some("D") => {
                let exit = parts
                    .next()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(0);
                self.finish_command(exit, emitted);
                false
            }
            _ => false,
        }
    }

    fn handle_osc_4545(&mut self, body: &str, emitted: &mut Vec<ShellEvent>) -> bool {
        if let Some(cwd) = body.strip_prefix("SetCwd;") {
            self.set_cwd(cwd.to_string(), emitted);
            false
        } else if let Some(cwd) = body.strip_prefix("P;Cwd=") {
            self.set_cwd(cwd.to_string(), emitted);
            false
        } else if body == "ShellPromptBegins" || body == "B" {
            self.mark_active(emitted);
            self.prompt_ready = true;
            self.dirty_prompt_input = false;
            false
        } else if body == "CommandStarted" {
            self.start_command(emitted)
        } else if let Some(rest) = body.strip_prefix("CommandExited;") {
            let exit = rest.parse::<i32>().unwrap_or(0);
            self.finish_command(exit, emitted);
            false
        } else {
            false
        }
    }

    fn mark_active(&mut self, emitted: &mut Vec<ShellEvent>) {
        if self.status != ShellIntegrationStatus::Active {
            self.status = ShellIntegrationStatus::Active;
            emitted.push(ShellEvent::IntegrationStatus {
                status: ShellIntegrationStatus::Active,
                shell: self.current_shell.clone(),
                hint: None,
            });
        }
    }

    fn set_cwd(&mut self, cwd: String, emitted: &mut Vec<ShellEvent>) {
        if cwd.is_empty() || cwd == self.current_cwd {
            return;
        }
        self.last_valid_cwd = if self.current_cwd.is_empty() {
            cwd.clone()
        } else {
            self.current_cwd.clone()
        };
        self.current_cwd = cwd.clone();
        emitted.push(ShellEvent::CwdChanged { cwd });
    }

    fn start_command(&mut self, emitted: &mut Vec<ShellEvent>) -> bool {
        self.mark_active(emitted);
        self.prompt_ready = false;
        self.dirty_prompt_input = false;
        self.cmd_started_at = Some(Instant::now());
        let raw_cmd = self.pending_command.take();
        let (cmd_text, src) = match raw_cmd {
            Some(c) => (c, CommandSource::Osc1337),
            None => (String::new(), CommandSource::InputFallback),
        };
        if is_internal_noise(&cmd_text) {
            self.active_block_idx = None;
            return false;
        }
        let (sanitized, filtered) = filter_secret_command(&cmd_text);
        let blk = CommandBlock {
            id: new_uuid_v7(),
            block_seq: self.next_block_seq,
            session_id: self.session_id.clone(),
            host_id: self.host_id.clone(),
            command: sanitized,
            command_source: src,
            cwd: self.current_cwd.clone(),
            exit_code: None,
            started_at: now_iso_utc(),
            ended_at: None,
            duration_ms: 0,
            shell: self.current_shell.clone(),
            secret_filtered: filtered,
        };
        self.next_block_seq += 1;
        if self.blocks.len() >= MAX_RETAINED_BLOCKS {
            self.blocks.remove(0);
        }
        self.blocks.push(blk.clone());
        self.active_block_idx = Some(self.blocks.len() - 1);
        emitted.push(ShellEvent::CommandStarted { block: blk });
        true
    }

    fn finish_command(&mut self, code: i32, emitted: &mut Vec<ShellEvent>) {
        // Stay not-prompt-ready until the next explicit prompt marker (OSC 133;A) arrives.
        self.prompt_ready = false;
        let dur = self
            .cmd_started_at
            .take()
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(0);
        if let Some(idx) = self.active_block_idx.take()
            && let Some(blk) = self.blocks.get_mut(idx)
        {
            blk.exit_code = Some(code);
            blk.duration_ms = dur;
            blk.ended_at = Some(now_iso_utc());
            let finished = blk.clone();

            // §6.5: revert cwd ONLY on failed `cd`/`pushd`/`popd` commands
            if code != 0 && is_cd_command(&finished.command) && !self.last_valid_cwd.is_empty() {
                if self.current_cwd != self.last_valid_cwd {
                    self.current_cwd = self.last_valid_cwd.clone();
                    emitted.push(ShellEvent::CwdChanged {
                        cwd: self.current_cwd.clone(),
                    });
                }
            }
            emitted.push(ShellEvent::CommandFinished { block: finished });
        }
    }
}

fn is_cd_command(cmd: &str) -> bool {
    let first = cmd.trim_start().split_whitespace().next().unwrap_or("");
    matches!(first, "cd" | "pushd" | "popd")
}

fn is_internal_noise(cmd: &str) -> bool {
    let t = cmd.trim();
    t.is_empty()
        || t.contains("__flip_")
        || t.contains("_flip_precmd")
        || t.contains("_flip_emit_cwd")
        || t.contains("_fp")
        || t.contains("PROMPT_COMMAND")
        || t.contains("unset _b")
        || t.contains("shell-integration/")
        || t.contains("base64 -d")
}

pub fn filter_secret_command(cmd: &str) -> (String, bool) {
    let res = crate::redact::inspect_command(cmd);
    if res.had_secrets {
        (res.redacted_text, true)
    } else {
        (cmd.to_string(), false)
    }
}

fn parse_osc7_file_uri(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("file://")?;
    let slash_idx = rest.find('/')?;
    let encoded_path = &rest[slash_idx..];
    Some(percent_decode(encoded_path))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex_str, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osc_tracker_handles_3b_splits_4545_compat_cwd_preservation_and_redaction() {
        let mut t = CoreOscTracker::new("sess-1".into(), None, ShellIntegrationStatus::Injecting);
        let stream = concat!(
            "\x1b]7;file://mac/Users/dev/my%20dir\x07",
            "\x1b]133;A\x1b\\$ \x1b]133;B\x07",
            "\x1b]1337;SetUserVar=flip_shell=enNo\x07",
            "\x1b]1337;SetUserVar=flip_command=ZWNobyBoZWxsbw==\x07",
            "\x1b]133;C\x07hello\r\n\x1b]133;D;0\x07",
            "\x1b]4545;SetCwd;/var/log\x07",
            "\x1b]1337;SetUserVar=flip_command=ZmFsc2U=\x07",
            "\x1b]4545;CommandStarted\x07\x1b]4545;CommandExited;1\x07",
            "\x1b]1337;SetUserVar=flip_command=QVBJX0tFWT1zay0xMjMgZWNobyB4\x07",
            "\x1b]133;C\x07\x1b]133;D;0\x07"
        );
        let mut all_events = Vec::new();
        for chunk in stream.as_bytes().chunks(3) {
            let (evs, _) = t.feed(chunk);
            all_events.extend(evs);
        }
        assert!(t.is_active());
        assert_eq!(t.blocks.len(), 3);
        assert_eq!(t.blocks[0].command, "echo hello");
        assert_eq!(t.blocks[0].cwd, "/Users/dev/my dir");
        assert_eq!(t.blocks[0].exit_code, Some(0));
        assert_eq!(t.blocks[1].command, "false");
        assert_eq!(t.blocks[1].exit_code, Some(1));
        assert_eq!(t.current_cwd, "/var/log");
        assert!(t.blocks[2].secret_filtered);
        assert!(t.blocks[2].command.contains("REDACTED"));
        assert!(!all_events.is_empty());
    }

    #[test]
    fn osc_tracker_idle_prompt_rejects_running_dirty_and_unready_states() {
        let mut t = CoreOscTracker::new("sess-idle".into(), None, ShellIntegrationStatus::Injecting);
        // Not active yet -> never idle
        assert!(!t.is_at_idle_prompt());

        // Fresh prompt (OSC 133;A) -> idle!
        t.feed(b"\x1b]133;A\x07$ \x1b]133;B\x07");
        assert!(t.is_at_idle_prompt());

        // User starts typing uncommitted characters -> NOT idle!
        t.mark_prompt_input_dirty();
        assert!(!t.is_at_idle_prompt());

        // Command starts (OSC 133;C) -> NOT idle!
        t.feed(b"\x1b]1337;SetUserVar=flip_command=dmltIG5naW54LmNvbmY=\x07\x1b]133;C\x07");
        assert!(!t.is_at_idle_prompt());

        // Command exits (OSC 133;D;0), before next prompt arrives -> STILL NOT idle!
        t.feed(b"\x1b]133;D;0\x07");
        assert!(!t.is_at_idle_prompt());

        // Next prompt arrives (OSC 133;A) -> idle again!
        t.feed(b"\x1b]133;A\x07$ ");
        assert!(t.is_at_idle_prompt());
    }
}
