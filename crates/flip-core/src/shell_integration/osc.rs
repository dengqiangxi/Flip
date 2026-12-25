use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64, BASE64_NOPAD};
use serde::{Deserialize, Serialize};

use crate::cluster::ClusterParseStatus;
use crate::cluster::command::ClusterLensKind;
use crate::cluster::custom_lens::CustomLensRule;
use crate::cluster::exec::finalize_stream_with_redaction;
use crate::cluster::structured::{StructuredTable, parse_single_command_lens_with_custom};
use crate::redact::truncate_preserving_redaction;
use crate::store::{new_uuid_v7, now_iso_utc};

pub use flip_primitives::command_block::{CommandBlock, CommandSource, ShellIntegrationStatus};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandBlockDetail {
    pub block: CommandBlock,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_output: Option<String>,
    pub output_evicted: bool,
    pub output_truncated: bool,
    pub alt_screen: bool,
    pub parse_status: ClusterParseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured: Option<StructuredTable>,
}

#[derive(Debug, Clone)]
struct CapturedBlockOutput {
    redacted_text: String,
    truncated: bool,
    alt_screen: bool,
    parse_status: ClusterParseStatus,
    structured: Option<StructuredTable>,
    estimated_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramStatusKind {
    Idle,
    Working,
    Waiting,
    Done,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalNotificationUrgency {
    Low,
    Normal,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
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
    ProgramStatus {
        status: ProgramStatusKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
        updated_at_ms: u64,
    },
    Notification {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        body: String,
        urgency: TerminalNotificationUrgency,
        #[serde(default)]
        private_masked: bool,
    },
}

/// Raw command completion payload extracted under the `CoreOscTracker` mutex via `mem::take`
/// so secret redaction and Command Lens parsing run completely off-lock in a background FIFO.
#[derive(Debug, Clone)]
pub struct PendingCommandFinalize {
    pub block_id: String,
    pub command: String,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub ended_at: String,
    pub alt_screen: bool,
    pub raw_buf: Vec<u8>,
    pub raw_overflow: bool,
    pub custom_lenses: Vec<CustomLensRule>,
}

/// Off-lock redaction + Command Lens output ready to be committed atomically into `CoreOscTracker`.
pub struct ComputedCommandFinalize {
    pub block_id: String,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub ended_at: String,
    pub alt_screen: bool,
    pub has_captured_output: bool,
    pub output_truncated: bool,
    pub output_bytes: usize,
    pub lens_kind: Option<ClusterLensKind>,
    pub lens_row_count: Option<usize>,
    pub lens_anomaly_count: Option<usize>,
    cap_to_store: CapturedBlockOutput,
}

/// Ordered items emitted by `CoreOscTracker::feed_deferred` preserving strict FIFO event ordering
/// while moving command redaction and lens parsing outside the mutex.
#[derive(Debug, Clone)]
pub enum DeferredOscItem {
    Immediate(ShellEvent),
    PendingFinalize(PendingCommandFinalize),
}

enum ParseState {
    Normal,
    Esc,
    Csi { private_q: bool },
    Osc,
    OscEsc,
}

const MAX_OSC_LEN: usize = 16 * 1024;
const MAX_RETAINED_BLOCKS: usize = 500;
/// Maximum redacted UTF-8 bytes retained per command block output (256 KiB, head-preserving).
pub const MAX_BLOCK_CAPTURE_BYTES: usize = 256 * 1024;
/// Extra lookahead bytes captured before redaction so secrets straddling the truncation boundary
/// are completely redacted before final head truncation.
const BLOCK_CAPTURE_REDACT_SLACK: usize = 4 * 1024;
/// Maximum total captured output + structured table memory retained per live session (4 MiB).
pub const MAX_SESSION_CAPTURED_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_OSC_NOTIFY_TITLE_BYTES: usize = 80;
const MAX_OSC_NOTIFY_BODY_BYTES: usize = 240;
const MAX_PROGRAM_STATUS_MSG_BYTES: usize = 120;
const MAX_OSC99_PARTIAL_BYTES: usize = 4 * 1024;
const OSC_NOTIFICATION_MIN_INTERVAL_MS: u64 = 2_000;

#[derive(Debug, Default)]
struct Osc99Pending {
    id: String,
    title: String,
    body: String,
    urgency: Option<TerminalNotificationUrgency>,
    total_bytes: usize,
}

/// Lightweight core-side OSC 133/7/1337/4545 + 9/99/777/7501 parser (verified E5.1–E5.7 + v0.5.1).
/// Authoritative owner of per-session `CommandBlock` list, exact OSC-bounded command output
/// capture (redacted + head-preserving + single-pane Command Lenses), monotonic `block_seq`,
/// cwd tracking (preserving cwd on normal non-zero exit and reverting only on failed `cd`),
/// program status/notifications (redacted, private-masked, rate-limited), and secret redaction.
pub struct CoreOscTracker {
    session_id: String,
    host_id: Option<String>,
    private_mode: bool,
    state: ParseState,
    csi_params: Vec<u8>,
    osc_buf: Vec<u8>,
    pub blocks: Vec<CommandBlock>,
    pub current_cwd: String,
    last_valid_cwd: String,
    pub current_shell: Option<String>,
    pending_command: Option<String>,
    cmd_started_at: Option<Instant>,
    next_block_seq: u64,
    active_block_idx: Option<usize>,
    active_capture_buf: Vec<u8>,
    active_capture_overflow: bool,
    active_capture_alt_screen: bool,
    block_outputs: HashMap<String, CapturedBlockOutput>,
    output_fifo: VecDeque<String>,
    total_output_bytes: usize,
    max_session_output_bytes: usize,
    prompt_ready: bool,
    dirty_prompt_input: Arc<AtomicBool>,
    pub status: ShellIntegrationStatus,
    program_status: Option<ProgramStatusKind>,
    program_status_message: Option<String>,
    program_status_updated_at_ms: Option<u64>,
    program_status_seq: u64,
    last_notification_at: Option<Instant>,
    dropped_notification_count: u64,
    osc99_pending: Option<Osc99Pending>,
    custom_lenses: Option<Arc<Mutex<Vec<CustomLensRule>>>>,
}

#[derive(Debug, Clone)]
pub struct OscBlockSearchMatch {
    pub block: CommandBlock,
    pub output_evicted: bool,
    pub output_truncated: bool,
    pub match_source: String,
    pub snippet: String,
}

fn build_safe_output_snippet(text: &str, query_lower: &str, max_bytes: usize) -> Option<String> {
    let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    if query_lower.is_empty() {
        let joined = lines
            .iter()
            .copied()
            .filter(|l| !l.trim().is_empty())
            .take(2)
            .collect::<Vec<_>>()
            .join("\n");
        if joined.is_empty() {
            return None;
        }
        let (cut, was_cut) = truncate_preserving_redaction(&joined, max_bytes);
        return Some(if was_cut { format!("{cut}…") } else { cut });
    }
    for (idx, line) in lines.iter().enumerate() {
        if line.to_lowercase().contains(query_lower) {
            let mut window = (*line).trim().to_string();
            if window.len() < max_bytes / 2
                && let Some(next_line) = lines.get(idx + 1)
                && !next_line.trim().is_empty()
            {
                window.push('\n');
                window.push_str(next_line.trim());
            }
            let (cut, was_cut) = truncate_preserving_redaction(&window, max_bytes);
            return Some(if was_cut { format!("{cut}…") } else { cut });
        }
    }
    None
}

impl CoreOscTracker {
    pub fn new(
        session_id: String,
        host_id: Option<String>,
        initial_status: ShellIntegrationStatus,
    ) -> Self {
        Self {
            session_id,
            host_id,
            private_mode: false,
            state: ParseState::Normal,
            csi_params: Vec::with_capacity(16),
            osc_buf: Vec::with_capacity(128),
            blocks: Vec::new(),
            current_cwd: String::new(),
            last_valid_cwd: String::new(),
            current_shell: None,
            pending_command: None,
            cmd_started_at: None,
            next_block_seq: 1,
            active_block_idx: None,
            active_capture_buf: Vec::new(),
            active_capture_overflow: false,
            active_capture_alt_screen: false,
            block_outputs: HashMap::new(),
            output_fifo: VecDeque::new(),
            total_output_bytes: 0,
            max_session_output_bytes: MAX_SESSION_CAPTURED_OUTPUT_BYTES,
            prompt_ready: false,
            dirty_prompt_input: Arc::new(AtomicBool::new(false)),
            status: initial_status,
            program_status: None,
            program_status_message: None,
            program_status_updated_at_ms: None,
            program_status_seq: 0,
            last_notification_at: None,
            dropped_notification_count: 0,
            osc99_pending: None,
            custom_lenses: None,
        }
    }

    pub fn set_custom_lenses_source(&mut self, rules: Arc<Mutex<Vec<CustomLensRule>>>) {
        self.custom_lenses = Some(rules);
    }

    pub fn set_private_mode(&mut self, enabled: bool) {
        self.private_mode = enabled;
        if enabled {
            self.program_status_message = None;
            self.osc99_pending = None;
        }
    }

    pub fn program_status(&self) -> (Option<ProgramStatusKind>, Option<String>, Option<u64>) {
        (
            self.program_status,
            self.program_status_message.clone(),
            self.program_status_updated_at_ms,
        )
    }

    pub fn program_status_seq(&self) -> u64 {
        self.program_status_seq
    }

    pub fn dropped_notification_count(&self) -> u64 {
        self.dropped_notification_count
    }

    pub fn has_active_command(&self) -> bool {
        self.active_block_idx.is_some()
    }

    pub fn last_finished_block_seq(&self) -> u64 {
        self.blocks
            .iter()
            .rev()
            .find(|b| b.exit_code.is_some())
            .map(|b| b.block_seq)
            .unwrap_or(0)
    }

    /// Clear all retained blocks and captured outputs (e.g., when entering private mode or closing
    /// a private session).
    pub fn clear_blocks(&mut self) {
        self.blocks.clear();
        self.active_block_idx = None;
        self.active_capture_buf.clear();
        self.active_capture_overflow = false;
        self.active_capture_alt_screen = false;
        self.block_outputs.clear();
        self.output_fifo.clear();
        self.total_output_bytes = 0;
        self.program_status_message = None;
        self.osc99_pending = None;
    }

    /// Retrieve exact OSC-captured redacted output and structured Command Lens table for a block.
    pub fn get_block_detail(&self, block_id: &str) -> Option<CommandBlockDetail> {
        let block = self.blocks.iter().find(|b| b.id == block_id)?.clone();
        if let Some(cap) = self.block_outputs.get(block_id) {
            return Some(CommandBlockDetail {
                captured_output: if cap.alt_screen {
                    None
                } else {
                    Some(cap.redacted_text.clone())
                },
                output_evicted: false,
                output_truncated: cap.truncated,
                alt_screen: cap.alt_screen,
                parse_status: cap.parse_status,
                structured: cap.structured.clone(),
                block,
            });
        }
        let evicted = block.has_captured_output && !block.alt_screen;
        let parse_status = if block.alt_screen || !block.has_captured_output {
            ClusterParseStatus::NotApplicable
        } else {
            ClusterParseStatus::SkippedIncomplete
        };
        Some(CommandBlockDetail {
            captured_output: None,
            output_evicted: evicted,
            output_truncated: block.output_truncated,
            alt_screen: block.alt_screen,
            parse_status,
            structured: None,
            block,
        })
    }

    /// Read-only in-memory search over this session's command blocks, redacted outputs, and
    /// structured Command Lens rows (v0.5.2 M2). Never touches raw unredacted secrets.
    pub fn search_blocks(
        &self,
        query_lower: &str,
        only_failed: bool,
        only_anomalies: bool,
        lens_filter: Option<ClusterLensKind>,
    ) -> Vec<OscBlockSearchMatch> {
        const MAX_SNIPPET_BYTES: usize = 240;
        let mut hits = Vec::new();

        for blk in self.blocks.iter().rev() {
            if only_failed && !blk.exit_code.is_some_and(|c| c != 0) {
                continue;
            }
            if only_anomalies && blk.lens_anomaly_count.unwrap_or(0) == 0 {
                continue;
            }
            if let Some(want_lens) = lens_filter
                && blk.lens_kind != Some(want_lens)
            {
                continue;
            }

            let cap = self.block_outputs.get(&blk.id);
            let output_evicted = blk.has_captured_output && !blk.alt_screen && cap.is_none();
            let output_truncated = cap.map_or(blk.output_truncated, |c| c.truncated);

            if query_lower.is_empty() {
                let snippet = cap
                    .filter(|c| !c.alt_screen)
                    .and_then(|c| {
                        build_safe_output_snippet(&c.redacted_text, "", MAX_SNIPPET_BYTES)
                    })
                    .unwrap_or_default();
                hits.push(OscBlockSearchMatch {
                    block: blk.clone(),
                    output_evicted,
                    output_truncated,
                    match_source: "command".into(),
                    snippet,
                });
                continue;
            }

            let cmd_matched = blk.command.to_lowercase().contains(query_lower)
                || blk.cwd.to_lowercase().contains(query_lower);

            let lens_snippet = cap.and_then(|c| c.structured.as_ref()).and_then(|tbl| {
                for row in &tbl.rows {
                    let cell_hit = row
                        .cells
                        .iter()
                        .any(|c| c.to_lowercase().contains(query_lower));
                    let reason_hit = row
                        .anomaly_reason
                        .as_deref()
                        .is_some_and(|r| r.to_lowercase().contains(query_lower));
                    if cell_hit || reason_hit {
                        let joined = if let Some(ref reason) = row.anomaly_reason {
                            format!("{} · {}", row.cells.join(" | "), reason)
                        } else {
                            row.cells.join(" | ")
                        };
                        let (cut, was_cut) =
                            truncate_preserving_redaction(&joined, MAX_SNIPPET_BYTES);
                        return Some(if was_cut { format!("{cut}…") } else { cut });
                    }
                }
                None
            });

            let output_snippet = cap.filter(|c| !c.alt_screen).and_then(|c| {
                build_safe_output_snippet(&c.redacted_text, query_lower, MAX_SNIPPET_BYTES)
            });

            if let Some(snip) = lens_snippet {
                hits.push(OscBlockSearchMatch {
                    block: blk.clone(),
                    output_evicted,
                    output_truncated,
                    match_source: "lens".into(),
                    snippet: snip,
                });
            } else if let Some(snip) = output_snippet {
                hits.push(OscBlockSearchMatch {
                    block: blk.clone(),
                    output_evicted,
                    output_truncated,
                    match_source: "output".into(),
                    snippet: snip,
                });
            } else if cmd_matched {
                let preview = cap
                    .filter(|c| !c.alt_screen)
                    .and_then(|c| {
                        build_safe_output_snippet(&c.redacted_text, "", MAX_SNIPPET_BYTES)
                    })
                    .unwrap_or_default();
                hits.push(OscBlockSearchMatch {
                    block: blk.clone(),
                    output_evicted,
                    output_truncated,
                    match_source: "command".into(),
                    snippet: preview,
                });
            }
        }

        hits
    }

    fn push_capture_byte(&mut self, b: u8) {
        if self.active_block_idx.is_none() || self.active_capture_alt_screen {
            return;
        }
        let limit = MAX_BLOCK_CAPTURE_BYTES + BLOCK_CAPTURE_REDACT_SLACK;
        if self.active_capture_buf.len() < limit {
            self.active_capture_buf.push(b);
        } else {
            self.active_capture_overflow = true;
        }
    }

    fn is_alt_screen_csi(private_q: bool, params: &[u8], final_byte: u8) -> bool {
        if !private_q || final_byte != b'h' {
            return false;
        }
        let Ok(s) = std::str::from_utf8(params) else {
            return false;
        };
        s.split(';')
            .any(|tok| matches!(tok, "47" | "1047" | "1049"))
    }

    fn evict_block_output(&mut self, block_id: &str) {
        if let Some(removed) = self.block_outputs.remove(block_id) {
            self.total_output_bytes = self
                .total_output_bytes
                .saturating_sub(removed.estimated_bytes);
        }
    }

    fn store_block_output(&mut self, block_id: String, cap: CapturedBlockOutput) {
        self.evict_block_output(&block_id);
        let est = cap.estimated_bytes;
        self.block_outputs.insert(block_id.clone(), cap);
        self.output_fifo.push_back(block_id.clone());
        self.total_output_bytes = self.total_output_bytes.saturating_add(est);

        while self.total_output_bytes > self.max_session_output_bytes
            && self.block_outputs.len() > 1
        {
            let Some(oldest) = self.output_fifo.pop_front() else {
                break;
            };
            if oldest == block_id {
                self.output_fifo.push_back(oldest);
                break;
            }
            self.evict_block_output(&oldest);
        }
    }

    pub fn is_active(&self) -> bool {
        self.status == ShellIntegrationStatus::Active
    }

    /// Shared atomic flag allowing callers (e.g. keyboard input path) to mark prompt input dirty
    /// without acquiring the `CoreOscTracker` mutex.
    pub fn prompt_dirty_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.dirty_prompt_input)
    }

    /// Mark that keystrokes/input were written to the PTY since the last prompt marker,
    /// so `Auto` PTY fallback will not inject into an uncommitted half-typed command line.
    pub fn mark_prompt_input_dirty(&self) {
        self.dirty_prompt_input.store(true, Ordering::Release);
    }

    /// True ONLY when Shell Integration is active, a fresh prompt marker (`OSC 133;A` / `4545;ShellPromptBegins`)
    /// has been observed, no command block is currently executing, and no uncommitted user input has been typed
    /// since the prompt appeared.
    pub fn is_at_idle_prompt(&self) -> bool {
        self.status == ShellIntegrationStatus::Active
            && self.prompt_ready
            && self.active_block_idx.is_none()
            && !self.dirty_prompt_input.load(Ordering::Acquire)
    }

    /// Synchronous feed (used by unit tests and callers that expect inline redaction/lens results).
    pub fn feed(&mut self, bytes: &[u8]) -> (Vec<ShellEvent>, bool) {
        let (items, started_new_block) = self.feed_inner(bytes, false);
        let events = items
            .into_iter()
            .filter_map(|it| match it {
                DeferredOscItem::Immediate(ev) => Some(ev),
                DeferredOscItem::PendingFinalize(_) => None,
            })
            .collect();
        (events, started_new_block)
    }

    /// Non-blocking feed for live terminal sessions: extracts raw command capture under the lock
    /// via `mem::take` and defers redaction + Command Lens parsing to an off-lock FIFO worker.
    pub fn feed_deferred(&mut self, bytes: &[u8]) -> (Vec<DeferredOscItem>, bool) {
        self.feed_inner(bytes, true)
    }

    fn feed_inner(&mut self, bytes: &[u8], defer_finalize: bool) -> (Vec<DeferredOscItem>, bool) {
        let mut emitted = Vec::new();
        let mut started_new_block = false;

        for &b in bytes {
            let next = match self.state {
                ParseState::Normal => {
                    if b == 0x1b {
                        ParseState::Esc
                    } else {
                        self.push_capture_byte(b);
                        ParseState::Normal
                    }
                }
                ParseState::Esc => {
                    if b == b']' {
                        self.osc_buf.clear();
                        ParseState::Osc
                    } else if b == b'[' {
                        self.push_capture_byte(0x1b);
                        self.push_capture_byte(b'[');
                        self.csi_params.clear();
                        ParseState::Csi { private_q: false }
                    } else if b == 0x1b {
                        self.push_capture_byte(0x1b);
                        ParseState::Esc
                    } else {
                        self.push_capture_byte(0x1b);
                        self.push_capture_byte(b);
                        ParseState::Normal
                    }
                }
                ParseState::Csi { mut private_q } => {
                    if b == 0x1b {
                        self.csi_params.clear();
                        ParseState::Esc
                    } else {
                        self.push_capture_byte(b);
                        if (0x40..=0x7e).contains(&b) {
                            if self.active_block_idx.is_some()
                                && Self::is_alt_screen_csi(private_q, &self.csi_params, b)
                            {
                                self.active_capture_alt_screen = true;
                                self.active_capture_buf.clear();
                                self.active_capture_overflow = false;
                            }
                            self.csi_params.clear();
                            ParseState::Normal
                        } else if b == b'?' && !private_q && self.csi_params.is_empty() {
                            private_q = true;
                            ParseState::Csi { private_q }
                        } else if (b.is_ascii_digit() || b == b';') && self.csi_params.len() < 64 {
                            self.csi_params.push(b);
                            ParseState::Csi { private_q }
                        } else if (0x20..=0x3f).contains(&b) {
                            ParseState::Csi { private_q }
                        } else {
                            self.csi_params.clear();
                            ParseState::Normal
                        }
                    }
                }
                ParseState::Osc => {
                    if b == 0x07 {
                        let raw = std::mem::take(&mut self.osc_buf);
                        if self.handle_osc(&raw, &mut emitted, defer_finalize) {
                            started_new_block = true;
                        }
                        self.restore_osc_buf(raw);
                        ParseState::Normal
                    } else if b == 0x1b {
                        ParseState::OscEsc
                    } else if self.osc_buf.len() < MAX_OSC_LEN {
                        self.osc_buf.push(b);
                        ParseState::Osc
                    } else {
                        self.osc_buf.clear();
                        ParseState::Normal
                    }
                }
                ParseState::OscEsc => {
                    if b == b'\\' {
                        let raw = std::mem::take(&mut self.osc_buf);
                        if self.handle_osc(&raw, &mut emitted, defer_finalize) {
                            started_new_block = true;
                        }
                        self.restore_osc_buf(raw);
                        ParseState::Normal
                    } else if b == b']' {
                        self.osc_buf.clear();
                        ParseState::Osc
                    } else {
                        if self.osc_buf.len() + 2 <= MAX_OSC_LEN {
                            self.osc_buf.push(0x1b);
                            self.osc_buf.push(b);
                        }
                        ParseState::Osc
                    }
                }
            };
            self.state = next;
        }

        (emitted, started_new_block)
    }

    fn restore_osc_buf(&mut self, mut buf: Vec<u8>) {
        buf.clear();
        if buf.capacity() > 1024 {
            buf.shrink_to(128);
        }
        self.osc_buf = buf;
    }

    fn handle_osc(
        &mut self,
        raw: &[u8],
        emitted: &mut Vec<DeferredOscItem>,
        defer_finalize: bool,
    ) -> bool {
        let Ok(text) = std::str::from_utf8(raw) else {
            return false;
        };
        let Some((code, body)) = text.split_once(';') else {
            return false;
        };
        let mut immediate = Vec::new();
        let started = match code {
            "133" => return self.handle_osc_133(body, emitted, defer_finalize),
            "7" => {
                if let Some(path) = parse_osc7_file_uri(body) {
                    self.set_cwd(path, &mut immediate);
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
            "4545" => return self.handle_osc_4545(body, emitted, defer_finalize),
            "7501" => {
                self.handle_osc_7501(body, &mut immediate);
                false
            }
            "9" => {
                self.handle_osc_9(body, &mut immediate);
                false
            }
            "99" => {
                self.handle_osc_99(body, &mut immediate);
                false
            }
            "777" => {
                self.handle_osc_777(body, &mut immediate);
                false
            }
            _ => false,
        };
        for ev in immediate {
            emitted.push(DeferredOscItem::Immediate(ev));
        }
        started
    }

    fn set_program_status(
        &mut self,
        status: ProgramStatusKind,
        message: Option<String>,
        emitted: &mut Vec<ShellEvent>,
    ) {
        let now_ms = now_epoch_ms();
        let safe_msg = if self.private_mode { None } else { message };
        self.program_status = Some(status);
        self.program_status_message = safe_msg.clone();
        self.program_status_updated_at_ms = Some(now_ms);
        self.program_status_seq = self.program_status_seq.saturating_add(1);
        emitted.push(ShellEvent::ProgramStatus {
            status,
            message: safe_msg,
            updated_at_ms: now_ms,
        });
    }

    fn handle_osc_7501(&mut self, body: &str, emitted: &mut Vec<ShellEvent>) {
        let (raw_state, raw_msg) = body
            .split_once(';')
            .map(|(s, m)| (s, Some(m)))
            .unwrap_or((body, None));
        let status = match raw_state.trim().to_ascii_lowercase().as_str() {
            "working" | "running" | "busy" | "active" => ProgramStatusKind::Working,
            "waiting" | "needs_input" | "needs_you" | "input" | "attention" | "paused" => {
                ProgramStatusKind::Waiting
            }
            "done" | "finished" | "complete" | "completed" | "success" | "ok" => {
                ProgramStatusKind::Done
            }
            "failed" | "error" | "err" | "crashed" => ProgramStatusKind::Failed,
            "idle" | "clear" | "ready" | "reset" | "" => ProgramStatusKind::Idle,
            _ => return,
        };
        let msg = if self.private_mode {
            None
        } else {
            raw_msg
                .map(|m| sanitize_osc_text(m, MAX_PROGRAM_STATUS_MSG_BYTES))
                .filter(|m| !m.is_empty())
        };
        self.set_program_status(status, msg, emitted);
    }

    fn handle_osc_9(&mut self, body: &str, emitted: &mut Vec<ShellEvent>) {
        // Skip ConEmu/Windows Terminal progress sequences (`OSC 9;4;...`) and ConEmu CWD (`OSC 9;9;...`).
        if body == "4" || body.starts_with("4;") || body.starts_with("9;") {
            return;
        }
        self.emit_notification(None, body, TerminalNotificationUrgency::Normal, emitted);
    }

    fn handle_osc_777(&mut self, body: &str, emitted: &mut Vec<ShellEvent>) {
        let Some((verb, rest)) = body.split_once(';') else {
            return;
        };
        if !verb.eq_ignore_ascii_case("notify") {
            return;
        }
        let (title, msg) = rest.split_once(';').unwrap_or((rest, ""));
        self.emit_notification(
            Some(title),
            msg,
            TerminalNotificationUrgency::Normal,
            emitted,
        );
    }

    fn handle_osc_99(&mut self, body: &str, emitted: &mut Vec<ShellEvent>) {
        let Some((meta_str, payload_raw)) = body.split_once(';') else {
            return;
        };
        let mut done = true;
        let mut payload_type = "title";
        let mut base64_encoded = false;
        let mut id = "";
        let mut urgency: Option<TerminalNotificationUrgency> = None;

        for part in meta_str.split(':') {
            if part.is_empty() {
                continue;
            }
            if let Some((k, v)) = part.split_once('=') {
                match k {
                    "d" => done = v != "0",
                    "p" => payload_type = v,
                    "e" => base64_encoded = v == "1",
                    "i" => id = v,
                    "u" => {
                        urgency = match v {
                            "0" => Some(TerminalNotificationUrgency::Low),
                            "1" => Some(TerminalNotificationUrgency::Normal),
                            "2" => Some(TerminalNotificationUrgency::Critical),
                            _ => urgency,
                        };
                    }
                    _ => {}
                }
            }
        }

        if payload_type == "close" {
            if let Some(ref p) = self.osc99_pending
                && (id.is_empty() || p.id == id)
            {
                self.osc99_pending = None;
            }
            return;
        }
        if payload_type != "title" && payload_type != "body" {
            return;
        }

        let decoded = if base64_encoded {
            let Some(s) = decode_base64_lenient(payload_raw) else {
                return;
            };
            s
        } else {
            payload_raw.to_string()
        };

        let reset_pending = match &self.osc99_pending {
            Some(p) => !id.is_empty() && !p.id.is_empty() && p.id != id,
            None => true,
        };
        if reset_pending {
            self.osc99_pending = Some(Osc99Pending {
                id: id.chars().take(64).collect(),
                ..Default::default()
            });
        }

        if let Some(pending) = self.osc99_pending.as_mut() {
            if pending.id.is_empty() && !id.is_empty() {
                pending.id = id.chars().take(64).collect();
            }
            if let Some(u) = urgency {
                pending.urgency = Some(u);
            }
            let remaining = MAX_OSC99_PARTIAL_BYTES.saturating_sub(pending.total_bytes);
            if remaining > 0 && !decoded.is_empty() {
                let slice = truncate_utf8(&decoded, remaining);
                pending.total_bytes += slice.len();
                if payload_type == "body" {
                    pending.body.push_str(slice);
                } else {
                    pending.title.push_str(slice);
                }
            }
        }

        if done && let Some(finished) = self.osc99_pending.take() {
            let urg = finished
                .urgency
                .unwrap_or(TerminalNotificationUrgency::Normal);
            let title = if finished.title.is_empty() {
                None
            } else {
                Some(finished.title.as_str())
            };
            self.emit_notification(title, &finished.body, urg, emitted);
        }
    }

    fn emit_notification(
        &mut self,
        title: Option<&str>,
        body: &str,
        urgency: TerminalNotificationUrgency,
        emitted: &mut Vec<ShellEvent>,
    ) {
        let has_raw = title.is_some_and(|t| !t.trim().is_empty()) || !body.trim().is_empty();
        if !has_raw {
            return;
        }
        if let Some(last) = self.last_notification_at
            && last.elapsed().as_millis() < OSC_NOTIFICATION_MIN_INTERVAL_MS as u128
        {
            self.dropped_notification_count = self.dropped_notification_count.saturating_add(1);
            return;
        }
        self.last_notification_at = Some(Instant::now());

        if self.private_mode {
            emitted.push(ShellEvent::Notification {
                title: None,
                body: "Private terminal notification".into(),
                urgency,
                private_masked: true,
            });
            return;
        }

        let mut clean_title = title
            .map(|t| sanitize_osc_text(t, MAX_OSC_NOTIFY_TITLE_BYTES))
            .filter(|t| !t.is_empty());
        let mut clean_body = sanitize_osc_text(body, MAX_OSC_NOTIFY_BODY_BYTES);
        if clean_body.is_empty() {
            if let Some(t) = clean_title.take() {
                clean_body = t;
            } else {
                return;
            }
        }
        emitted.push(ShellEvent::Notification {
            title: clean_title,
            body: clean_body,
            urgency,
            private_masked: false,
        });
    }

    fn handle_osc_133(
        &mut self,
        body: &str,
        emitted: &mut Vec<DeferredOscItem>,
        defer_finalize: bool,
    ) -> bool {
        let mut parts = body.split(';');
        match parts.next() {
            Some("A") => {
                let mut imm = Vec::new();
                self.mark_active(&mut imm);
                for ev in imm {
                    emitted.push(DeferredOscItem::Immediate(ev));
                }
                self.prompt_ready = true;
                self.dirty_prompt_input.store(false, Ordering::Release);
                false
            }
            Some("B") => {
                let mut imm = Vec::new();
                self.mark_active(&mut imm);
                for ev in imm {
                    emitted.push(DeferredOscItem::Immediate(ev));
                }
                if self.active_block_idx.is_none() {
                    self.prompt_ready = true;
                }
                false
            }
            Some("C") => {
                let mut imm = Vec::new();
                let started = self.start_command(&mut imm);
                for ev in imm {
                    emitted.push(DeferredOscItem::Immediate(ev));
                }
                started
            }
            Some("D") => {
                let exit = parts
                    .next()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(0);
                self.finish_command(exit, emitted, defer_finalize);
                false
            }
            _ => false,
        }
    }

    fn handle_osc_4545(
        &mut self,
        body: &str,
        emitted: &mut Vec<DeferredOscItem>,
        defer_finalize: bool,
    ) -> bool {
        if let Some(cwd) = body.strip_prefix("SetCwd;") {
            let mut imm = Vec::new();
            self.set_cwd(cwd.to_string(), &mut imm);
            for ev in imm {
                emitted.push(DeferredOscItem::Immediate(ev));
            }
            false
        } else if let Some(cwd) = body.strip_prefix("P;Cwd=") {
            let mut imm = Vec::new();
            self.set_cwd(cwd.to_string(), &mut imm);
            for ev in imm {
                emitted.push(DeferredOscItem::Immediate(ev));
            }
            false
        } else if body == "ShellPromptBegins" || body == "B" {
            let mut imm = Vec::new();
            self.mark_active(&mut imm);
            for ev in imm {
                emitted.push(DeferredOscItem::Immediate(ev));
            }
            self.prompt_ready = true;
            self.dirty_prompt_input.store(false, Ordering::Release);
            false
        } else if body == "CommandStarted" {
            let mut imm = Vec::new();
            let started = self.start_command(&mut imm);
            for ev in imm {
                emitted.push(DeferredOscItem::Immediate(ev));
            }
            started
        } else if let Some(rest) = body.strip_prefix("CommandExited;") {
            let exit = rest.parse::<i32>().unwrap_or(0);
            self.finish_command(exit, emitted, defer_finalize);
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
        self.dirty_prompt_input.store(false, Ordering::Release);
        self.active_capture_buf.clear();
        self.active_capture_overflow = false;
        self.active_capture_alt_screen = false;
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
            ..Default::default()
        };
        self.next_block_seq += 1;
        if self.blocks.len() >= MAX_RETAINED_BLOCKS {
            let evicted = self.blocks.remove(0);
            self.evict_block_output(&evicted.id);
        }
        self.blocks.push(blk.clone());
        self.active_block_idx = Some(self.blocks.len() - 1);
        emitted.push(ShellEvent::CommandStarted { block: blk });
        self.set_program_status(ProgramStatusKind::Working, None, emitted);
        true
    }

    /// Pure off-lock computation: redacts captured bytes and parses Command Lenses.
    pub fn compute_command_finalization(
        pending: PendingCommandFinalize,
    ) -> ComputedCommandFinalize {
        if pending.alt_screen {
            return ComputedCommandFinalize {
                block_id: pending.block_id,
                exit_code: pending.exit_code,
                duration_ms: pending.duration_ms,
                ended_at: pending.ended_at,
                alt_screen: true,
                has_captured_output: false,
                output_truncated: false,
                output_bytes: 0,
                lens_kind: None,
                lens_row_count: None,
                lens_anomaly_count: None,
                cap_to_store: CapturedBlockOutput {
                    redacted_text: String::new(),
                    truncated: false,
                    alt_screen: true,
                    parse_status: ClusterParseStatus::NotApplicable,
                    structured: None,
                    estimated_bytes: 64,
                },
            };
        }

        let (_raw_prefix, redacted_display, truncated) = finalize_stream_with_redaction(
            &pending.raw_buf,
            pending.raw_overflow,
            MAX_BLOCK_CAPTURE_BYTES,
            true,
        );
        let (parse_status, structured) = parse_single_command_lens_with_custom(
            &pending.command,
            &redacted_display,
            Some(pending.exit_code),
            truncated,
            &pending.custom_lenses,
        );
        let has_captured_output = !redacted_display.is_empty();
        let output_bytes = redacted_display.len();
        let (lens_kind, lens_row_count, lens_anomaly_count) = if let Some(ref tbl) = structured {
            (
                Some(tbl.lens),
                Some(tbl.rows.len()),
                Some(tbl.anomaly_row_count),
            )
        } else {
            (None, None, None)
        };
        let est = redacted_display.len()
            + structured
                .as_ref()
                .map_or(0, StructuredTable::estimated_bytes)
            + 128;

        ComputedCommandFinalize {
            block_id: pending.block_id,
            exit_code: pending.exit_code,
            duration_ms: pending.duration_ms,
            ended_at: pending.ended_at,
            alt_screen: false,
            has_captured_output,
            output_truncated: truncated,
            output_bytes,
            lens_kind,
            lens_row_count,
            lens_anomaly_count,
            cap_to_store: CapturedBlockOutput {
                redacted_text: redacted_display,
                truncated,
                alt_screen: false,
                parse_status,
                structured,
                estimated_bytes: est,
            },
        }
    }

    /// Commits already-redacted and lens-parsed output into `CoreOscTracker` atomically so callers
    /// never observe a finished block whose output has not yet been redacted.
    pub fn commit_command_finalization(
        &mut self,
        computed: ComputedCommandFinalize,
    ) -> Option<CommandBlock> {
        let block_id = computed.block_id.clone();
        let finished = if let Some(blk) = self.blocks.iter_mut().rev().find(|b| b.id == block_id) {
            blk.exit_code = Some(computed.exit_code);
            blk.duration_ms = computed.duration_ms;
            blk.ended_at = Some(computed.ended_at);
            blk.alt_screen = computed.alt_screen;
            blk.has_captured_output = computed.has_captured_output;
            blk.output_truncated = computed.output_truncated;
            blk.output_bytes = computed.output_bytes;
            blk.lens_kind = computed.lens_kind;
            blk.lens_row_count = computed.lens_row_count;
            blk.lens_anomaly_count = computed.lens_anomaly_count;
            Some(blk.clone())
        } else {
            None
        };
        if finished.is_some() {
            self.store_block_output(block_id, computed.cap_to_store);
        }
        finished
    }

    fn finish_command(
        &mut self,
        code: i32,
        emitted: &mut Vec<DeferredOscItem>,
        defer_finalize: bool,
    ) {
        // Stay not-prompt-ready until the next explicit prompt marker (OSC 133;A) arrives.
        self.prompt_ready = false;
        let dur = self
            .cmd_started_at
            .take()
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(0);
        let raw_buf = std::mem::take(&mut self.active_capture_buf);
        let raw_overflow = std::mem::replace(&mut self.active_capture_overflow, false);
        let alt_screen = std::mem::replace(&mut self.active_capture_alt_screen, false);

        if let Some(idx) = self.active_block_idx.take()
            && let Some(blk) = self.blocks.get(idx)
        {
            let block_id = blk.id.clone();
            let command = blk.command.clone();
            let ended_at = now_iso_utc();
            let custom_lenses = self
                .custom_lenses
                .as_ref()
                .map(|arc| arc.lock().unwrap_or_else(|e| e.into_inner()).clone())
                .unwrap_or_default();

            // §6.5: revert cwd ONLY on failed `cd`/`pushd`/`popd` commands immediately so
            // subsequent commands observe the reverted cwd without waiting on background workers.
            if code != 0
                && is_cd_command(&command)
                && !self.last_valid_cwd.is_empty()
                && self.current_cwd != self.last_valid_cwd
            {
                self.current_cwd = self.last_valid_cwd.clone();
                emitted.push(DeferredOscItem::Immediate(ShellEvent::CwdChanged {
                    cwd: self.current_cwd.clone(),
                }));
            }

            let pending = PendingCommandFinalize {
                block_id,
                command,
                exit_code: code,
                duration_ms: dur,
                ended_at,
                alt_screen,
                raw_buf,
                raw_overflow,
                custom_lenses,
            };

            if defer_finalize {
                emitted.push(DeferredOscItem::PendingFinalize(pending));
            } else {
                let computed = Self::compute_command_finalization(pending);
                if let Some(finished) = self.commit_command_finalization(computed) {
                    emitted.push(DeferredOscItem::Immediate(ShellEvent::CommandFinished {
                        block: finished,
                    }));
                }
            }

            let mut status_ev = Vec::new();
            if code != 0 {
                if self.program_status != Some(ProgramStatusKind::Failed) {
                    self.set_program_status(ProgramStatusKind::Failed, None, &mut status_ev);
                }
            } else if self.program_status != Some(ProgramStatusKind::Done) {
                self.set_program_status(ProgramStatusKind::Done, None, &mut status_ev);
            }
            for ev in status_ev {
                emitted.push(DeferredOscItem::Immediate(ev));
            }
        }
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn sanitize_osc_text(raw: &str, max_bytes: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_bytes + 64));
    let mut prev_space = false;
    for ch in raw.chars() {
        if matches!(ch, '\r' | '\n' | '\t') {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
        } else if ch.is_control() {
            continue;
        } else if ch.is_whitespace() {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
        } else {
            cleaned.push(ch);
            prev_space = false;
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let redacted = crate::redact::redact_text(trimmed, &[]).redacted_text;
    truncate_utf8(redacted.trim(), max_bytes).trim().to_string()
}

fn decode_base64_lenient(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(String::new());
    }
    let bytes = BASE64
        .decode(trimmed.as_bytes())
        .or_else(|_| BASE64_NOPAD.decode(trimmed.trim_end_matches('=').as_bytes()))
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn is_cd_command(cmd: &str) -> bool {
    let first = cmd.split_whitespace().next().unwrap_or("");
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
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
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
        let mut t =
            CoreOscTracker::new("sess-idle".into(), None, ShellIntegrationStatus::Injecting);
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

    #[test]
    fn osc_exact_capture_parses_single_pane_lenses_strips_ansi_redacts_and_handles_alt_screen() {
        let mut t = CoreOscTracker::new("sess-lens".into(), None, ShellIntegrationStatus::Active);

        // 1. Exact OSC-bounded `df -h` with ANSI color codes & chunk splits
        let df_cmd = BASE64.encode(b"df -h");
        let df_stream = format!(
            "\x1b]133;A\x07$ df -h\r\n\
             \x1b]1337;SetUserVar=flip_command={df_cmd}\x07\
             \x1b]133;C\x07\
             \x1b[1mFilesystem     Size  Used Avail Use% Mounted on\x1b[0m\r\n\
             /dev/sda1      100G   92G    8G  \x1b[31m92%\x1b[0m /\r\n\
             /dev/sdb1      200G   40G  160G  20% /data\r\n\
             \x1b]133;D;0\x07\
             \x1b]133;A\x07$ "
        );
        for chunk in df_stream.as_bytes().chunks(5) {
            t.feed(chunk);
        }
        assert_eq!(t.blocks.len(), 1);
        let blk_df = &t.blocks[0];
        assert!(blk_df.has_captured_output);
        assert!(!blk_df.output_truncated);
        assert!(!blk_df.alt_screen);
        assert_eq!(blk_df.lens_kind, Some(ClusterLensKind::DiskUsage));
        assert_eq!(blk_df.lens_row_count, Some(2));
        assert_eq!(blk_df.lens_anomaly_count, Some(1));

        let detail_df = t.get_block_detail(&blk_df.id).expect("detail present");
        assert!(!detail_df.output_evicted);
        assert_eq!(detail_df.parse_status, ClusterParseStatus::Parsed);
        let raw_df = detail_df.captured_output.as_deref().unwrap();
        assert!(!raw_df.contains("\x1b["), "ANSI must be stripped");
        assert!(
            !raw_df.contains("$ df -h"),
            "prompt before OSC 133;C must not bleed"
        );
        assert_eq!(detail_df.structured.as_ref().unwrap().rows.len(), 2);

        // 2. Alternate-screen TUI (`vim`) aborts capture cleanly without lens
        let vim_cmd = BASE64.encode(b"vim /etc/hosts");
        let vim_stream = format!(
            "\x1b]1337;SetUserVar=flip_command={vim_cmd}\x07\
             \x1b]133;C\x07\
             \x1b[?1049hFULLSCREEN VIM CONTENT\x1b[?1049l\
             \x1b]133;D;0\x07"
        );
        for chunk in vim_stream.as_bytes().chunks(3) {
            t.feed(chunk);
        }
        let blk_vim = &t.blocks[1];
        assert!(blk_vim.alt_screen);
        assert!(!blk_vim.has_captured_output);
        assert_eq!(blk_vim.lens_kind, None);
        let detail_vim = t.get_block_detail(&blk_vim.id).unwrap();
        assert!(detail_vim.alt_screen);
        assert!(detail_vim.captured_output.is_none());

        // 3. Non-zero exit captures redacted error output but NEVER parses structured table
        let err_cmd = BASE64.encode(b"df -h /nonexistent");
        let err_stream = format!(
            "\x1b]1337;SetUserVar=flip_command={err_cmd}\x07\
             \x1b]133;C\x07\
             df: /nonexistent: Permission denied (token=ghp_1234567890abcdefghijklmnopqrstuvwx)\r\n\
             \x1b]133;D;1\x07"
        );
        t.feed(err_stream.as_bytes());
        let blk_err = &t.blocks[2];
        assert!(blk_err.has_captured_output);
        assert_eq!(blk_err.lens_kind, None);
        let detail_err = t.get_block_detail(&blk_err.id).unwrap();
        assert_eq!(
            detail_err.parse_status,
            ClusterParseStatus::SkippedIncomplete
        );
        assert!(detail_err.structured.is_none());
        let err_txt = detail_err.captured_output.as_deref().unwrap();
        assert!(
            !err_txt.contains("ghp_1234567890"),
            "captured output must be redacted"
        );
        assert!(err_txt.contains("REDACTED"));
    }

    #[test]
    fn osc_capture_enforces_boundary_redaction_truncation_and_fifo_eviction() {
        let mut t = CoreOscTracker::new("sess-cap".into(), None, ShellIntegrationStatus::Active);
        t.max_session_output_bytes = 2048;

        // 1. Secret straddling MAX_BLOCK_CAPTURE_BYTES must be redacted before truncation,
        //    and truncated output must never parse a partial structured table.
        let json_cmd = BASE64.encode(b"cat big.json");
        let pad = format!("{} ", "a".repeat(MAX_BLOCK_CAPTURE_BYTES - 17));
        let big_stream = format!(
            "\x1b]1337;SetUserVar=flip_command={json_cmd}\x07\
             \x1b]133;C\x07{pad}ghp_1234567890abcdefghijklmnopqrstuvwxyz123456\x1b]133;D;0\x07"
        );
        t.feed(big_stream.as_bytes());
        let blk0 = &t.blocks[0];
        assert!(blk0.output_truncated);
        assert_eq!(blk0.lens_kind, None);
        let d0 = t.get_block_detail(&blk0.id).unwrap();
        assert!(d0.output_truncated);
        assert_eq!(d0.parse_status, ClusterParseStatus::SkippedIncomplete);
        assert!(
            !d0.captured_output
                .as_deref()
                .unwrap()
                .contains("ghp_1234567890")
        );

        // 2. Subsequent outputs trigger FIFO eviction of oldest block output while keeping metadata
        let echo_cmd = BASE64.encode(b"echo small");
        let small_payload = "x".repeat(1500);
        for _ in 0..3 {
            let s = format!(
                "\x1b]1337;SetUserVar=flip_command={echo_cmd}\x07\
                 \x1b]133;C\x07{small_payload}\r\n\x1b]133;D;0\x07"
            );
            t.feed(s.as_bytes());
        }
        let d0_after = t.get_block_detail(&t.blocks[0].id).unwrap();
        assert!(
            d0_after.output_evicted,
            "oldest output must be evicted under budget"
        );
        assert!(d0_after.captured_output.is_none());
        let d_last = t.get_block_detail(&t.blocks.last().unwrap().id).unwrap();
        assert!(!d_last.output_evicted);
        assert_eq!(
            d_last.captured_output.as_deref(),
            Some(small_payload.as_str())
        );

        // 3. clear_blocks resets everything cleanly
        t.clear_blocks();
        assert!(t.blocks.is_empty());
        assert_eq!(t.total_output_bytes, 0);
        assert!(t.block_outputs.is_empty());
    }

    #[test]
    fn deferred_finalize_keeps_exit_code_unset_until_redacted_commit_and_atomic_dirty_flag() {
        let mut t = CoreOscTracker::new("sess-def".into(), None, ShellIntegrationStatus::Active);
        let dirty = t.prompt_dirty_flag();
        let (items_prompt, _) = t.feed_deferred(b"\x1b]133;A\x07$ ");
        assert!(t.is_at_idle_prompt());
        assert!(items_prompt.is_empty());

        // Lock-free atomic dirty flag immediately marks prompt non-idle without mutable borrow.
        dirty.store(true, Ordering::Release);
        assert!(!t.is_at_idle_prompt());

        let cmd_b64 = BASE64.encode(b"echo secret");
        let stream = format!(
            "\x1b]1337;SetUserVar=flip_command={cmd_b64}\x07\
             \x1b]133;C\x07Authorization: Bearer sk-proj-abcdefghijklmnopqrstuvwxyz123456\r\n\
             \x1b]133;D;0\x07"
        );
        let (items, started) = t.feed_deferred(stream.as_bytes());
        assert!(started);
        // Before commit, exit_code is still None so callers never observe unredacted output.
        assert_eq!(t.blocks.len(), 1);
        assert_eq!(t.blocks[0].exit_code, None);

        let pending = items
            .into_iter()
            .find_map(|it| match it {
                DeferredOscItem::PendingFinalize(p) => Some(p),
                _ => None,
            })
            .expect("expected PendingFinalize");
        let computed = CoreOscTracker::compute_command_finalization(pending);
        let finished = t
            .commit_command_finalization(computed)
            .expect("commit returns finished block");
        assert_eq!(finished.exit_code, Some(0));
        let detail = t.get_block_detail(&finished.id).unwrap();
        let text = detail.captured_output.unwrap();
        assert!(!text.contains("sk-proj-abcdefghijklmnopqrstuvwxyz123456"));
        assert!(text.contains("REDACTED"));
    }
}
