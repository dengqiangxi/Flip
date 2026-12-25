#[allow(unused_imports)]
use super::*;

/// E4-calibrated backpressure & streaming constants (§6.2 / §6.4 v1.6).
pub const MAX_FRAME_BYTES: usize = 128 * 1024;
pub const UI_ACK_CHUNK_BYTES: usize = 64 * 1024;
pub const BACKPRESSURE_HIGH_WATER: usize = 512 * 1024;
pub const BACKPRESSURE_LOW_WATER: usize = 128 * 1024;
pub const FRAME_FLUSH_INTERVAL_MS: u64 = 8;
pub const MAX_INPUT_QUEUE_BYTES: usize = 1024 * 1024;
pub const INPUT_WRITE_CHUNK_BYTES: usize = 64 * 1024;

/// Auto-reconnect policy (§6.3): exponential backoff 1s -> 2s -> 4s -> 8s -> 16s (cap 30s), max 5 tries.
pub const MAX_AUTO_RECONNECT_ATTEMPTS: u32 = 5;
pub const MAX_RECONNECT_BACKOFF_MS: u64 = 30_000;
pub(super) const MAX_CONNECTION_LOGS: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    Local,
    Ssh,
    Mosh,
    Container,
    Serial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Starting,
    Running,
    Exited,
    Failed,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitForSessionCondition {
    Prompt,
    Idle,
    Exit,
    StatusChange,
    Pattern,
}

#[derive(Debug, Clone)]
pub struct WaitForSessionOptions {
    pub since_offset: Option<u64>,
    pub pattern: Option<String>,
    pub strip_ansi: bool,
}

impl Default for WaitForSessionOptions {
    fn default() -> Self {
        Self {
            since_offset: None,
            pattern: None,
            strip_ansi: true,
        }
    }
}

/// Detect whether the last non-empty line of terminal output looks like an interactive
/// password, passphrase, or MFA/OTP prompt where human input in the terminal is recommended.
pub fn detect_secret_input_prompt(text: &str) -> bool {
    let Some(last_line) = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
    else {
        return false;
    };
    if last_line.len() > 200 {
        return false;
    }
    if !(last_line.ends_with(':') || last_line.ends_with('?') || last_line.ends_with('：')) {
        return false;
    }
    let lower = last_line.to_ascii_lowercase();
    if lower.contains("password")
        || lower.contains("passphrase")
        || lower.contains("passwd")
        || lower.contains("verification code")
        || lower.contains("one-time password")
        || lower.contains("auth code")
    {
        return true;
    }
    // Check word-bounded short tokens so words like "spin:" do not trigger.
    let is_word = |needle: &str| {
        lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| tok == needle)
    };
    is_word("otp") || is_word("2fa") || is_word("totp") || is_word("mfa") || is_word("pin")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaitForSessionOutcome {
    pub session_id: String,
    pub satisfied: bool,
    pub timed_out: bool,
    pub reason: String,
    pub session_state: SessionState,
    pub shell_integration_active: bool,
    pub at_idle_prompt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_status: Option<ProgramStatusKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_status_message: Option<String>,
    pub elapsed_ms: u64,
    pub tail_output: String,
    pub tail_truncated: bool,
    #[serde(default)]
    pub next_offset: u64,
    #[serde(default)]
    pub delta_truncated: bool,
    #[serde(default)]
    pub matched_pattern: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_line: Option<String>,
    #[serde(default)]
    pub needs_human_input: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    pub session_id: String,
    pub kind: SessionKind,
    pub title: String,
    pub shell: String,
    pub cwd: Option<String>,
    pub host_id: Option<String>,
    pub state: SessionState,
    pub connection_stage: Option<ConnectionStage>,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
    pub error_payload: Option<FlipErrorPayload>,
    pub negotiated_kex: Option<String>,
    pub auto_reconnect: bool,
    pub reconnect_attempt: u32,
    pub cols: u16,
    pub rows: u16,
    pub pid: Option<u32>,
    pub shell_integration_status: ShellIntegrationStatus,
    pub recording_log_id: Option<String>,
    pub owner_window: Option<String>,
    #[serde(default)]
    pub private_mode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_status: Option<ProgramStatusKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_status_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_status_updated_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmux_binding: Option<crate::tmux::TmuxSessionBinding>,
    #[serde(default)]
    pub ssh_conn_epoch: u64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathCompletionEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub is_executable: bool,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathCompletionResult {
    pub resolved_dir: String,
    pub entries: Vec<PathCompletionEntry>,
    pub truncated: bool,
    pub fallback_to_shell: bool,
    pub ssh_conn_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionPathStat {
    pub exists: bool,
    pub resolved_path: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
    pub is_executable: bool,
    pub size: u64,
    pub permissions: u32,
    pub mtime: Option<i64>,
    pub ssh_conn_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionTextPreview {
    pub path: String,
    pub resolved_path: String,
    pub content: String,
    pub original_size: u64,
    pub size_bytes: usize,
    pub permissions: u32,
    pub mtime: Option<u64>,
    pub lossy_utf8: bool,
    pub read_only: bool,
}

/// Hard upper bound for built-in image and PDF preview (50 MiB).
pub const MAX_MEDIA_PREVIEW_BYTES: usize = 50 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaPreviewKind {
    Image,
    Pdf,
}

#[derive(Debug, Clone)]
pub struct SessionMediaPreviewPayload {
    pub path: String,
    pub resolved_path: String,
    pub file_name: String,
    pub media_kind: MediaPreviewKind,
    pub mime_type: String,
    pub original_size: u64,
    pub size_bytes: usize,
    pub permissions: u32,
    pub mtime: Option<u64>,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionInputActor {
    HumanGui,
    AutomatedGui,
    McpClient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomatedInputOrigin {
    BatchCommand,
    BroadcastInput,
    Snippet,
    BlockRerun,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutomatedInputSessionFailure {
    pub session_id: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutomatedInputDispatchResult {
    pub ok_session_ids: Vec<String>,
    pub failed: Vec<AutomatedInputSessionFailure>,
    pub recorded_history: bool,
    pub redacted_history: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionShellEvent {
    pub session_id: String,
    pub event_seq: u64,
    pub event: ShellEvent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionEvent {
    pub session_id: String,
    pub host_id: Option<String>,
    pub event_seq: u64,
    pub state: SessionState,
    pub connection_stage: Option<ConnectionStage>,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
    pub error_payload: Option<FlipErrorPayload>,
    pub negotiated_kex: Option<String>,
    pub reconnect_attempt: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmux_binding: Option<crate::tmux::TmuxSessionBinding>,
    #[serde(default)]
    pub ssh_conn_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionLogEvent {
    pub session_id: String,
    pub entry: ConnectionLogEntry,
}

#[derive(Debug, Default)]
pub struct SessionMetrics {
    pub bytes_out: AtomicU64,
    pub bytes_in: AtomicU64,
    pub backpressure_pauses: AtomicU64,
}

pub struct AttachHandle {
    pub info: SessionInfo,
    pub snapshot: AttachSnapshot,
    pub receiver: mpsc::UnboundedReceiver<OutputChunk>,
    pub attach_token: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveBlockSearchQuery {
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub only_failed: bool,
    #[serde(default)]
    pub only_anomalies: bool,
    #[serde(default)]
    pub lens_filter: Option<crate::cluster::command::ClusterLensKind>,
    #[serde(default)]
    pub include_private: bool,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveBlockSearchHit {
    pub session_id: String,
    pub session_title: String,
    pub host_id: Option<String>,
    pub private_session: bool,
    pub block_id: String,
    pub block_seq: u64,
    pub command: String,
    pub cwd: String,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub lens_kind: Option<crate::cluster::command::ClusterLensKind>,
    pub lens_row_count: Option<usize>,
    pub lens_anomaly_count: Option<usize>,
    pub output_evicted: bool,
    pub output_truncated: bool,
    pub match_source: String,
    pub snippet: String,
}

pub(super) const MAX_LIVE_LAYOUT_JSON_BYTES: usize = 512 * 1024;

fn is_false(v: &bool) -> bool {
    !*v
}

/// Live in-memory split-tree node persisted across WebView reloads (RAM-only, per-window).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum LiveLayoutNode {
    Pane {
        id: String,
        #[serde(rename = "sessionId")]
        session_id: String,
        title: String,
    },
    Split {
        id: String,
        direction: String,
        ratio: f64,
        first: Box<LiveLayoutNode>,
        second: Box<LiveLayoutNode>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LiveLayoutTab {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_title: Option<String>,
    pub active_pane_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_tag: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_group_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zoomed_pane_id: Option<String>,
    pub root: LiveLayoutNode,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LiveWindowLayoutDoc {
    pub version: u32,
    pub active_tab_id: String,
    pub tabs: Vec<LiveLayoutTab>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LiveWindowLayoutSnapshot {
    pub window_label: String,
    pub seq: u64,
    pub layout_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LiveWindowLayoutSaveResult {
    pub accepted: bool,
    pub seq: u64,
    pub closed: bool,
    pub pruned_session_ids: Vec<String>,
}


