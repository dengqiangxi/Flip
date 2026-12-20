//! Dual-channel command execution primitives (`russh` async SSH `exec` channel + PTY marker runner).
//!
//! Enforces RFC 4254 §5.3 / §6.10 and the v0.4.0 Rev.2.1 anti-duplicate-execution state machine:
//! - Only explicit rejection BEFORE command start (`ChannelOpenFailure` or `ChannelMsg::Failure`
//!   with zero prior `Success`/output) classifies as `ExecRejectedBeforeSend`.
//! - Disconnects after submission, `None` before `ChannelMsg::Close`, timeouts, and mid-run
//!   cancellations classify as `OutcomeUnknown` / `TimedOut` / `CancelledOutcomeUnknown` and MUST
//!   NEVER be automatically retried or fallen back to PTY.
//! - `ChannelMsg::Eof` does NOT terminate waiting; the runner continues until `ExitStatus` /
//!   `ExitSignal` / `Close` or timeout.
//! - Redaction runs on the full captured head+slack buffer BEFORE final `max_bytes` truncation
//!   (preventing partial secret leaks across the truncation boundary), while comparison hashes
//!   are computed on pre-redaction output (preventing distinct secrets from falsely matching).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use russh::{ChannelMsg, client};
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use crate::cluster::{ClusterChannelUsed, ClusterHostStatus};
use crate::mcp::control::cluster::BoundedMarkerCollector;
use crate::mcp::strip_ansi_and_osc;
use crate::redact::redact_text;
use crate::session::{SessionInputActor, SessionManager, SessionState};
use crate::ssh::client::FlipSshHandler;
use crate::store::new_uuid_v7;

/// Capture slack above `max_bytes` so ANSI stripping and redaction of secrets straddling the
/// truncation boundary see complete tokens before final head truncation.
const EXEC_CAPTURE_SLACK_BYTES: usize = 4096;

/// Output of a single-host `exec` or `pty` execution, carrying both redacted display streams
/// and a pre-redaction comparison fingerprint.
#[derive(Debug, Clone)]
pub struct SingleExecOutput {
    pub status: ClusterHostStatus,
    pub channel_used: ClusterChannelUsed,
    pub exit_code: Option<i32>,
    pub exit_signal: Option<String>,
    /// Redacted, head-truncated display stdout (safe to emit to UI/history/MCP).
    pub stdout: String,
    /// Redacted, head-truncated display stderr (safe to emit to UI/history/MCP).
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub truncated: bool,
    /// SHA-256 fingerprint computed BEFORE redaction over `(channel, exit_code, raw_stdout, raw_stderr)`
    /// so distinct secrets redacted to `[REDACTED]` never falsely match as identical.
    pub raw_compare_hash: String,
    pub duration_ms: u64,
    pub error: Option<String>,
}

fn append_head_bounded(buf: &mut Vec<u8>, data: &[u8], cap: usize, overflowed: &mut bool) {
    if *overflowed || data.is_empty() {
        return;
    }
    let remaining = cap.saturating_sub(buf.len());
    if data.len() <= remaining {
        buf.extend_from_slice(data);
    } else {
        if remaining > 0 {
            buf.extend_from_slice(&data[..remaining]);
        }
        *overflowed = true;
    }
}

/// Drop up to 3 trailing incomplete UTF-8 lead/continuation bytes when raw byte capture cut mid-char.
fn trim_trailing_incomplete_utf8(bytes: &[u8]) -> &[u8] {
    if bytes.is_empty() {
        return bytes;
    }
    let check_start = bytes.len().saturating_sub(4);
    for cut in (check_start..=bytes.len()).rev() {
        if std::str::from_utf8(&bytes[check_start..cut]).is_ok() {
            return &bytes[..cut];
        }
    }
    bytes
}

fn truncate_utf8_head(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_string(), false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    (text[..cut].to_string(), true)
}

/// Clean a captured stream, return `(pre_redaction_prefix, redacted_display_prefix, truncated)`.
pub(crate) fn finalize_stream_with_redaction(
    raw_bytes: &[u8],
    raw_overflowed: bool,
    max_bytes: usize,
    strip_ansi: bool,
) -> (String, String, bool) {
    let valid_slice = if raw_overflowed {
        trim_trailing_incomplete_utf8(raw_bytes)
    } else {
        raw_bytes
    };
    let decoded = String::from_utf8_lossy(valid_slice);
    let cleaned = if strip_ansi {
        strip_ansi_and_osc(&decoded)
    } else {
        decoded.replace("\r\n", "\n")
    };
    let cleaned = cleaned.trim_end_matches('\n');

    let (raw_prefix, raw_cut) = truncate_utf8_head(cleaned, max_bytes);
    let truncated = raw_overflowed || raw_cut;

    // Redact across the FULL captured buffer (including slack past `max_bytes`) BEFORE final head
    // truncation so a secret straddling the `max_bytes` boundary is redacted cleanly without leaking
    // a partial prefix.
    let redacted_full = redact_text(cleaned, &[]).redacted_text;
    let (redacted_prefix, _) = truncate_utf8_head(&redacted_full, max_bytes);

    (raw_prefix, redacted_prefix, truncated)
}

pub(crate) fn compute_pre_redaction_compare_hash(
    channel: ClusterChannelUsed,
    exit_code: Option<i32>,
    exit_signal: Option<&str>,
    raw_stdout: &str,
    raw_stderr: &str,
) -> String {
    let mut h = Sha256::new();
    let ch_tag = match channel {
        ClusterChannelUsed::Exec => "exec",
        ClusterChannelUsed::Pty => "pty",
        ClusterChannelUsed::None => "none",
    };
    h.update(ch_tag.as_bytes());
    h.update(b"|");
    h.update(
        exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "none".into())
            .as_bytes(),
    );
    h.update(b"|");
    h.update(exit_signal.unwrap_or("").as_bytes());
    h.update(b"|stdout:");
    h.update(raw_stdout.trim().as_bytes());
    h.update(b"|stderr:");
    h.update(raw_stderr.trim().as_bytes());
    HEXLOWER.encode(&h.finalize())
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

/// Execute a command on an independent SSH `exec` channel with strict RFC 4254 §5.3 / §6.10
/// state transitions and zero automatic retries after submission.
pub async fn run_ssh_exec_command(
    handle: &Arc<client::Handle<FlipSshHandler>>,
    command: &str,
    timeout: Duration,
    max_bytes: usize,
    strip_ansi: bool,
    mut cancel_rx: watch::Receiver<bool>,
    submitted_flag: &AtomicBool,
) -> SingleExecOutput {
    let started = Instant::now();
    let deadline = started + timeout.max(Duration::from_millis(50));

    let mk_early = |status: ClusterHostStatus, err: String| SingleExecOutput {
        status,
        channel_used: ClusterChannelUsed::None,
        exit_code: None,
        exit_signal: None,
        stdout: String::new(),
        stderr: String::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        truncated: false,
        raw_compare_hash: compute_pre_redaction_compare_hash(
            ClusterChannelUsed::None,
            None,
            None,
            "",
            &err,
        ),
        duration_ms: started.elapsed().as_millis() as u64,
        error: Some(err),
    };

    if *cancel_rx.borrow() {
        return mk_early(
            ClusterHostStatus::CancelledBeforeStart,
            "task cancelled before opening SSH exec channel".into(),
        );
    }

    // Stage A: Open SSH session channel (command has NOT been sent yet)
    let open_res = tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => {
            return mk_early(
                ClusterHostStatus::CancelledBeforeStart,
                "task cancelled while opening SSH exec channel".into(),
            );
        }
        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
            return mk_early(
                ClusterHostStatus::ConnectFailed,
                "timed out opening SSH exec channel".into(),
            );
        }
        res = handle.channel_open_session() => res,
    };

    let mut channel = match open_res {
        Ok(ch) => ch,
        Err(russh::Error::ChannelOpenFailure(reason)) => {
            return mk_early(
                ClusterHostStatus::ExecRejectedBeforeSend,
                format!("SSH server rejected opening exec channel: {reason:?}"),
            );
        }
        Err(e) => {
            return mk_early(
                ClusterHostStatus::ConnectFailed,
                format!("failed to open SSH exec channel: {e}"),
            );
        }
    };

    if *cancel_rx.borrow() {
        let _ = tokio::time::timeout(Duration::from_millis(200), channel.close()).await;
        return mk_early(
            ClusterHostStatus::CancelledBeforeStart,
            "task cancelled before submitting SSH exec request".into(),
        );
    }

    // Stage B: Mark submitted BEFORE sending `exec(true, command)` so any panic/disconnect
    // after this point is strictly treated as OutcomeUnknown (never auto-retried).
    submitted_flag.store(true, Ordering::Release);
    if let Err(e) = channel.exec(true, command).await {
        let _ = tokio::time::timeout(Duration::from_millis(200), channel.close()).await;
        return SingleExecOutput {
            status: ClusterHostStatus::OutcomeUnknown,
            channel_used: ClusterChannelUsed::Exec,
            exit_code: None,
            exit_signal: None,
            stdout: String::new(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            truncated: false,
            raw_compare_hash: compute_pre_redaction_compare_hash(
                ClusterChannelUsed::Exec,
                None,
                None,
                "",
                &e.to_string(),
            ),
            duration_ms: started.elapsed().as_millis() as u64,
            error: Some(format!(
                "SSH exec submission error (remote execution outcome unknown): {e}"
            )),
        };
    }

    let raw_cap = max_bytes.saturating_add(EXEC_CAPTURE_SLACK_BYTES);
    let mut stdout_raw = Vec::<u8>::new();
    let mut stderr_raw = Vec::<u8>::new();
    let mut stdout_raw_overflow = false;
    let mut stderr_raw_overflow = false;

    let mut got_success = false;
    let mut got_failure = false;
    let mut got_any_output = false;
    let mut got_eof = false;
    let mut got_close = false;
    let mut exit_code: Option<i32> = None;
    let mut exit_signal: Option<String> = None;
    let mut timed_out = false;
    let mut cancelled_in_flight = false;

    loop {
        if *cancel_rx.borrow() {
            cancelled_in_flight = true;
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            timed_out = true;
            break;
        }

        tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {
                cancelled_in_flight = true;
                break;
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                timed_out = true;
                break;
            }
            msg = channel.wait() => {
                match msg {
                    Some(ChannelMsg::Success) => {
                        got_success = true;
                    }
                    Some(ChannelMsg::Failure) => {
                        got_failure = true;
                        break;
                    }
                    Some(ChannelMsg::Data { data }) => {
                        got_any_output = true;
                        append_head_bounded(&mut stdout_raw, &data, raw_cap, &mut stdout_raw_overflow);
                    }
                    Some(ChannelMsg::ExtendedData { data, ext }) => {
                        if ext == 1 {
                            got_any_output = true;
                            append_head_bounded(&mut stderr_raw, &data, raw_cap, &mut stderr_raw_overflow);
                        }
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        exit_code = Some(exit_status as i32);
                    }
                    Some(ChannelMsg::ExitSignal { signal_name, error_message, .. }) => {
                        let sig = if error_message.trim().is_empty() {
                            format!("{signal_name:?}")
                        } else {
                            format!("{signal_name:?}: {}", error_message.trim())
                        };
                        exit_signal = Some(sig);
                    }
                    Some(ChannelMsg::Eof) => {
                        // RFC 4254 §5.3: EOF does NOT close the channel; keep waiting for
                        // ExitStatus / ExitSignal / Close.
                        got_eof = true;
                    }
                    Some(ChannelMsg::Close) => {
                        got_close = true;
                        break;
                    }
                    Some(_) => {}
                    None => {
                        // Stream ended WITHOUT explicit `ChannelMsg::Close` -> conservative OutcomeUnknown
                        break;
                    }
                }
            }
        }
    }

    if !got_close {
        let _ = tokio::time::timeout(Duration::from_millis(250), channel.close()).await;
    }

    let (raw_stdout, display_stdout, stdout_truncated) =
        finalize_stream_with_redaction(&stdout_raw, stdout_raw_overflow, max_bytes, strip_ansi);
    let (raw_stderr, display_stderr, stderr_truncated) =
        finalize_stream_with_redaction(&stderr_raw, stderr_raw_overflow, max_bytes, strip_ansi);
    let truncated = stdout_truncated || stderr_truncated;

    // Stage C: Final status classification
    let (status, error) = if cancelled_in_flight {
        (
            ClusterHostStatus::CancelledOutcomeUnknown,
            Some("task cancelled while remote SSH exec was in flight; remote process may still be running".into()),
        )
    } else if timed_out {
        (
            ClusterHostStatus::TimedOut,
            Some(format!("SSH exec timed out after {}ms", timeout.as_millis())),
        )
    } else if got_failure
        && !got_success
        && !got_any_output
        && exit_code.is_none()
        && exit_signal.is_none()
    {
        (
            ClusterHostStatus::ExecRejectedBeforeSend,
            Some("SSH server explicitly rejected exec request (ChannelMsg::Failure)".into()),
        )
    } else if let Some(code) = exit_code {
        if code == 0 {
            (ClusterHostStatus::Succeeded, None)
        } else {
            (
                ClusterHostStatus::Failed,
                Some(format!("command exited with status {code}")),
            )
        }
    } else if let Some(ref sig) = exit_signal {
        (
            ClusterHostStatus::Failed,
            Some(format!("command terminated by signal {sig}")),
        )
    } else if !got_close {
        (
            ClusterHostStatus::OutcomeUnknown,
            Some("SSH exec channel ended without Close or exit status; remote outcome unknown".into()),
        )
    } else if got_success || got_any_output || got_eof {
        (
            ClusterHostStatus::CompletedMissingExit,
            Some("SSH exec channel closed cleanly without sending exit-status (RFC 4254 §6.10)".into()),
        )
    } else {
        (
            ClusterHostStatus::OutcomeUnknown,
            Some("SSH exec channel closed before confirming exec acceptance; remote outcome unknown".into()),
        )
    };

    let raw_compare_hash = compute_pre_redaction_compare_hash(
        ClusterChannelUsed::Exec,
        exit_code,
        exit_signal.as_deref(),
        &raw_stdout,
        &raw_stderr,
    );

    SingleExecOutput {
        status,
        channel_used: ClusterChannelUsed::Exec,
        exit_code,
        exit_signal,
        stdout: display_stdout,
        stderr: display_stderr,
        stdout_truncated,
        stderr_truncated,
        truncated,
        raw_compare_hash,
        duration_ms: started.elapsed().as_millis() as u64,
        error,
    }
}

/// Execute a marker-wrapped command inside an existing interactive PTY session with cancellation,
/// head-preserving `BoundedMarkerCollector`, pre-redaction comparison hashing, and boundary-safe
/// redaction before final `max_bytes` truncation.
#[allow(clippy::too_many_arguments)]
pub async fn run_pty_marker_command(
    sessions: Arc<SessionManager>,
    write_lock: Arc<tokio::sync::Mutex<()>>,
    session_id: &str,
    command: &str,
    actor: SessionInputActor,
    timeout: Duration,
    max_bytes: usize,
    strip_ansi: bool,
    cancel_rx: watch::Receiver<bool>,
    submitted_flag: &AtomicBool,
) -> SingleExecOutput {
    let started = Instant::now();

    let mk_err = |status: ClusterHostStatus, msg: String| SingleExecOutput {
        status,
        channel_used: ClusterChannelUsed::Pty,
        exit_code: None,
        exit_signal: None,
        stdout: String::new(),
        stderr: String::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        truncated: false,
        raw_compare_hash: compute_pre_redaction_compare_hash(
            ClusterChannelUsed::Pty,
            None,
            None,
            "",
            &msg,
        ),
        duration_ms: started.elapsed().as_millis() as u64,
        error: Some(msg),
    };

    if *cancel_rx.borrow() {
        return mk_err(
            ClusterHostStatus::CancelledBeforeStart,
            "task cancelled before acquiring PTY session lock".into(),
        );
    }

    let _guard = write_lock.lock().await;
    if *cancel_rx.borrow() {
        return mk_err(
            ClusterHostStatus::CancelledBeforeStart,
            "task cancelled before sending PTY command".into(),
        );
    }

    let start_off = match sessions.session_output_offset(session_id) {
        Ok(o) => o,
        Err(_) => return mk_err(ClusterHostStatus::ConnectFailed, "session closed".into()),
    };
    let cmd_exec = command.trim().trim_end_matches([';', '\r', '\n', ' ']);
    if cmd_exec.is_empty() {
        return mk_err(ClusterHostStatus::Failed, "command cannot be empty".into());
    }

    let raw_id = new_uuid_v7().replace('-', "");
    let marker_id = raw_id
        .get(raw_id.len().saturating_sub(16)..)
        .unwrap_or(&raw_id);
    let start_marker = format!("__FS_{marker_id}__");
    let end_marker = format!("__FE_{marker_id}__");
    let wrapped = format!(
        " printf '\\n__FS_%s__\\n' '{marker_id}'; {cmd_exec}; printf '\\n__FE_%s__:%d\\n' '{marker_id}' $?\r"
    );

    submitted_flag.store(true, Ordering::Release);
    if let Err(e) = sessions.send_input_with_actor(session_id, wrapped.as_bytes().to_vec(), actor) {
        let code_str = e.to_string();
        let status = if code_str.contains("HOST_PROTECTED_DENIED")
            || code_str.contains("HOST_STRICT_READONLY_DENIED")
        {
            ClusterHostStatus::BlockedByPolicy
        } else {
            ClusterHostStatus::Failed
        };
        return mk_err(status, code_str);
    }

    let deadline = Instant::now() + timeout.max(Duration::from_millis(50));
    let mut offset = start_off;
    // Capture with extra slack so secrets straddling `max_bytes` get redacted completely before cut
    let capture_budget = max_bytes.saturating_add(EXEC_CAPTURE_SLACK_BYTES);
    let mut collector = BoundedMarkerCollector::new(start_marker, end_marker, capture_budget);

    while Instant::now() < deadline {
        if *cancel_rx.borrow() {
            let (raw_captured, raw_trunc) = collector.finish(strip_ansi);
            let (raw_prefix, cut) = truncate_utf8_head(&raw_captured, max_bytes);
            let (display_prefix, _) = truncate_utf8_head(&redact_text(&raw_captured, &[]).redacted_text, max_bytes);
            let truncated = raw_trunc || cut;
            return SingleExecOutput {
                status: ClusterHostStatus::CancelledOutcomeUnknown,
                channel_used: ClusterChannelUsed::Pty,
                exit_code: None,
                exit_signal: None,
                stdout: display_prefix,
                stderr: String::new(),
                stdout_truncated: truncated,
                stderr_truncated: false,
                truncated,
                raw_compare_hash: compute_pre_redaction_compare_hash(
                    ClusterChannelUsed::Pty,
                    None,
                    None,
                    &raw_prefix,
                    "",
                ),
                duration_ms: started.elapsed().as_millis() as u64,
                error: Some(
                    "task cancelled while PTY command was running; remote command may still be running"
                        .into(),
                ),
            };
        }

        if let Ok(cur) = sessions.get_session(session_id)
            && matches!(
                cur.state,
                SessionState::Closed | SessionState::Exited | SessionState::Failed
            )
        {
            let (raw_captured, raw_trunc) = collector.finish(strip_ansi);
            let (raw_prefix, cut) = truncate_utf8_head(&raw_captured, max_bytes);
            let (display_prefix, _) = truncate_utf8_head(&redact_text(&raw_captured, &[]).redacted_text, max_bytes);
            let truncated = raw_trunc || cut;
            return SingleExecOutput {
                status: ClusterHostStatus::OutcomeUnknown,
                channel_used: ClusterChannelUsed::Pty,
                exit_code: None,
                exit_signal: None,
                stdout: display_prefix,
                stderr: String::new(),
                stdout_truncated: truncated,
                stderr_truncated: false,
                truncated,
                raw_compare_hash: compute_pre_redaction_compare_hash(
                    ClusterChannelUsed::Pty,
                    None,
                    None,
                    &raw_prefix,
                    "",
                ),
                duration_ms: started.elapsed().as_millis() as u64,
                error: Some("session ended while running command; remote outcome unknown".into()),
            };
        }

        if let Ok((chunk, next_off, gap)) = sessions.read_output_since(session_id, offset) {
            offset = next_off;
            if let Some(parsed_code) = collector.push_chunk(&chunk, gap) {
                let (raw_captured, raw_trunc) = collector.finish(strip_ansi);
                let (raw_prefix, cut) = truncate_utf8_head(&raw_captured, max_bytes);
                let (display_prefix, _) =
                    truncate_utf8_head(&redact_text(&raw_captured, &[]).redacted_text, max_bytes);
                let truncated = raw_trunc || cut;
                let (status, error) = if parsed_code == 0 {
                    (ClusterHostStatus::Succeeded, None)
                } else {
                    (
                        ClusterHostStatus::Failed,
                        Some(format!("command exited with status {parsed_code}")),
                    )
                };
                return SingleExecOutput {
                    status,
                    channel_used: ClusterChannelUsed::Pty,
                    exit_code: Some(parsed_code),
                    exit_signal: None,
                    stdout: display_prefix,
                    stderr: String::new(),
                    stdout_truncated: truncated,
                    stderr_truncated: false,
                    truncated,
                    raw_compare_hash: compute_pre_redaction_compare_hash(
                        ClusterChannelUsed::Pty,
                        Some(parsed_code),
                        None,
                        &raw_prefix,
                        "",
                    ),
                    duration_ms: started.elapsed().as_millis() as u64,
                    error,
                };
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let (raw_captured, raw_trunc) = collector.finish(strip_ansi);
    let (raw_prefix, cut) = truncate_utf8_head(&raw_captured, max_bytes);
    let (display_prefix, _) = truncate_utf8_head(&redact_text(&raw_captured, &[]).redacted_text, max_bytes);
    let truncated = raw_trunc || cut;
    SingleExecOutput {
        status: ClusterHostStatus::TimedOut,
        channel_used: ClusterChannelUsed::Pty,
        exit_code: None,
        exit_signal: None,
        stdout: display_prefix,
        stderr: String::new(),
        stdout_truncated: truncated,
        stderr_truncated: false,
        truncated,
        raw_compare_hash: compute_pre_redaction_compare_hash(
            ClusterChannelUsed::Pty,
            None,
            None,
            &raw_prefix,
            "",
        ),
        duration_ms: started.elapsed().as_millis() as u64,
        error: Some(format!("PTY command timed out after {}ms", timeout.as_millis())),
    }
}
