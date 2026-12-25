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
use crate::ssh::client::{
    AuthenticatedSshHandle, FlipSshHandler, RECOVERY_NEEDS_MANUAL_AUTH, SshConnectContext,
    make_non_interactive_prompt_requester, make_non_interactive_tofu_prompt_requester,
    open_ssh_authenticated_handle, resolve_connect_target,
};
use crate::ssh::types::SshConnectRequest;
use crate::store::{Store, new_uuid_v7};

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
    // Redact across the FULL captured buffer (including slack past `max_bytes`) BEFORE final head
    // truncation so a secret straddling the `max_bytes` boundary is redacted cleanly without leaking
    // a partial prefix.
    let redacted_full = redact_text(cleaned, &[]).redacted_text;
    let (redacted_prefix, redacted_cut) = truncate_utf8_head(&redacted_full, max_bytes);
    let truncated = raw_overflowed || raw_cut || redacted_cut;

    (raw_prefix, redacted_prefix, truncated)
}

fn finalize_pty_captured(
    raw_captured: &str,
    raw_trunc: bool,
    max_bytes: usize,
) -> (String, String, bool) {
    let (raw_prefix, cut) = truncate_utf8_head(raw_captured, max_bytes);
    let redacted_full = redact_text(raw_captured, &[]).redacted_text;
    let (display_prefix, redacted_cut) = truncate_utf8_head(&redacted_full, max_bytes);
    let truncated = raw_trunc || cut || redacted_cut;
    (raw_prefix, display_prefix, truncated)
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

pub(crate) async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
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

#[derive(Debug, Clone)]
pub(crate) enum DialSshError {
    Cancelled,
    TimedOut(String),
    NeedsManualAuth(String),
    Failed(String),
}

/// Open a temporary non-interactive SSH handle bounded strictly by `deadline` and `cancel_rx`,
/// bridging task cancellation into `SshConnectContext.cancel` so blackholed TCP/SSH handshakes
/// abort immediately instead of hanging past per-host or MCP overall deadlines.
pub(crate) async fn dial_non_interactive_ssh_handle(
    store: Arc<Store>,
    host_id: &str,
    session_prefix: &str,
    deadline: Instant,
    mut cancel_rx: watch::Receiver<bool>,
    accept_new_host_keys: bool,
) -> Result<AuthenticatedSshHandle, DialSshError> {
    if *cancel_rx.borrow() {
        return Err(DialSshError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(DialSshError::TimedOut(
            "time budget exceeded before dialing SSH host".into(),
        ));
    }

    let connect_req = SshConnectRequest {
        host_id: Some(host_id.to_string()),
        enable_shell_integration: false,
        ..Default::default()
    };
    let resolved_target = resolve_connect_target(&store, &connect_req)
        .map_err(|e| DialSshError::Failed(e.to_string()))?;

    let cancel_notify = Arc::new(tokio::sync::Notify::new());
    let prompt_req = if accept_new_host_keys {
        make_non_interactive_tofu_prompt_requester()
    } else {
        make_non_interactive_prompt_requester()
    };
    let ctx = Arc::new(SshConnectContext {
        session_id: format!("{session_prefix}-{}", new_uuid_v7()),
        store,
        request_prompt: prompt_req,
        emit_log: Arc::new(|_| {}),
        emit_stage: Arc::new(|_| {}),
        cancel: Arc::clone(&cancel_notify),
    });

    let mut dial_fut = Box::pin(open_ssh_authenticated_handle(ctx, resolved_target));
    let mut bridge_cancel_rx = cancel_rx.clone();
    let bridge_notify = Arc::clone(&cancel_notify);
    let bridge_task = tokio::spawn(async move {
        wait_cancelled(&mut bridge_cancel_rx).await;
        bridge_notify.notify_waiters();
    });

    let res = tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => {
            cancel_notify.notify_waiters();
            Err(DialSshError::Cancelled)
        }
        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
            cancel_notify.notify_waiters();
            Err(DialSshError::TimedOut("SSH connect timed out".into()))
        }
        dial_res = &mut dial_fut => match dial_res {
            Ok(auth) => Ok(auth),
            Err(e) => {
                let msg = e.to_string();
                if msg.contains(RECOVERY_NEEDS_MANUAL_AUTH) {
                    Err(DialSshError::NeedsManualAuth(msg))
                } else {
                    Err(DialSshError::Failed(msg))
                }
            }
        }
    };
    bridge_task.abort();
    res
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
    let exec_send_res = tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => {
            let _ = tokio::time::timeout(Duration::from_millis(200), channel.close()).await;
            return SingleExecOutput {
                status: ClusterHostStatus::CancelledOutcomeUnknown,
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
                    "cancelled during exec submission",
                ),
                duration_ms: started.elapsed().as_millis() as u64,
                error: Some("task cancelled while submitting SSH exec request (remote outcome unknown)".into()),
            };
        }
        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
            let _ = tokio::time::timeout(Duration::from_millis(200), channel.close()).await;
            return SingleExecOutput {
                status: ClusterHostStatus::TimedOut,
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
                    "timed out submitting exec",
                ),
                duration_ms: started.elapsed().as_millis() as u64,
                error: Some(format!("SSH exec timed out after {}ms while submitting request", timeout.as_millis())),
            };
        }
        res = channel.exec(true, command) => res,
    };
    if let Err(e) = exec_send_res {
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
            Some(format!(
                "SSH exec timed out after {}ms",
                timeout.as_millis()
            )),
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
            Some(
                "SSH exec channel ended without Close or exit status; remote outcome unknown"
                    .into(),
            ),
        )
    } else if got_success || got_any_output || got_eof {
        (
            ClusterHostStatus::CompletedMissingExit,
            Some(
                "SSH exec channel closed cleanly without sending exit-status (RFC 4254 §6.10)"
                    .into(),
            ),
        )
    } else {
        (
            ClusterHostStatus::OutcomeUnknown,
            Some(
                "SSH exec channel closed before confirming exec acceptance; remote outcome unknown"
                    .into(),
            ),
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
    mut cancel_rx: watch::Receiver<bool>,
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

    let deadline = started + timeout.max(Duration::from_millis(50));

    if *cancel_rx.borrow() {
        return mk_err(
            ClusterHostStatus::CancelledBeforeStart,
            "task cancelled before acquiring PTY session lock".into(),
        );
    }

    let _guard = tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel_rx) => {
            return mk_err(
                ClusterHostStatus::CancelledBeforeStart,
                "task cancelled while waiting for PTY session lock".into(),
            );
        }
        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
            return mk_err(
                ClusterHostStatus::TimedOut,
                format!("timed out after {}ms waiting for PTY session lock", timeout.as_millis()),
            );
        }
        g = write_lock.lock() => g,
    };
    if *cancel_rx.borrow() {
        return mk_err(
            ClusterHostStatus::CancelledBeforeStart,
            "task cancelled before sending PTY command".into(),
        );
    }
    if Instant::now() >= deadline {
        return mk_err(
            ClusterHostStatus::TimedOut,
            format!(
                "timed out after {}ms before sending PTY command",
                timeout.as_millis()
            ),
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

    let mut offset = start_off;
    // Capture with extra slack so secrets straddling `max_bytes` get redacted completely before cut
    let capture_budget = max_bytes.saturating_add(EXEC_CAPTURE_SLACK_BYTES);
    let mut collector = BoundedMarkerCollector::new(start_marker, end_marker, capture_budget);

    while Instant::now() < deadline {
        if *cancel_rx.borrow() {
            let (raw_captured, raw_trunc) = collector.finish(strip_ansi);
            let (raw_prefix, display_prefix, truncated) =
                finalize_pty_captured(&raw_captured, raw_trunc, max_bytes);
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
            let (raw_prefix, display_prefix, truncated) =
                finalize_pty_captured(&raw_captured, raw_trunc, max_bytes);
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
                let (raw_prefix, display_prefix, truncated) =
                    finalize_pty_captured(&raw_captured, raw_trunc, max_bytes);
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
        let poll_until = (Instant::now() + Duration::from_millis(30)).min(deadline);
        tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel_rx) => {}
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(poll_until)) => {}
        }
    }

    let (raw_captured, raw_trunc) = collector.finish(strip_ansi);
    let (raw_prefix, display_prefix, truncated) =
        finalize_pty_captured(&raw_captured, raw_trunc, max_bytes);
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
        error: Some(format!(
            "PTY command timed out after {}ms",
            timeout.as_millis()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_expansion_past_max_bytes_marks_truncated_honestly() {
        // `password=ab` (11 bytes) redacts to `password=[REDACTED]` (19 bytes), exceeding max_bytes=14.
        let raw = b"password=ab";
        let (_raw_prefix, redacted_prefix, truncated) =
            finalize_stream_with_redaction(raw, false, 14, false);
        assert!(redacted_prefix.len() <= 14);
        assert!(
            truncated,
            "redacted display output clipped to max_bytes must set truncated=true"
        );
    }
}
