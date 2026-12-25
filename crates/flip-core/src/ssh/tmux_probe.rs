use std::sync::Arc;
use std::time::Duration;

use flip_primitives::tmux::{
    TMUX_FIELD_SEP, TMUX_NOT_FOUND_MARKER, TMUX_SECTION_SESSIONS, TMUX_SECTION_VERSION,
    TmuxIdentityProbeResult, build_identity_probe_script, build_name_probe_script,
    build_session_identity, parse_tmux_version, validate_tmux_session_id,
};
use russh::ChannelMsg;
use russh::client;

use crate::redact::redact_text;
use crate::ssh::client::FlipSshHandler;

/// Maximum stdout/stderr capture for a fast tmux identity probe (32 KiB).
const MAX_TMUX_PROBE_BYTES: usize = 32 * 1024;

fn parse_opt_u64(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.is_empty() { None } else { t.parse().ok() }
}

fn parse_opt_i64(s: &str) -> Option<i64> {
    let t = s.trim();
    if t.is_empty() { None } else { t.parse().ok() }
}

fn parse_opt_u32(s: &str) -> Option<u32> {
    let t = s.trim();
    if t.is_empty() { None } else { t.parse().ok() }
}

fn sanitize_probe_field(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    redact_text(cleaned.trim(), &[]).redacted_text
}

/// Parse single-session identity probe output.
pub fn parse_identity_probe_output(
    stdout: &str,
    connection_identity_hash: &str,
    socket_name: Option<&str>,
) -> TmuxIdentityProbeResult {
    if stdout.lines().any(|l| l.trim() == TMUX_NOT_FOUND_MARKER) {
        return TmuxIdentityProbeResult::NotInstalled;
    }
    let mut in_version = false;
    let mut in_sessions = false;
    let mut version_raw: Option<String> = None;
    let mut matched_line: Option<&str> = None;
    for line in stdout.lines() {
        let t = line.trim_end_matches('\r');
        if t == TMUX_SECTION_VERSION {
            in_version = true;
            in_sessions = false;
            continue;
        }
        if t == TMUX_SECTION_SESSIONS {
            in_version = false;
            in_sessions = true;
            continue;
        }
        if t.trim().is_empty() {
            continue;
        }
        if in_version && version_raw.is_none() {
            version_raw = Some(sanitize_probe_field(t));
        } else if in_sessions && matched_line.is_none() {
            matched_line = Some(t);
        }
    }

    let Some(line) = matched_line else {
        return TmuxIdentityProbeResult::NotFound;
    };
    let cols: Vec<&str> = line.split(TMUX_FIELD_SEP).collect();
    if cols.len() < 6 {
        return TmuxIdentityProbeResult::Unknown("malformed tmux identity probe output".into());
    }
    let sid = cols[2].trim().to_string();
    if validate_tmux_session_id(&sid).is_err() {
        return TmuxIdentityProbeResult::Unknown("invalid session id in probe output".into());
    }
    let identity = build_session_identity(
        connection_identity_hash,
        socket_name,
        parse_opt_u64(cols[0]),
        parse_opt_i64(cols[1]),
        sid,
        parse_opt_i64(cols[3]),
        cols[4].trim().to_string(),
    );
    let attached_clients = parse_opt_u32(cols[5]).unwrap_or(0);
    let version = version_raw.as_deref().and_then(parse_tmux_version);
    TmuxIdentityProbeResult::Found {
        identity,
        attached_clients,
        version,
        version_raw,
    }
}

pub(crate) enum SimpleExecOutcome {
    Completed {
        stdout: String,
        stderr: String,
        exit_code: Option<u32>,
    },
    ExecRejectedBeforeSend(String),
    TimedOut(String),
    Cancelled,
}

pub(crate) async fn run_simple_ssh_exec(
    handle: &Arc<client::Handle<FlipSshHandler>>,
    script: &str,
    timeout: Duration,
    max_bytes: usize,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
) -> SimpleExecOutcome {
    if *cancel_rx.borrow() {
        return SimpleExecOutcome::Cancelled;
    }

    let run_fut = async {
        let mut channel = match handle.channel_open_session().await {
            Ok(c) => c,
            Err(e) => {
                return SimpleExecOutcome::ExecRejectedBeforeSend(format!(
                    "channel_open_session failed: {e}"
                ));
            }
        };
        if let Err(e) = channel.exec(true, script.as_bytes()).await {
            let _ = channel.close().await;
            return SimpleExecOutcome::ExecRejectedBeforeSend(format!("channel.exec failed: {e}"));
        }

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code: Option<u32> = None;
        let mut got_close = false;
        loop {
            tokio::select! {
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        let _ = channel.close().await;
                        return SimpleExecOutcome::Cancelled;
                    }
                }
                msg = channel.wait() => {
                    match msg {
                        Some(ChannelMsg::Failure) => {
                            let _ = channel.close().await;
                            return SimpleExecOutcome::ExecRejectedBeforeSend(
                                "remote server rejected SSH exec request (SSH_MSG_CHANNEL_FAILURE)"
                                    .into(),
                            );
                        }
                        Some(ChannelMsg::Data { data }) => {
                            if stdout.len() < max_bytes {
                                let take = (max_bytes - stdout.len()).min(data.len());
                                stdout.extend_from_slice(&data[..take]);
                            }
                        }
                        Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                            if stderr.len() < max_bytes {
                                let take = (max_bytes - stderr.len()).min(data.len());
                                stderr.extend_from_slice(&data[..take]);
                            }
                        }
                        Some(ChannelMsg::ExitStatus { exit_status }) => {
                            exit_code = Some(exit_status);
                        }
                        Some(ChannelMsg::Close) => {
                            got_close = true;
                            break;
                        }
                        None => break,
                        _ => {}
                    }
                }
            }
        }
        if !got_close {
            let _ = channel.close().await;
        }
        SimpleExecOutcome::Completed {
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            exit_code,
        }
    };

    match tokio::time::timeout(timeout, run_fut).await {
        Ok(res) => res,
        Err(_) => SimpleExecOutcome::TimedOut(format!(
            "ssh exec probe timed out after {}ms",
            timeout.as_millis()
        )),
    }
}

/// Fast read-only identity probe on an already-open SSH `Handle` (zero extra TCP/SSH handshake).
pub async fn probe_tmux_identity_on_handle(
    handle: &Arc<client::Handle<FlipSshHandler>>,
    binary_path: Option<&str>,
    socket_name: Option<&str>,
    session_id: &str,
    connection_identity_hash: &str,
    timeout: Duration,
) -> TmuxIdentityProbeResult {
    let script = match build_identity_probe_script(binary_path, socket_name, session_id) {
        Ok(s) => s,
        Err(e) => return TmuxIdentityProbeResult::Unknown(e.to_string()),
    };
    let (_tx, rx) = tokio::sync::watch::channel(false);
    match run_simple_ssh_exec(handle, &script, timeout, MAX_TMUX_PROBE_BYTES, rx).await {
        SimpleExecOutcome::Completed {
            stdout,
            stderr,
            exit_code,
        } => {
            if stdout.lines().any(|l| l.trim() == TMUX_NOT_FOUND_MARKER) {
                return TmuxIdentityProbeResult::NotInstalled;
            }
            match exit_code {
                Some(0) => {
                    parse_identity_probe_output(&stdout, connection_identity_hash, socket_name)
                }
                Some(127) => TmuxIdentityProbeResult::NotInstalled,
                other => TmuxIdentityProbeResult::Unknown({
                    let s = stderr.trim();
                    if !s.is_empty() {
                        s.to_string()
                    } else {
                        format!("identity probe exit status {:?}", other)
                    }
                }),
            }
        }
        SimpleExecOutcome::ExecRejectedBeforeSend(err) | SimpleExecOutcome::TimedOut(err) => {
            TmuxIdentityProbeResult::Unknown(err)
        }
        SimpleExecOutcome::Cancelled => TmuxIdentityProbeResult::Unknown("cancelled".into()),
    }
}

/// Fast name-based lookup on an already-open SSH `Handle` (used during initial attach by name to
/// freeze `TmuxSessionIdentity` right before attaching, or to check version capabilities).
pub async fn probe_tmux_by_name_on_handle(
    handle: &Arc<client::Handle<FlipSshHandler>>,
    binary_path: Option<&str>,
    socket_name: Option<&str>,
    session_name: &str,
    connection_identity_hash: &str,
    timeout: Duration,
) -> TmuxIdentityProbeResult {
    let script = match build_name_probe_script(binary_path, socket_name, session_name) {
        Ok(s) => s,
        Err(e) => return TmuxIdentityProbeResult::Unknown(e.to_string()),
    };
    let (_tx, rx) = tokio::sync::watch::channel(false);
    match run_simple_ssh_exec(handle, &script, timeout, MAX_TMUX_PROBE_BYTES, rx).await {
        SimpleExecOutcome::Completed {
            stdout,
            stderr,
            exit_code,
        } => {
            if stdout.lines().any(|l| l.trim() == TMUX_NOT_FOUND_MARKER) {
                return TmuxIdentityProbeResult::NotInstalled;
            }
            match exit_code {
                Some(0) => {
                    parse_identity_probe_output(&stdout, connection_identity_hash, socket_name)
                }
                Some(127) => TmuxIdentityProbeResult::NotInstalled,
                other => TmuxIdentityProbeResult::Unknown({
                    let s = stderr.trim();
                    if !s.is_empty() {
                        s.to_string()
                    } else {
                        format!("name probe exit status {:?}", other)
                    }
                }),
            }
        }
        SimpleExecOutcome::ExecRejectedBeforeSend(err) | SimpleExecOutcome::TimedOut(err) => {
            TmuxIdentityProbeResult::Unknown(err)
        }
        SimpleExecOutcome::Cancelled => TmuxIdentityProbeResult::Unknown("cancelled".into()),
    }
}
