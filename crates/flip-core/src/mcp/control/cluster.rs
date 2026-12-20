use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::mcp::{BroadcastHostCommandResult, clean_run_command_output};
use crate::session::{SessionInfo, SessionInputActor, SessionManager, SessionState};
use crate::sftp::{
    MAX_SAFE_INTEGRITY_BYTES, RemoteFileSnapshot, SftpConflictPolicy, SftpManager,
    SftpSafeWriteOptions, SftpWriteCaller, sha256_hex_bytes,
};
use crate::ssh::types::SshConnectRequest;
use crate::store::{Store, new_uuid_v7};

use super::{McpFocusSessionEvent, McpRuntime, McpSplitGroupOpenedEvent};

impl McpRuntime {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn open_cluster_sessions_and_split(
        &self,
        targets: Vec<crate::store::entities::HostRecord>,
        _gmap: &HashMap<String, (String, String)>,
        group_arg: Option<&str>,
        client_name: &str,
        panes_per_tab: usize,
        direction: &str,
        reuse_existing: bool,
        emit_split_tabs: bool,
        only_emit_if_new: bool,
        bring_to_front: bool,
        enable_broadcast: bool,
        wait_ready_secs: u64,
    ) -> ClusterOpenOutcome {
        let existing_sessions = self.sessions.list_sessions();
        let mut opened: Vec<(crate::store::entities::HostRecord, SessionInfo, bool)> = Vec::new();
        let mut failed_hosts: Vec<serde_json::Value> = Vec::new();

        for target in targets {
            if reuse_existing
                && let Some(ex) = existing_sessions.iter().find(|s| {
                    s.host_id.as_deref() == Some(target.id.as_str())
                        && matches!(s.state, SessionState::Running)
                        && !s.private_mode
                })
            {
                opened.push((target, ex.clone(), true));
                continue;
            }
            let req = SshConnectRequest {
                host_id: Some(target.id.clone()),
                enable_shell_integration: true,
                cols: 100,
                rows: 30,
                ..Default::default()
            };
            match self.sessions.create_ssh_session(Arc::clone(&self.store), req) {
                Ok(info) => opened.push((target, info, false)),
                Err(e) => failed_hosts.push(serde_json::json!({
                    "hostId": target.id,
                    "hostLabel": target.label,
                    "error": e.to_string(),
                })),
            }
        }

        let mut tabs_opened = 0usize;
        let all_reused = !opened.is_empty() && opened.iter().all(|(_, _, r)| *r);
        if emit_split_tabs && !opened.is_empty() && !(only_emit_if_new && all_reused) {
            let chunk_size = panes_per_tab.clamp(1, 6);
            let total = opened.len();
            let base = group_arg
                .map(str::to_string)
                .unwrap_or_else(|| "Cluster".to_string());
            let chunks: Vec<&[(crate::store::entities::HostRecord, SessionInfo, bool)]> =
                opened.chunks(chunk_size).collect();
            let num_chunks = chunks.len();
            for (c_idx, chunk) in chunks.into_iter().enumerate() {
                let start_num = c_idx * chunk_size + 1;
                let end_num = (start_num + chunk.len() - 1).min(total);
                let title = if num_chunks == 1 {
                    format!("{base} ({total})")
                } else {
                    format!("{base} ({start_num}-{end_num})")
                };
                let session_infos: Vec<SessionInfo> =
                    chunk.iter().map(|(_, info, _)| info.clone()).collect();
                let _ = self.mcp_split_groups_tx.send(McpSplitGroupOpenedEvent {
                    title,
                    sessions: session_infos,
                    direction: direction.to_string(),
                    client_name: client_name.to_string(),
                    bring_to_front: bring_to_front && c_idx == 0,
                    group_path: group_arg.map(str::to_string),
                    enable_broadcast,
                    focus_tab: c_idx == 0,
                });
                tabs_opened += 1;
            }
        } else if bring_to_front && let Some((_, first_info, _)) = opened.first() {
            let _ = self.mcp_focus_tx.send(McpFocusSessionEvent {
                session_id: first_info.session_id.clone(),
                bring_to_front: true,
                client_name: client_name.to_string(),
            });
        }

        // Concurrently wait up to wait_ready_secs for all newly created SSH sessions to settle
        if wait_ready_secs > 0 && opened.iter().any(|(_, info, _)| info.state == SessionState::Starting) {
            let deadline = Instant::now() + Duration::from_secs(wait_ready_secs);
            while Instant::now() < deadline {
                let mut all_settled = true;
                for (_, info, _) in &mut opened {
                    if let Ok(cur) = self.sessions.get_session(&info.session_id) {
                        *info = cur;
                    }
                    if info.state == SessionState::Starting {
                        all_settled = false;
                    }
                }
                if all_settled {
                    tokio::time::sleep(Duration::from_millis(220)).await;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }

        ClusterOpenOutcome {
            opened,
            failed_hosts,
            tabs_opened,
        }
    }

}

/// Compute `group_id -> (group_name, full_hierarchical_path)` (e.g. `"ts/es"`) with cycle protection.
pub(crate) fn build_group_path_map(
    groups: &[crate::store::entities::GroupRecord],
) -> HashMap<String, (String, String)> {
    let by_id: HashMap<&str, &crate::store::entities::GroupRecord> =
        groups.iter().map(|g| (g.id.as_str(), g)).collect();
    let mut out = HashMap::with_capacity(groups.len());
    for g in groups {
        let mut parts = vec![g.label.clone()];
        let mut cur = g.parent_group_id.as_deref();
        let mut seen = std::collections::HashSet::new();
        seen.insert(g.id.as_str());
        while let Some(pid) = cur {
            if !seen.insert(pid) {
                break;
            }
            if let Some(parent) = by_id.get(pid) {
                parts.push(parent.label.clone());
                cur = parent.parent_group_id.as_deref();
            } else {
                break;
            }
        }
        parts.reverse();
        out.insert(g.id.clone(), (g.label.clone(), parts.join("/")));
    }
    out
}

pub(super) fn host_matches_group(
    h: &crate::store::entities::HostRecord,
    group_filter: &str,
    gmap: &HashMap<String, (String, String)>,
) -> bool {
    host_matches_group_opts(h, group_filter, gmap, true)
}

pub(super) fn host_matches_group_opts(
    h: &crate::store::entities::HostRecord,
    group_filter: &str,
    gmap: &HashMap<String, (String, String)>,
    include_subgroups: bool,
) -> bool {
    let gf = group_filter.trim().trim_matches('/');
    if gf.is_empty() {
        return true;
    }
    let Some(gid) = h.group_id.as_deref() else {
        return false;
    };
    if gid == gf {
        return true;
    }
    let Some((gname, gpath)) = gmap.get(gid) else {
        return false;
    };
    let gf_low = gf.to_ascii_lowercase();
    let gname_low = gname.to_ascii_lowercase();
    let gpath_low = gpath.to_ascii_lowercase();
    let direct_name_match = !gf_low.contains('/') && gname_low == gf_low;
    direct_name_match
        || gpath_low == gf_low
        || (include_subgroups && gpath_low.starts_with(&format!("{gf_low}/")))
}

pub(crate) fn dedup_non_empty_strings(val: Option<&serde_json::Value>) -> Vec<String> {
    let mut seen = std::collections::HashSet::<String>::new();
    let mut out = Vec::new();
    if let Some(arr) = val.and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty())
                && seen.insert(s.to_string())
            {
                out.push(s.to_string());
            }
        }
    }
    out
}

pub(crate) fn select_cluster_hosts_from_args(
    store: &Store,
    args: &serde_json::Value,
    default_max: u64,
) -> Result<
    (
        Vec<crate::store::entities::HostRecord>,
        usize,
        HashMap<String, (String, String)>,
        Option<String>,
    ),
    (&'static str, String),
> {
    let group_arg = args
        .get("group")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let host_ids_arg: Vec<String> = dedup_non_empty_strings(args.get("hostIds"));
    let include_subgroups = args
        .get("includeSubgroups")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let query_low = args
        .get("query")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let tag_low = args
        .get("tag")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let exclude_low: std::collections::HashSet<String> = args
        .get("excludeLabels")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_ascii_lowercase()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let max_hosts = args
        .get("maxHosts")
        .and_then(|v| v.as_u64())
        .unwrap_or(default_max)
        .clamp(1, 24) as usize;

    if group_arg.is_none() && host_ids_arg.is_empty() {
        return Err((
            "INVALID_ARGUMENT",
            "provide either 'group' or non-empty 'hostIds'".into(),
        ));
    }

    let groups = store.list_groups().unwrap_or_default();
    let gmap = build_group_path_map(&groups);
    let all_hosts = store
        .list_hosts()
        .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;

    let mut targets: Vec<crate::store::entities::HostRecord> = if !host_ids_arg.is_empty() {
        let mut picked = Vec::new();
        for id in &host_ids_arg {
            if let Some(h) = all_hosts.iter().find(|x| &x.id == id) {
                picked.push(h.clone());
            }
        }
        picked
    } else {
        let gf = group_arg.as_deref().unwrap_or("");
        let mut matched: Vec<_> = all_hosts
            .into_iter()
            .filter(|h| host_matches_group_opts(h, gf, &gmap, include_subgroups))
            .collect();
        matched.sort_by(|a, b| a.label.to_ascii_lowercase().cmp(&b.label.to_ascii_lowercase()));
        matched
    };

    if let Some(ref q) = query_low {
        targets.retain(|h| {
            h.label.to_ascii_lowercase().contains(q)
                || h.address.to_ascii_lowercase().contains(q)
                || h.tags.iter().any(|t| t.to_ascii_lowercase().contains(q))
        });
    }
    if let Some(ref tg) = tag_low {
        targets.retain(|h| h.tags.iter().any(|t| t.to_ascii_lowercase() == *tg));
    }
    if !exclude_low.is_empty() {
        targets.retain(|h| !exclude_low.contains(&h.label.to_ascii_lowercase()));
    }

    let total_matched = targets.len();
    if total_matched == 0 {
        return Err((
            "NOT_FOUND",
            "no saved hosts matched the requested cluster filter".into(),
        ));
    }
    targets.truncate(max_hosts);
    Ok((targets, total_matched, gmap, group_arg))
}

pub(super) struct ClusterOpenOutcome {
    pub(super) opened: Vec<(crate::store::entities::HostRecord, SessionInfo, bool)>,
    pub(super) failed_hosts: Vec<serde_json::Value>,
    pub(super) tabs_opened: usize,
}

#[derive(Clone)]
pub(super) struct PreparedHostPatch {
    pub(super) sftp_id: String,
    pub(super) created_new: bool,
    pub(super) snapshot: RemoteFileSnapshot,
    pub(super) old_bytes: Vec<u8>,
    pub(super) patched_str: String,
    pub(super) replacements: usize,
    pub(super) diff: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct HostPatchOutcome {
    pub(super) host_id: String,
    pub(super) host_label: String,
    pub(super) sftp_id: String,
    pub(super) resolved_path: String,
    pub(super) ok: bool,
    pub(super) status: String,
    pub(super) replacements: usize,
    pub(super) bytes_written: u64,
    pub(super) new_sha256: Option<String>,
    pub(super) backup_path: Option<String>,
    pub(super) verify_exit_code: Option<i32>,
    pub(super) verify_output: Option<String>,
    pub(super) rolled_back: bool,
    pub(super) rollback_aborted_conflict: bool,
    pub(super) error: Option<String>,
}

pub(super) async fn run_command_in_session_arc(
    sessions: Arc<SessionManager>,
    write_lock: Arc<tokio::sync::Mutex<()>>,
    sid: String,
    host_id: Option<String>,
    host_label: String,
    cmd_trim: String,
    timeout_secs: u64,
    max_bytes: usize,
    strip_ansi: bool,
) -> BroadcastHostCommandResult {
    let started = Instant::now();
    let _guard = write_lock.lock().await;

    let mk_err = |msg: String| BroadcastHostCommandResult {
        session_id: sid.clone(),
        host_id: host_id.clone(),
        host_label: host_label.clone(),
        exit_code: None,
        output: String::new(),
        bytes: 0,
        truncated: false,
        timed_out: false,
        duration_ms: started.elapsed().as_millis() as u64,
        error: Some(msg),
    };

    let start_off = match sessions.session_output_offset(&sid) {
        Ok(o) => o,
        Err(_) => return mk_err("session closed".into()),
    };
    let cmd_exec = cmd_trim.trim_end_matches([';', '\r', '\n', ' ']);
    if cmd_exec.is_empty() {
        return mk_err("command cannot be empty".into());
    }
    let raw_id = new_uuid_v7().replace('-', "");
    let marker_id = raw_id
        .get(raw_id.len().saturating_sub(16)..)
        .unwrap_or(&raw_id);
    let start_marker = format!("__FS_{marker_id}__");
    let end_marker = format!("__FE_{marker_id}__");
    // Format sentinels with `%s` so the echoed command line NEVER matches literal
    // runtime markers even under PTY right-margin wrapping or readline redraws;
    // leading space also honors HISTCONTROL=ignorespace / HIST_IGNORE_SPACE.
    let wrapped = format!(
        " printf '\\n__FS_%s__\\n' '{marker_id}'; {cmd_exec}; printf '\\n__FE_%s__:%d\\n' '{marker_id}' $?\r"
    );
    if let Err(e) = sessions.send_input_with_actor(
        &sid,
        wrapped.as_bytes().to_vec(),
        SessionInputActor::McpClient,
    ) {
        return mk_err(e.to_string());
    }

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut offset = start_off;
    let mut collector = BoundedMarkerCollector::new(start_marker, end_marker, max_bytes);

    while Instant::now() < deadline {
        if let Ok(cur) = sessions.get_session(&sid)
            && matches!(
                cur.state,
                SessionState::Closed | SessionState::Exited | SessionState::Failed
            )
        {
            return mk_err("session ended while running command".into());
        }
        if let Ok((chunk, next_off, gap)) = sessions.read_output_since(&sid, offset) {
            offset = next_off;
            if let Some(parsed_code) = collector.push_chunk(&chunk, gap) {
                let (final_out, truncated) = collector.finish(strip_ansi);
                let bytes = final_out.len();
                return BroadcastHostCommandResult {
                    session_id: sid,
                    host_id,
                    host_label,
                    exit_code: Some(parsed_code),
                    output: final_out,
                    bytes,
                    truncated,
                    timed_out: false,
                    duration_ms: started.elapsed().as_millis() as u64,
                    error: None,
                };
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let (out_str, truncated) = collector.finish(strip_ansi);
    let bytes = out_str.len();
    BroadcastHostCommandResult {
        session_id: sid,
        host_id,
        host_label,
        exit_code: None,
        output: out_str,
        bytes,
        truncated,
        timed_out: true,
        duration_ms: started.elapsed().as_millis() as u64,
        error: None,
    }
}

const PRE_START_SCAN_CAP: usize = 64 * 1024;
const BODY_CAPTURE_SLACK_BYTES: usize = 4096;

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn trim_partial_end_marker_suffix<'a>(slice: &'a str, end_needle: &str) -> &'a str {
    let bytes = slice.as_bytes();
    let needle_bytes = end_needle.as_bytes();
    let max_len = bytes.len().min(needle_bytes.len());
    for len in (2..=max_len).rev() {
        if bytes.ends_with(&needle_bytes[..len]) {
            let mut cut = bytes.len() - len;
            if cut > 0 && bytes[cut - 1] == b'\r' {
                cut -= 1;
            }
            if slice.is_char_boundary(cut) {
                return &slice[..cut];
            }
        }
    }
    slice
}

/// Deterministic head-preserving bounded collector for marker-wrapped PTY commands.
///
/// Preserves the output prefix starting from `start_marker` up to `max_bytes`, never drops
/// `start_marker` while streaming large outputs, and keeps scanning a bounded rolling tail
/// window so `\n<end_marker>:<code>\n` is still detected cleanly.
pub(crate) struct BoundedMarkerCollector {
    start_marker: String,
    end_marker: String,
    end_needle: String,
    max_bytes: usize,
    body_cap: usize,
    tail_keep: usize,
    seen_start: bool,
    body_overflowed: bool,
    truncated: bool,
    pre_start: Vec<u8>,
    body_buf: Vec<u8>,
    tail_scan: Vec<u8>,
}

impl BoundedMarkerCollector {
    pub(crate) fn new(start_marker: String, end_marker: String, max_bytes: usize) -> Self {
        let end_needle = format!("\n{end_marker}:");
        let tail_keep = end_needle.len().saturating_add(128).max(256);
        let body_cap = max_bytes.saturating_add(BODY_CAPTURE_SLACK_BYTES);
        Self {
            start_marker,
            end_marker,
            end_needle,
            max_bytes,
            body_cap,
            tail_keep,
            seen_start: false,
            body_overflowed: false,
            truncated: false,
            pre_start: Vec::new(),
            body_buf: Vec::new(),
            tail_scan: Vec::new(),
        }
    }

    pub(crate) fn push_chunk(&mut self, chunk: &[u8], gap: bool) -> Option<i32> {
        if gap {
            self.truncated = true;
        }
        if chunk.is_empty() {
            return None;
        }

        // Always update bounded rolling tail for end-marker detection, even after body_buf is full
        // or if a ring-buffer gap evicted `start_marker`.
        self.tail_scan.extend_from_slice(chunk);
        if self.tail_scan.len() > self.tail_keep.saturating_mul(2) {
            let drop_n = self.tail_scan.len().saturating_sub(self.tail_keep);
            self.tail_scan.drain(..drop_n);
        }

        if !self.seen_start {
            self.pre_start.extend_from_slice(chunk);
            if let Some(pos) = find_subslice(&self.pre_start, self.start_marker.as_bytes()) {
                self.seen_start = true;
                let after = self.pre_start.split_off(pos);
                self.pre_start.clear();
                self.append_body(&after);
            } else if self.pre_start.len() > PRE_START_SCAN_CAP {
                let drop_n = self.pre_start.len().saturating_sub(PRE_START_SCAN_CAP);
                self.pre_start.drain(..drop_n);
            }
        } else {
            self.append_body(chunk);
        }

        self.detect_exit_code()
    }

    fn append_body(&mut self, bytes: &[u8]) {
        if self.body_overflowed {
            return;
        }
        let remaining = self.body_cap.saturating_sub(self.body_buf.len());
        if bytes.len() <= remaining {
            self.body_buf.extend_from_slice(bytes);
        } else {
            if remaining > 0 {
                self.body_buf.extend_from_slice(&bytes[..remaining]);
            }
            self.body_overflowed = true;
            self.truncated = true;
        }
    }

    fn detect_exit_code(&self) -> Option<i32> {
        let tail_str = String::from_utf8_lossy(&self.tail_scan);
        let pos = tail_str.rfind(&self.end_needle)?;
        let after = &tail_str[pos + self.end_needle.len()..];
        let nl = after.find('\n')?;
        after[..nl].trim().parse::<i32>().ok()
    }

    pub(crate) fn finish(self, strip_ansi: bool) -> (String, bool) {
        let source = if self.seen_start {
            &self.body_buf
        } else {
            &self.pre_start
        };
        let raw_cow = String::from_utf8_lossy(source);
        let mut slice: &str = &raw_cow;

        if let Some(pos) = slice.rfind(&self.end_needle) {
            let cut = if pos > 0 && slice.as_bytes()[pos - 1] == b'\r' {
                pos - 1
            } else {
                pos
            };
            slice = &slice[..cut];
        } else if self.body_overflowed {
            slice = trim_partial_end_marker_suffix(slice, &self.end_needle);
        }

        let mut final_out = clean_run_command_output(
            slice,
            Some(&self.start_marker),
            &self.end_marker,
            strip_ansi,
        );

        let mut truncated = self.truncated;
        if final_out.len() > self.max_bytes {
            let mut cut = self.max_bytes;
            while cut > 0 && !final_out.is_char_boundary(cut) {
                cut -= 1;
            }
            final_out.truncate(cut);
            truncated = true;
        }
        (final_out, truncated)
    }
}

pub(super) async fn open_or_reuse_host_sftp(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    sftp: Arc<SftpManager>,
    host_id: &str,
) -> Result<(String, bool), String> {
    if let Some(existing) = sftp
        .list_sessions()
        .into_iter()
        .find(|s| s.host_id.as_deref() == Some(host_id))
    {
        return Ok((existing.sftp_id, false));
    }
    let reuse_handle = sessions
        .list_sessions()
        .into_iter()
        .find(|s| {
            s.host_id.as_deref() == Some(host_id) && matches!(s.state, SessionState::Running)
        })
        .and_then(|s| sessions.get_ssh_handle(&s.session_id));
    let prompt_req = sessions.make_prompt_requester(format!("mcp-sftp-{}", new_uuid_v7()));
    let req = SshConnectRequest {
        host_id: Some(host_id.to_string()),
        ..Default::default()
    };
    sftp.open_sftp_session(store, req, reuse_handle, prompt_req)
        .await
        .map(|info| (info.sftp_id, true))
        .map_err(|e| e.to_string())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn apply_and_verify_single_host_patch(
    store: Arc<Store>,
    sessions: Arc<SessionManager>,
    sftp: Arc<SftpManager>,
    write_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    host_id: String,
    host_label: String,
    remote_path: String,
    prep: PreparedHostPatch,
    do_backup: bool,
    max_remote_backups: u8,
    verify_cmd: Option<String>,
    rollback_on_verify_fail: bool,
    verify_timeout_secs: u64,
) -> HostPatchOutcome {
    let target_path = if prep.snapshot.resolved_path.is_empty() {
        remote_path.clone()
    } else {
        prep.snapshot.resolved_path.clone()
    };

    // Checkpoint 2 (Post-approval): Verify remote file did not change while approval was pending
    if let Err(e) = sftp
        .verify_remote_snapshot_unchanged(
            &prep.sftp_id,
            &prep.snapshot,
            "CONFLICT_MODIFIED_DURING_APPROVAL",
            MAX_SAFE_INTEGRITY_BYTES,
        )
        .await
    {
        let payload = e.to_payload();
        let status = if payload.code == "CONFLICT_MODIFIED_DURING_APPROVAL" {
            "conflict_modified_during_approval"
        } else {
            "integrity_check_failed"
        };
        return HostPatchOutcome {
            host_id,
            host_label,
            sftp_id: prep.sftp_id,
            resolved_path: target_path,
            ok: false,
            status: status.into(),
            replacements: prep.replacements,
            bytes_written: 0,
            new_sha256: None,
            backup_path: None,
            verify_exit_code: None,
            verify_output: None,
            rolled_back: false,
            rollback_aborted_conflict: false,
            error: Some(format!("[{}] {}", payload.code, payload.detail)),
        };
    }

    // Checkpoints 3 & 4: Safe atomic replace (0600+EXCLUDE temp, hidden rotated backup,
    // pre-replace recheck, posix_rename, post-replace SHA-256 verify, strict McpTool policy)
    let write_opts = SftpSafeWriteOptions {
        conflict_policy: SftpConflictPolicy::Overwrite,
        allow_non_atomic_fallback: false,
        allow_ownership_change: false,
        caller: SftpWriteCaller::McpTool,
        environment_override: None,
        expected_orig_mtime: prep.snapshot.mtime,
        expected_orig_size: Some(prep.snapshot.size),
        expected_orig_sha256: prep.snapshot.sha256.clone(),
        expect_not_exists: !prep.snapshot.existed,
        local_backup_data_dir: None,
        create_remote_backup: do_backup,
        max_remote_backups: max_remote_backups.max(1),
        follow_symlink_to_real_target: true,
        verify_after_replace: true,
    };

    let write_outcome = match sftp
        .safe_write_remote_bytes(
            &prep.sftp_id,
            &target_path,
            prep.patched_str.as_bytes(),
            write_opts,
        )
        .await
    {
        Ok(out) => out,
        Err(e) => {
            let payload = e.to_payload();
            let status = match payload.code.as_str() {
                "CONFLICT_MODIFIED_BEFORE_REPLACE" => "conflict_modified_before_replace",
                "SFTP_REPLACE_OUTCOME_UNKNOWN" => "replace_outcome_unknown",
                "SFTP_POST_WRITE_VERIFY_FAILED" => "post_verify_failed",
                "SFTP_ATOMIC_REPLACE_UNSUPPORTED" | "SFTP_NON_ATOMIC_FORBIDDEN" => {
                    "atomic_replace_unsupported"
                }
                "SFTP_OWNERSHIP_PRESERVE_FAILED" => "ownership_preserve_failed",
                _ => "write_failed",
            };
            return HostPatchOutcome {
                host_id,
                host_label,
                sftp_id: prep.sftp_id,
                resolved_path: target_path,
                ok: false,
                status: status.into(),
                replacements: prep.replacements,
                bytes_written: 0,
                new_sha256: None,
                backup_path: None,
                verify_exit_code: None,
                verify_output: None,
                rolled_back: false,
                rollback_aborted_conflict: false,
                error: Some(format!("[{}] {}", payload.code, payload.detail)),
            };
        }
    };

    let resolved_after = write_outcome.resolved_path.clone();
    let bytes_written = write_outcome.bytes_written;
    let saved_backup_path = write_outcome.remote_backup_path.clone();
    let written_sha256 = write_outcome
        .new_sha256
        .clone()
        .unwrap_or_else(|| sha256_hex_bytes(prep.patched_str.as_bytes()));

    let mut verify_exit_code: Option<i32> = None;
    let mut verify_output: Option<String> = None;
    let mut verify_ok = true;
    let mut verify_err: Option<String> = None;

    if let Some(vcmd) = verify_cmd {
        let mut temp_sid: Option<String> = None;
        let active_sid = sessions
            .list_sessions()
            .into_iter()
            .find(|s| {
                s.host_id.as_deref() == Some(host_id.as_str())
                    && matches!(s.state, SessionState::Running)
            })
            .map(|s| s.session_id);

        let sid_to_use = if let Some(existing) = active_sid {
            Ok(existing)
        } else {
            let req = SshConnectRequest {
                host_id: Some(host_id.clone()),
                enable_shell_integration: true,
                cols: 100,
                rows: 30,
                ..Default::default()
            };
            match sessions.create_ssh_session(store, req) {
                Ok(info) => {
                    let sid = info.session_id.clone();
                    temp_sid = Some(sid.clone());
                    let deadline = Instant::now() + Duration::from_secs(15);
                    let mut ready = false;
                    while Instant::now() < deadline {
                        if let Ok(cur) = sessions.get_session(&sid) {
                            if cur.state == SessionState::Running {
                                tokio::time::sleep(Duration::from_millis(220)).await;
                                ready = true;
                                break;
                            }
                            if matches!(
                                cur.state,
                                SessionState::Failed
                                    | SessionState::Closed
                                    | SessionState::Exited
                            ) {
                                break;
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    if ready {
                        Ok(sid)
                    } else {
                        Err("temporary SSH verify session did not become ready".into())
                    }
                }
                Err(e) => Err(format!("failed to open SSH session for verifyCommand: {e}")),
            }
        };

        match sid_to_use {
            Ok(sid) => {
                let lock = {
                    let mut map = write_locks.lock().unwrap();
                    Arc::clone(
                        map.entry(sid.clone())
                            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
                    )
                };
                let vres = run_command_in_session_arc(
                    Arc::clone(&sessions),
                    lock,
                    sid,
                    Some(host_id.clone()),
                    host_label.clone(),
                    vcmd,
                    verify_timeout_secs,
                    16_384,
                    true,
                )
                .await;
                verify_exit_code = vres.exit_code;
                verify_output = Some(vres.output);
                verify_ok = vres.error.is_none() && !vres.timed_out && vres.exit_code == Some(0);
                if !verify_ok {
                    verify_err = vres.error.or_else(|| {
                        if vres.timed_out {
                            Some("verifyCommand timed out".into())
                        } else {
                            Some(format!(
                                "verifyCommand exited with code {:?}",
                                vres.exit_code
                            ))
                        }
                    });
                }
            }
            Err(msg) => {
                verify_ok = false;
                verify_err = Some(msg);
            }
        }

        if let Some(tsid) = temp_sid {
            let _ = sessions.close_session(&tsid);
        }
    }

    let mut rolled_back = false;
    let mut rollback_aborted_conflict = false;
    let mut final_error = verify_err;
    let status = if verify_ok {
        "patched".to_string()
    } else if rollback_on_verify_fail {
        // Checkpoint 5 (Pre-rollback): Verify current remote content is STILL our written version
        // before attempting atomic rollback (never overwrite concurrent external edits V4!)
        let expected_written_snap = RemoteFileSnapshot {
            resolved_path: resolved_after.clone(),
            existed: true,
            bytes: None,
            sha256: Some(written_sha256.clone()),
            mtime: write_outcome.new_mtime,
            size: write_outcome.new_size,
            permissions: None,
            uid: None,
            gid: None,
        };
        match sftp
            .verify_remote_snapshot_unchanged(
                &prep.sftp_id,
                &expected_written_snap,
                "ROLLBACK_ABORTED_CONFLICT",
                MAX_SAFE_INTEGRITY_BYTES,
            )
            .await
        {
            Err(e) => {
                let p = e.to_payload();
                if p.code == "ROLLBACK_ABORTED_CONFLICT" {
                    rollback_aborted_conflict = true;
                    final_error = Some(format!(
                        "{}; rollback aborted because remote file was modified externally after patch (backup preserved): {}",
                        final_error.unwrap_or_default(),
                        p.detail
                    ));
                    "rollback_aborted_conflict".to_string()
                } else {
                    final_error = Some(format!(
                        "{}; pre-rollback check failed: [{}] {}",
                        final_error.unwrap_or_default(),
                        p.code,
                        p.detail
                    ));
                    "rollback_failed".to_string()
                }
            }
            Ok(()) => {
                let rb_opts = SftpSafeWriteOptions {
                    conflict_policy: SftpConflictPolicy::Overwrite,
                    allow_non_atomic_fallback: false,
                    allow_ownership_change: false,
                    caller: SftpWriteCaller::McpTool,
                    environment_override: None,
                    expected_orig_mtime: None,
                    expected_orig_size: Some(write_outcome.new_size),
                    expected_orig_sha256: Some(written_sha256.clone()),
                    expect_not_exists: false,
                    local_backup_data_dir: None,
                    create_remote_backup: false,
                    max_remote_backups: max_remote_backups.max(1),
                    follow_symlink_to_real_target: true,
                    verify_after_replace: true,
                };
                match sftp
                    .safe_write_remote_bytes(&prep.sftp_id, &resolved_after, &prep.old_bytes, rb_opts)
                    .await
                {
                    Ok(_) => {
                        rolled_back = true;
                        "rolled_back_single_host".to_string()
                    }
                    Err(e) => {
                        let p = e.to_payload();
                        if p.code == "CONFLICT_MODIFIED_BEFORE_REPLACE" {
                            rollback_aborted_conflict = true;
                            final_error = Some(format!(
                                "{}; rollback aborted because remote file changed before rollback replace (backup preserved): {}",
                                final_error.unwrap_or_default(),
                                p.detail
                            ));
                            "rollback_aborted_conflict".to_string()
                        } else {
                            final_error = Some(format!(
                                "{}; atomic rollback failed: [{}] {}",
                                final_error.unwrap_or_default(),
                                p.code,
                                p.detail
                            ));
                            "rollback_failed".to_string()
                        }
                    }
                }
            }
        }
    } else {
        "verify_failed".to_string()
    };

    HostPatchOutcome {
        host_id,
        host_label,
        sftp_id: prep.sftp_id,
        resolved_path: resolved_after,
        ok: verify_ok,
        status,
        replacements: prep.replacements,
        bytes_written,
        new_sha256: Some(written_sha256),
        backup_path: saved_backup_path,
        verify_exit_code,
        verify_output,
        rolled_back,
        rollback_aborted_conflict,
        error: final_error,
    }
}

pub(super) fn summarize_groups_for_mcp(
    groups: &[crate::store::entities::GroupRecord],
    hosts: &[crate::store::entities::HostRecord],
) -> Vec<serde_json::Value> {
    let gmap = build_group_path_map(groups);
    let mut direct_counts: HashMap<&str, usize> = HashMap::new();
    for h in hosts {
        if let Some(gid) = h.group_id.as_deref() {
            *direct_counts.entry(gid).or_insert(0) += 1;
        }
    }
    let mut items: Vec<(String, serde_json::Value)> = groups
        .iter()
        .map(|g| {
            let path = gmap
                .get(&g.id)
                .map(|(_, p)| p.clone())
                .unwrap_or_else(|| g.label.clone());
            let direct = direct_counts.get(g.id.as_str()).copied().unwrap_or(0);
            let total = hosts
                .iter()
                .filter(|h| host_matches_group(h, &path, &gmap))
                .count();
            (
                path.to_ascii_lowercase(),
                serde_json::json!({
                    "id": g.id,
                    "name": g.label,
                    "path": path,
                    "parentId": g.parent_group_id,
                    "environment": g.effective_environment,
                    "protectionMode": g.effective_protection_mode,
                    "directHostCount": direct,
                    "totalHostCount": total,
                }),
            )
        })
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items.into_iter().map(|(_, v)| v).collect()
}

pub(super) fn summarize_pf_rules_for_mcp(
    rules: Vec<crate::store::entities::PortForwardRuleRecord>,
    states: &[crate::pf::PortForwardState],
) -> Vec<serde_json::Value> {
    let st_map: HashMap<&str, &crate::pf::PortForwardState> =
        states.iter().map(|s| (s.rule_id.as_str(), s)).collect();
    rules
        .into_iter()
        .map(|r| {
            let st = st_map.get(r.id.as_str());
            serde_json::json!({
                "id": r.id,
                "hostId": r.host_id,
                "ruleType": r.rule_type,
                "bindAddress": r.bind_address,
                "localPort": r.local_port,
                "targetHost": r.target_host,
                "targetPort": r.target_port,
                "autoStart": r.auto_start,
                "status": st.map(|s| serde_json::to_value(&s.status).unwrap_or_default()).unwrap_or_else(|| serde_json::json!("stopped")),
                "activeConnections": st.map(|s| s.active_connections).unwrap_or(0),
                "lastError": st.and_then(|s| s.error.clone()),
            })
        })
        .collect()
}

pub(crate) fn resolve_host_for_mcp(
    store: &Store,
    host_id: Option<&str>,
    label: Option<&str>,
    group: Option<&str>,
    gmap: &HashMap<String, (String, String)>,
) -> Result<crate::store::entities::HostRecord, (&'static str, String)> {
    let hosts = store
        .list_hosts()
        .map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
    if let Some(id) = host_id.map(str::trim).filter(|s| !s.is_empty()) {
        return hosts
            .into_iter()
            .find(|h| h.id == id)
            .ok_or(("NOT_FOUND", format!("saved host not found for hostId '{id}'")));
    }
    let Some(lbl) = label.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(("INVALID_ARGUMENT", "provide hostId or label".into()));
    };
    let group_trim = group.map(str::trim).filter(|s| !s.is_empty());
    let matches: Vec<crate::store::entities::HostRecord> = hosts
        .into_iter()
        .filter(|h| {
            h.label.eq_ignore_ascii_case(lbl)
                && group_trim.is_none_or(|gf| host_matches_group(h, gf, gmap))
        })
        .collect();
    match matches.len() {
        0 => Err((
            "NOT_FOUND",
            match group_trim {
                Some(g) => format!("saved host '{lbl}' not found in group '{g}'"),
                None => format!("saved host '{lbl}' not found"),
            },
        )),
        1 => Ok(matches.into_iter().next().unwrap()),
        _ => {
            let candidates: Vec<String> = matches
                .iter()
                .map(|h| {
                    let gp = h
                        .group_id
                        .as_deref()
                        .and_then(|gid| gmap.get(gid))
                        .map(|(_, p)| p.as_str())
                        .unwrap_or("ungrouped");
                    format!("{gp}/{} (id={})", h.label, h.id)
                })
                .collect();
            Err((
                "AMBIGUOUS_HOST",
                format!(
                    "multiple hosts match label '{lbl}'; specify 'group' or 'hostId': {}",
                    candidates.join(", ")
                ),
            ))
        }
    }
}

/// Strictly sanitized Host summary for MCP responses — NEVER exposes passwords, keys, or tokens!
pub(super) fn sanitize_host_for_mcp(
    h: crate::store::entities::HostRecord,
    gmap: &HashMap<String, (String, String)>,
) -> serde_json::Value {
    let (group_name, group_path) = h
        .group_id
        .as_deref()
        .and_then(|gid| gmap.get(gid))
        .map(|(n, p)| (Some(n.clone()), Some(p.clone())))
        .unwrap_or((None, None));
    serde_json::json!({
        "id": h.id,
        "label": h.label,
        "address": h.address,
        "port": h.port,
        "groupId": h.group_id,
        "groupName": group_name,
        "groupPath": group_path,
        "environment": h.effective_environment,
        "protectionMode": h.effective_protection_mode,
        "osName": h.os_name,
        "username": h.ssh_config.username,
        "hasJumpChain": h.ssh_config.host_chain_id.is_some(),
        "hasProxy": h.ssh_config.proxy.is_some(),
        "tags": h.tags,
        "lastUsedAt": h.last_used_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_marker_collector_preserves_head_and_detects_exit_code_on_huge_output() {
        let start = "__FS_0123456789abcdef__";
        let end = "__FE_0123456789abcdef__";
        let mut collector = BoundedMarkerCollector::new(start.into(), end.into(), 128);

        let mut stream = String::new();
        stream.push_str(
            "[ops@prod-01 ~]$  printf '\\n__FS_%s__\\n' '0123456789abcdef'; seq 1 5000; printf '\\n__FE_%s__:%d\\n' '0123456789abcdef' $?\r\n",
        );
        stream.push_str(&format!("\r\n{start}\r\n"));
        for i in 0..8000 {
            stream.push_str(&format!("LINE_{i:05}_PAYLOAD_DATA\r\n"));
        }
        stream.push_str(&format!("\r\n{end}:0\r\n"));

        let mut detected = None;
        for chunk in stream.as_bytes().chunks(512) {
            if let Some(code) = collector.push_chunk(chunk, false) {
                detected = Some(code);
                break;
            }
        }
        assert_eq!(detected, Some(0));

        let (out, truncated) = collector.finish(true);
        assert!(truncated, "huge output must be marked truncated");
        assert!(out.len() <= 128, "output exceeded max_bytes: {}", out.len());
        assert!(
            out.starts_with("LINE_00000_PAYLOAD_DATA\nLINE_00001_PAYLOAD_DATA"),
            "head prefix must be preserved, got: {out:?}"
        );
        assert!(!out.contains(start));
        assert!(!out.contains(end));
    }

    #[test]
    fn bounded_marker_collector_handles_split_markers_and_ring_gap() {
        let start = "__FS_fedcba9876543210__";
        let end = "__FE_fedcba9876543210__";
        let mut collector = BoundedMarkerCollector::new(start.into(), end.into(), 1024);

        let stream = format!(
            "[ops@web ~]$  printf '\\n__FS_%s__\\n' 'fedcba9876543210'; echo ok; printf '\\n__FE_%s__:%d\\n' 'fedcba9876543210' $?\r\n\
             \r\n{start}\r\n\x1b[32mhello world\x1b[0m\r\n\r\n{end}:7\r\n"
        );
        let mut detected = None;
        for chunk in stream.as_bytes().chunks(3) {
            if let Some(code) = collector.push_chunk(chunk, false) {
                detected = Some(code);
                break;
            }
        }
        assert_eq!(detected, Some(7));
        let (out, truncated) = collector.finish(true);
        assert!(!truncated);
        assert_eq!(out, "hello world");

        // Ring gap drops `start_marker`, leaving only tail output + `end_marker`:
        // must still finish cleanly with exit code and `truncated = true`.
        let mut gap_collector = BoundedMarkerCollector::new(start.into(), end.into(), 1024);
        let post_gap = format!("tail-line-1\r\ntail-line-2\r\n\r\n{end}:0\r\n");
        let code = gap_collector.push_chunk(post_gap.as_bytes(), true);
        assert_eq!(code, Some(0));
        let (gap_out, gap_trunc) = gap_collector.finish(true);
        assert!(gap_trunc);
        assert!(gap_out.contains("tail-line-2"));
        assert!(!gap_out.contains(end));
    }

    #[test]
    fn bounded_marker_collector_trims_partial_end_marker_at_overflow_boundary() {
        let start = "__FS_1122334455667788__";
        let end = "__FE_1122334455667788__";
        let max_bytes = 64;
        let mut collector = BoundedMarkerCollector::new(start.into(), end.into(), max_bytes);

        // Craft ANSI-heavy body so raw bytes overflow `body_cap` right inside `\r\n__FE_1122`
        let mut payload = format!("{start}\r\n");
        // Fill almost to body_cap (64 + 4096 = 4160) with ANSI SGR sequences + short visible text
        let ansi_pad = "\x1b[0m".repeat(1020); // 4080 bytes of pure ANSI
        payload.push_str(&ansi_pad);
        payload.push_str("visible-head");
        // Pad remaining bytes so `\r\n__FE_1122` straddles the 4160-byte cutoff
        while payload.len() < max_bytes + BODY_CAPTURE_SLACK_BYTES - 8 {
            payload.push('x');
        }
        payload.push_str(&format!("\r\n{end}:0\r\n"));

        let code = collector.push_chunk(payload.as_bytes(), false);
        assert_eq!(code, Some(0));
        let (out, truncated) = collector.finish(true);
        assert!(truncated);
        assert!(out.starts_with("visible-head"));
        assert!(!out.contains("__FE_"), "partial end marker leaked: {out:?}");
    }
}

