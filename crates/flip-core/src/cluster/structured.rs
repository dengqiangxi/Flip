//! Structured multi-host output parsing, built-in machine-readable presets, and formula-safe CSV
//! export (v0.4.0 M4).
//!
//! # Key Invariants
//! 1. **Decoupled from completeness**: `parseStatus` (`Parsed` / `FallbackRaw` / `SkippedIncomplete`)
//!    NEVER modifies `allComplete` or host execution success.
//! 2. **Truncated / failed hosts are never merged into structured tables**: they are marked
//!    `SkippedIncomplete` and listed in `skippedIncompleteHosts` so partial tables never mislead ops.
//! 3. **Machine-readable first**: JSON/NDJSON outputs from presets (`docker ps --format '{{json .}}'`,
//!    `kubectl get ... -o json`, `systemctl ... --output=json`) are preferred over fragile column
//!    heuristics; conservative text parsers fall back cleanly to `FallbackRaw` on ambiguity.
//! 4. **Post-redaction & CSV injection safety**: All cells derive from already-redacted stdout (and
//!    pass through `crate::redact::redact_text` defensively); CSV export sanitizes every cell via
//!    `crate::cluster::sanitize_csv_cell`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cluster::command::{ClusterLensKind, detect_display_lens};
use crate::cluster::custom_lens::{
    CustomLensRule, find_matching_custom_rule, parse_single_host_with_custom_rule,
};
use crate::cluster::{
    ClusterHostResult, ClusterHostStatus, ClusterParseStatus, ClusterTaskReport, sanitize_csv_cell,
};
use crate::redact::redact_text;
use crate::store::entities::HostEnvironment;

const MAX_ROWS_PER_HOST: usize = 300;
const MAX_JSON_COLUMNS: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuredRowSeverity {
    Normal,
    Warn,
    Danger,
    Muted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StructuredColumn {
    pub key: String,
    pub label: String,
    pub align: String,
    pub numeric: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StructuredRow {
    pub host_label: String,
    pub target_key: String,
    pub environment: HostEnvironment,
    pub severity: StructuredRowSeverity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anomaly_reason: Option<String>,
    pub cells: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StructuredTable {
    pub lens: ClusterLensKind,
    pub title: String,
    pub columns: Vec<StructuredColumn>,
    pub rows: Vec<StructuredRow>,
    pub parsed_host_count: usize,
    pub fallback_host_count: usize,
    pub skipped_incomplete_hosts: Vec<String>,
    pub anomaly_row_count: usize,
}

impl StructuredTable {
    pub fn estimated_bytes(&self) -> usize {
        let row_bytes: usize = self
            .rows
            .iter()
            .map(|r| {
                r.host_label.len()
                    + r.target_key.len()
                    + r.anomaly_reason.as_ref().map_or(0, String::len)
                    + r.cells.iter().map(String::len).sum::<usize>()
                    + 64
            })
            .sum();
        self.title.len() + row_bytes + self.columns.len() * 48 + 256
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuiltInClusterPreset {
    pub id: String,
    pub label: String,
    pub command: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lens: Option<ClusterLensKind>,
}

/// Built-in cluster inspection presets prioritizing machine-readable formats (`ExecOnly` friendly).
pub fn builtin_cluster_presets() -> Vec<BuiltInClusterPreset> {
    vec![
        BuiltInClusterPreset {
            id: "disk_usage".into(),
            label: "Disk Usage".into(),
            command: "df -Pk".into(),
            description: "POSIX disk usage across mounted filesystems (pseudo-fs filtered)".into(),
            lens: Some(ClusterLensKind::DiskUsage),
        },
        BuiltInClusterPreset {
            id: "docker_ps".into(),
            label: "Docker Containers".into(),
            command: "docker ps -a --format '{{json .}}'".into(),
            description: "Machine-readable Docker container list with health/exit anomaly flags"
                .into(),
            lens: Some(ClusterLensKind::DockerPs),
        },
        BuiltInClusterPreset {
            id: "kubectl_pods".into(),
            label: "K8s Pods".into(),
            command: "kubectl get pods -A -o json".into(),
            description: "Machine-readable Kubernetes pod status, readiness, and restart counts"
                .into(),
            lens: Some(ClusterLensKind::KubectlPods),
        },
        BuiltInClusterPreset {
            id: "systemd_services".into(),
            label: "Systemd Services".into(),
            command: "systemctl list-units --type=service --all --no-pager --output=json".into(),
            description: "Machine-readable systemd service states highlighting failed units".into(),
            lens: Some(ClusterLensKind::SystemctlServices),
        },
        BuiltInClusterPreset {
            id: "listening_ports".into(),
            label: "Listening Ports".into(),
            command: "ss -tlnp".into(),
            description: "Listening TCP sockets and owning processes".into(),
            lens: Some(ClusterLensKind::ListeningPorts),
        },
        BuiltInClusterPreset {
            id: "memory_usage".into(),
            label: "Memory Usage".into(),
            command: "free -m".into(),
            description: "Memory and swap usage in MiB".into(),
            lens: Some(ClusterLensKind::MemoryUsage),
        },
        BuiltInClusterPreset {
            id: "process_list".into(),
            label: "Process List".into(),
            command: "ps aux".into(),
            description: "Running processes with CPU/MEM and zombie/high-CPU flags".into(),
            lens: Some(ClusterLensKind::ProcessList),
        },
        BuiltInClusterPreset {
            id: "journalctl_errors".into(),
            label: "Journalctl Errors".into(),
            command: "journalctl -p err -n 50 --no-pager -o json".into(),
            description: "Recent systemd journal errors in machine-readable JSON format".into(),
            lens: Some(ClusterLensKind::JournalctlLogs),
        },
        BuiltInClusterPreset {
            id: "open_files".into(),
            label: "Open Sockets (lsof)".into(),
            command: "lsof -i -P -n".into(),
            description: "Open network files and sockets highlighting CLOSE_WAIT / SYN_RECV".into(),
            lens: Some(ClusterLensKind::OpenFiles),
        },
        BuiltInClusterPreset {
            id: "helm_releases".into(),
            label: "Helm Releases".into(),
            command: "helm list -A -o json".into(),
            description: "Machine-readable Helm release list highlighting failed/pending charts"
                .into(),
            lens: Some(ClusterLensKind::HelmReleases),
        },
        BuiltInClusterPreset {
            id: "uptime".into(),
            label: "Uptime & Load".into(),
            command: "uptime".into(),
            description: "Quick uptime and load average text check".into(),
            lens: None,
        },
    ]
}

fn col(key: &str, label: &str, numeric: bool) -> StructuredColumn {
    StructuredColumn {
        key: key.into(),
        label: label.into(),
        align: if numeric { "right" } else { "left" }.into(),
        numeric,
    }
}

fn safe_cell(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    redact_text(trimmed, &[]).redacted_text
}

fn is_pseudo_df_fs(fs: &str, mount: &str) -> bool {
    matches!(
        fs,
        "tmpfs"
            | "devtmpfs"
            | "udev"
            | "overlay"
            | "squashfs"
            | "proc"
            | "sysfs"
            | "cgroup"
            | "cgroup2"
            | "devpts"
            | "mqueue"
            | "hugetlbfs"
            | "debugfs"
            | "tracefs"
            | "securityfs"
            | "pstore"
            | "efivarfs"
            | "fusectl"
            | "nsfs"
            | "autofs"
            | "rpc_pipefs"
            | "devfs"
            | "map"
    ) || mount.starts_with("/proc")
        || mount.starts_with("/sys")
        || mount.starts_with("/dev")
        || mount.starts_with("/run")
        || mount.starts_with("/snap/")
        || mount.contains("/overlay2/")
}

fn format_kib_human(kib: u64) -> String {
    const MIB: f64 = 1024.0;
    const GIB: f64 = 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let f = kib as f64;
    if f >= TIB {
        format!("{:.1} TiB", f / TIB)
    } else if f >= GIB {
        format!("{:.1} GiB", f / GIB)
    } else if f >= MIB {
        format!("{:.1} MiB", f / MIB)
    } else {
        format!("{kib} KiB")
    }
}

type ParsedHostResult = Option<(
    Vec<StructuredColumn>,
    Vec<(StructuredRowSeverity, Option<String>, Vec<String>)>,
)>;

fn parse_df_output(stdout: &str) -> ParsedHostResult {
    let raw_lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if raw_lines.len() < 2 {
        return None;
    }
    let header_idx = raw_lines
        .iter()
        .position(|l| l.starts_with("Filesystem") && l.contains("Mounted"))?;
    let header = raw_lines[header_idx];
    let has_type_col = header.contains("Type");
    let has_inode_cols = header.contains("iused") || header.contains("%iused");
    let is_kib_blocks = header.contains("1024-blocks") || header.contains("1K-blocks");

    // Rejoin POSIX wrapped lines where a long filesystem name sits alone on a line.
    let mut joined: Vec<String> = Vec::new();
    let mut i = header_idx + 1;
    while i < raw_lines.len() {
        let line = raw_lines[i];
        let parts_cnt = line.split_whitespace().count();
        if parts_cnt == 1 && i + 1 < raw_lines.len() {
            joined.push(format!("{} {}", line, raw_lines[i + 1]));
            i += 2;
        } else {
            joined.push(line.to_string());
            i += 1;
        }
    }

    let columns = vec![
        col("mount", "Mount", false),
        col("filesystem", "Filesystem", false),
        col("used", "Used", true),
        col("size", "Total", true),
        col("avail", "Avail", true),
        col("usePct", "Use %", true),
    ];

    let mut rows = Vec::new();
    for line in &joined {
        if rows.len() >= MAX_ROWS_PER_HOST {
            break;
        }
        // Locate the `%` capacity token so mount points with spaces are preserved cleanly.
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let min_cols = if has_type_col { 7 } else { 6 };
        if tokens.len() < min_cols {
            continue;
        }
        let pct_idx = tokens
            .iter()
            .position(|t| t.ends_with('%') && t[..t.len().saturating_sub(1)].parse::<u8>().is_ok());
        let Some(pidx) = pct_idx else {
            continue;
        };
        if pidx < 4 || pidx + 1 >= tokens.len() {
            continue;
        }

        let fs = tokens[0];
        let fs_type = if has_type_col { tokens[1] } else { fs };
        // macOS `df -h` includes `iused ifree %iused` between `Capacity` (%) and `Mounted on`.
        let mount_start = if has_inode_cols {
            let inode_pct_idx = tokens
                .iter()
                .enumerate()
                .skip(pidx + 1)
                .find(|(_, t)| {
                    t.ends_with('%') && t[..t.len().saturating_sub(1)].parse::<u8>().is_ok()
                })
                .map(|(idx, _)| idx);
            match inode_pct_idx {
                Some(ip) if ip == pidx + 3 && ip + 1 < tokens.len() => ip + 1,
                _ => pidx + 1,
            }
        } else {
            pidx + 1
        };
        let mount = tokens[mount_start..].join(" ");
        if is_pseudo_df_fs(fs, &mount) || is_pseudo_df_fs(fs_type, &mount) {
            continue;
        }

        let total_tok = tokens[pidx - 3];
        let used_tok = tokens[pidx - 2];
        let avail_tok = tokens[pidx - 1];
        let pct_val = tokens[pidx]
            .trim_end_matches('%')
            .parse::<u8>()
            .unwrap_or(0);

        let fmt_sz = |tok: &str| {
            if is_kib_blocks {
                tok.parse::<u64>()
                    .map(format_kib_human)
                    .unwrap_or_else(|_| tok.to_string())
            } else {
                tok.to_string()
            }
        };

        let (sev, reason) = if pct_val >= 90 {
            (
                StructuredRowSeverity::Danger,
                Some(format!("Disk {mount} at {pct_val}% (>= 90%)")),
            )
        } else if pct_val >= 80 {
            (
                StructuredRowSeverity::Warn,
                Some(format!("Disk {mount} at {pct_val}% (>= 80%)")),
            )
        } else {
            (StructuredRowSeverity::Normal, None)
        };

        rows.push((
            sev,
            reason,
            vec![
                safe_cell(&mount),
                safe_cell(fs),
                safe_cell(&fmt_sz(used_tok)),
                safe_cell(&fmt_sz(total_tok)),
                safe_cell(&fmt_sz(avail_tok)),
                format!("{pct_val}%"),
            ],
        ));
    }

    if rows.is_empty() && joined.is_empty() {
        return None;
    }
    Some((columns, rows))
}

fn docker_severity(state: &str, status: &str) -> (StructuredRowSeverity, Option<String>) {
    let st_l = state.to_ascii_lowercase();
    let status_l = status.to_ascii_lowercase();
    if status_l.contains("unhealthy")
        || st_l == "exited"
        || st_l == "dead"
        || st_l == "restarting"
        || status_l.starts_with("exited")
        || status_l.starts_with("restarting")
        || status_l.contains("oom")
    {
        (
            StructuredRowSeverity::Danger,
            Some(format!(
                "Container status: {}",
                if status.is_empty() { state } else { status }
            )),
        )
    } else if st_l == "paused" || st_l == "created" || status_l.contains("starting") {
        (
            StructuredRowSeverity::Warn,
            Some(format!(
                "Container state: {}",
                if status.is_empty() { state } else { status }
            )),
        )
    } else {
        (StructuredRowSeverity::Normal, None)
    }
}

fn split_columnar_headers(header_line: &str) -> Vec<(String, usize, usize)> {
    // Split header by runs of >= 2 spaces to determine fixed column byte offsets.
    let bytes = header_line.as_bytes();
    let mut cols: Vec<(String, usize)> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        let mut end = i;
        while i < bytes.len() {
            if bytes[i] == b' ' {
                let mut sp = i;
                while sp < bytes.len() && bytes[sp] == b' ' {
                    sp += 1;
                }
                if sp - i >= 2 || sp >= bytes.len() {
                    end = i;
                    i = sp;
                    break;
                }
                i = sp;
            } else {
                i += 1;
                end = i;
            }
        }
        let title = header_line[start..end].trim().to_string();
        if !title.is_empty() {
            cols.push((title, start));
        }
    }
    let mut spans = Vec::with_capacity(cols.len());
    for idx in 0..cols.len() {
        let next_start = cols.get(idx + 1).map(|c| c.1).unwrap_or(usize::MAX);
        spans.push((cols[idx].0.clone(), cols[idx].1, next_start));
    }
    spans
}

fn slice_column(line: &str, start: usize, end: usize) -> &str {
    if start >= line.len() {
        return "";
    }
    // Snap safely to char boundaries
    let mut s = start;
    while s < line.len() && !line.is_char_boundary(s) {
        s += 1;
    }
    let mut e = end.min(line.len());
    while e > s && !line.is_char_boundary(e) {
        e -= 1;
    }
    line[s..e].trim()
}

fn parse_docker_ps_output(stdout: &str) -> ParsedHostResult {
    let columns = vec![
        col("name", "Name", false),
        col("image", "Image", false),
        col("state", "State", false),
        col("status", "Status", false),
        col("ports", "Ports", false),
        col("id", "ID", false),
    ];

    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    if lines.is_empty() {
        // Valid empty `docker ps --format '{{json .}}'` with 0 containers
        return Some((columns, Vec::new()));
    }

    // Priority 1: Machine-readable NDJSON (`docker ps --format '{{json .}}'`) or JSON array
    if lines[0].starts_with('{') || lines[0].starts_with('[') {
        let mut objects: Vec<Value> = Vec::new();
        if lines[0].starts_with('[') {
            let arr: Value = serde_json::from_str(stdout.trim()).ok()?;
            let list = arr.as_array()?;
            objects.extend(list.iter().cloned());
        } else {
            for line in &lines {
                let obj: Value = serde_json::from_str(line).ok()?;
                if !obj.is_object() {
                    return None;
                }
                objects.push(obj);
            }
        }
        let mut rows = Vec::new();
        for obj in objects.into_iter().take(MAX_ROWS_PER_HOST) {
            let get_str = |k: &str| {
                obj.get(k)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            let id = get_str("ID");
            let name = get_str("Names");
            let image = get_str("Image");
            let status = get_str("Status");
            let state = get_str("State");
            let ports = get_str("Ports");
            if id.is_empty() && name.is_empty() && image.is_empty() {
                return None;
            }
            let (sev, reason) = docker_severity(&state, &status);
            let short_id: String = id.chars().take(12).collect();
            rows.push((
                sev,
                reason,
                vec![
                    safe_cell(&name),
                    safe_cell(&image),
                    safe_cell(&state),
                    safe_cell(&status),
                    safe_cell(&ports),
                    safe_cell(&short_id),
                ],
            ));
        }
        return Some((columns, rows));
    }

    // Priority 2: Standard columnar `docker ps` header
    let header_raw = stdout.lines().find(|l| !l.trim().is_empty())?;
    if !header_raw.contains("CONTAINER ID") || !header_raw.contains("STATUS") {
        return None;
    }
    let spans = split_columnar_headers(header_raw);
    let idx_of = |name: &str| spans.iter().position(|(t, _, _)| t == name);
    let id_i = idx_of("CONTAINER ID")?;
    let img_i = idx_of("IMAGE")?;
    let status_i = idx_of("STATUS")?;
    let names_i = idx_of("NAMES");
    let ports_i = idx_of("PORTS");

    let mut rows = Vec::new();
    for line in stdout.lines().skip_while(|l| l.trim().is_empty()).skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        if rows.len() >= MAX_ROWS_PER_HOST {
            break;
        }
        let pick = |idx: usize| {
            let (_, s, e) = &spans[idx];
            slice_column(line, *s, *e)
        };
        let id = pick(id_i);
        let img = pick(img_i);
        let status = pick(status_i);
        let name = names_i.map(pick).unwrap_or("");
        let ports = ports_i.map(pick).unwrap_or("");
        let state = if status.to_ascii_lowercase().starts_with("up") {
            "running"
        } else if status.to_ascii_lowercase().starts_with("exited") {
            "exited"
        } else {
            ""
        };
        let (sev, reason) = docker_severity(state, status);
        rows.push((
            sev,
            reason,
            vec![
                safe_cell(name),
                safe_cell(img),
                safe_cell(state),
                safe_cell(status),
                safe_cell(ports),
                safe_cell(id),
            ],
        ));
    }

    Some((columns, rows))
}

fn parse_kubectl_pod_object(
    pod: &Value,
) -> Option<(StructuredRowSeverity, Option<String>, Vec<String>)> {
    let meta = pod.get("metadata")?;
    let name = meta.get("name")?.as_str()?;
    let ns = meta
        .get("namespace")
        .and_then(|v| v.as_str())
        .unwrap_or("default");
    let status = pod.get("status").unwrap_or(&Value::Null);
    let phase = status
        .get("phase")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown");
    let node = pod
        .get("spec")
        .and_then(|s| s.get("nodeName"))
        .and_then(|v| v.as_str())
        .unwrap_or("-");

    let c_statuses = status
        .get("containerStatuses")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let total_c = c_statuses.len();
    let ready_c = c_statuses
        .iter()
        .filter(|c| c.get("ready").and_then(|r| r.as_bool()).unwrap_or(false))
        .count();
    let restarts: u64 = c_statuses
        .iter()
        .filter_map(|c| c.get("restartCount").and_then(|r| r.as_u64()))
        .sum();

    let mut waiting_reason: Option<String> = None;
    for cs in c_statuses {
        if let Some(r) = cs
            .get("state")
            .and_then(|s| s.get("waiting"))
            .and_then(|w| w.get("reason"))
            .and_then(|r| r.as_str())
        {
            waiting_reason = Some(r.to_string());
            break;
        }
        if let Some(r) = cs
            .get("state")
            .and_then(|s| s.get("terminated"))
            .and_then(|t| t.get("reason"))
            .and_then(|r| r.as_str())
            && r != "Completed"
        {
            waiting_reason = Some(r.to_string());
            break;
        }
    }

    let effective_status = waiting_reason.as_deref().unwrap_or(phase);
    let ready_str = format!("{ready_c}/{total_c}");

    let (sev, reason) = if waiting_reason.is_some() || matches!(phase, "Failed" | "Unknown") {
        (
            StructuredRowSeverity::Danger,
            Some(format!("Pod {ns}/{name} in {effective_status}")),
        )
    } else if phase == "Pending" || (phase == "Running" && total_c > 0 && ready_c < total_c) {
        (
            StructuredRowSeverity::Warn,
            Some(format!(
                "Pod {ns}/{name} {effective_status} ({ready_str} ready)"
            )),
        )
    } else if restarts >= 5 {
        (
            StructuredRowSeverity::Warn,
            Some(format!("Pod {ns}/{name} restarted {restarts} times")),
        )
    } else {
        (StructuredRowSeverity::Normal, None)
    };

    Some((
        sev,
        reason,
        vec![
            safe_cell(ns),
            safe_cell(name),
            ready_str,
            safe_cell(effective_status),
            restarts.to_string(),
            safe_cell(node),
        ],
    ))
}

fn parse_kubectl_output(stdout: &str, expect_pods: bool) -> ParsedHostResult {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Priority 1: Machine-readable JSON (`kubectl get ... -o json`)
    if trimmed.starts_with('{') {
        let root: Value = serde_json::from_str(trimmed).ok()?;
        let kind = root.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let items: Vec<&Value> = if let Some(arr) = root.get("items").and_then(|v| v.as_array()) {
            arr.iter().collect()
        } else if !kind.is_empty() {
            vec![&root]
        } else {
            return None;
        };

        let is_pod_list = expect_pods
            || kind == "Pod"
            || kind == "PodList"
            || items
                .first()
                .and_then(|i| i.get("kind"))
                .and_then(|k| k.as_str())
                == Some("Pod");

        if is_pod_list {
            let columns = vec![
                col("namespace", "Namespace", false),
                col("name", "Pod", false),
                col("ready", "Ready", true),
                col("status", "Status", false),
                col("restarts", "Restarts", true),
                col("node", "Node", false),
            ];
            let mut rows = Vec::new();
            for item in items.into_iter().take(MAX_ROWS_PER_HOST) {
                if let Some(row) = parse_kubectl_pod_object(item) {
                    rows.push(row);
                }
            }
            return Some((columns, rows));
        }

        // Generic Kubernetes JSON resource list (Nodes / Services / Deployments)
        let columns = vec![
            col("kind", "Kind", false),
            col("namespace", "Namespace", false),
            col("name", "Name", false),
            col("created", "Created", false),
        ];
        let mut rows = Vec::new();
        for item in items.into_iter().take(MAX_ROWS_PER_HOST) {
            let k = item.get("kind").and_then(|v| v.as_str()).unwrap_or(kind);
            let meta = item.get("metadata").unwrap_or(&Value::Null);
            let name = meta.get("name").and_then(|v| v.as_str()).unwrap_or("-");
            let ns = meta
                .get("namespace")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            let created = meta
                .get("creationTimestamp")
                .and_then(|v| v.as_str())
                .unwrap_or("-");
            rows.push((
                StructuredRowSeverity::Normal,
                None,
                vec![
                    safe_cell(k),
                    safe_cell(ns),
                    safe_cell(name),
                    safe_cell(created),
                ],
            ));
        }
        return Some((columns, rows));
    }

    // Priority 2: Standard columnar `kubectl get` table
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return None;
    }
    if lines[0].starts_with("No resources found") {
        let columns = vec![
            col("namespace", "Namespace", false),
            col("name", "Name", false),
            col("status", "Status", false),
        ];
        return Some((columns, Vec::new()));
    }
    let spans = split_columnar_headers(lines[0]);
    if !spans.iter().any(|(t, _, _)| t == "NAME") || spans.len() < 2 {
        return None;
    }
    let columns: Vec<StructuredColumn> = spans
        .iter()
        .map(|(title, _, _)| {
            let numeric = matches!(title.as_str(), "READY" | "RESTARTS" | "AGE");
            col(&title.to_ascii_lowercase(), title, numeric)
        })
        .collect();
    let status_idx = spans.iter().position(|(t, _, _)| t == "STATUS");
    let ready_idx = spans.iter().position(|(t, _, _)| t == "READY");
    let name_idx = spans.iter().position(|(t, _, _)| t == "NAME").unwrap_or(0);

    let mut rows = Vec::new();
    for line in lines.iter().skip(1).take(MAX_ROWS_PER_HOST) {
        let cells: Vec<String> = spans
            .iter()
            .map(|(_, s, e)| safe_cell(slice_column(line, *s, *e)))
            .collect();
        let st = status_idx
            .and_then(|i| cells.get(i))
            .map(String::as_str)
            .unwrap_or("");
        let rdy = ready_idx
            .and_then(|i| cells.get(i))
            .map(String::as_str)
            .unwrap_or("");
        let nm = cells.get(name_idx).map(String::as_str).unwrap_or("");

        let (sev, reason) = if !st.is_empty()
            && !matches!(
                st,
                "Running" | "Completed" | "Succeeded" | "Ready" | "Active" | "Bound"
            ) {
            let level = if st.contains("CrashLoop")
                || st.contains("Error")
                || st.contains("Failed")
                || st.contains("OOM")
                || st.contains("ImagePull")
                || st.contains("NotReady")
            {
                StructuredRowSeverity::Danger
            } else {
                StructuredRowSeverity::Warn
            };
            (level, Some(format!("{nm}: {st}")))
        } else if let Some((a, b)) = rdy.split_once('/')
            && a != b
            && st == "Running"
        {
            (
                StructuredRowSeverity::Warn,
                Some(format!("{nm}: Ready {rdy}")),
            )
        } else {
            (StructuredRowSeverity::Normal, None)
        };
        rows.push((sev, reason, cells));
    }

    Some((columns, rows))
}

fn systemctl_severity(active: &str, sub: &str) -> (StructuredRowSeverity, Option<String>) {
    let a = active.to_ascii_lowercase();
    let s = sub.to_ascii_lowercase();
    if a == "failed" || s == "failed" {
        (
            StructuredRowSeverity::Danger,
            Some(format!("Service {a}/{s}")),
        )
    } else if matches!(a.as_str(), "activating" | "deactivating" | "reloading") {
        (
            StructuredRowSeverity::Warn,
            Some(format!("Service {a}/{s}")),
        )
    } else if a == "inactive" {
        (StructuredRowSeverity::Muted, None)
    } else {
        (StructuredRowSeverity::Normal, None)
    }
}

fn parse_systemctl_output(stdout: &str) -> ParsedHostResult {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }
    let columns = vec![
        col("unit", "Unit", false),
        col("load", "Load", false),
        col("active", "Active", false),
        col("sub", "Sub", false),
        col("description", "Description", false),
    ];

    // Priority 1: Machine-readable JSON (`systemctl list-units --output=json`)
    if trimmed.starts_with('[') {
        let arr: Value = serde_json::from_str(trimmed).ok()?;
        let items = arr.as_array()?;
        let mut rows = Vec::new();
        for item in items.iter().take(MAX_ROWS_PER_HOST) {
            let unit = item.get("unit").and_then(|v| v.as_str())?;
            let load = item.get("load").and_then(|v| v.as_str()).unwrap_or("");
            let active = item.get("active").and_then(|v| v.as_str()).unwrap_or("");
            let sub = item.get("sub").and_then(|v| v.as_str()).unwrap_or("");
            let desc = item
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let (sev, reason) = systemctl_severity(active, sub);
            rows.push((
                sev,
                reason.map(|r| format!("{unit}: {r}")),
                vec![
                    safe_cell(unit),
                    safe_cell(load),
                    safe_cell(active),
                    safe_cell(sub),
                    safe_cell(desc),
                ],
            ));
        }
        return Some((columns, rows));
    }

    // Priority 2: Standard `systemctl list-units` text table
    let mut lines = stdout.lines();
    let header = lines.find(|l| l.contains("UNIT") && l.contains("ACTIVE") && l.contains("SUB"))?;
    let _ = header;
    let mut rows = Vec::new();
    for line in lines {
        let t = line.trim();
        if t.is_empty() || t.starts_with("LOAD") || t.starts_with("Legend:") {
            break;
        }
        if rows.len() >= MAX_ROWS_PER_HOST {
            break;
        }
        // Strip leading failure bullet (`●`, `×`, `*`)
        let clean = t.trim_start_matches(['●', '×', '*', ' ']).trim_start();
        let parts: Vec<&str> = clean.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let unit = parts[0];
        let load = parts[1];
        let active = parts[2];
        let sub = parts[3];
        let desc = if parts.len() > 4 {
            parts[4..].join(" ")
        } else {
            String::new()
        };
        let (sev, reason) = systemctl_severity(active, sub);
        rows.push((
            sev,
            reason.map(|r| format!("{unit}: {r}")),
            vec![
                safe_cell(unit),
                safe_cell(load),
                safe_cell(active),
                safe_cell(sub),
                safe_cell(&desc),
            ],
        ));
    }
    if rows.is_empty() {
        return None;
    }
    Some((columns, rows))
}

fn parse_ss_output(stdout: &str) -> ParsedHostResult {
    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let header = lines[0];
    if !header.starts_with("State") && !header.starts_with("Netid") {
        return None;
    }
    let has_netid = header.starts_with("Netid");
    let columns = vec![
        col("proto", "Proto", false),
        col("state", "State", false),
        col("local", "Local Address:Port", false),
        col("peer", "Peer Address:Port", false),
        col("process", "Process", false),
    ];

    let mut rows = Vec::new();
    for line in lines.iter().skip(1).take(MAX_ROWS_PER_HOST) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let (proto, state, local, peer, proc_col) = if has_netid {
            if parts.len() < 6 {
                continue;
            }
            (
                parts[0],
                parts[1],
                parts[4],
                parts[5],
                if parts.len() > 6 {
                    parts[6..].join(" ")
                } else {
                    String::new()
                },
            )
        } else {
            if parts.len() < 5 {
                continue;
            }
            (
                "-",
                parts[0],
                parts[3],
                parts[4],
                if parts.len() > 5 {
                    parts[5..].join(" ")
                } else {
                    String::new()
                },
            )
        };
        rows.push((
            StructuredRowSeverity::Normal,
            None,
            vec![
                safe_cell(proto),
                safe_cell(state),
                safe_cell(local),
                safe_cell(peer),
                safe_cell(&proc_col),
            ],
        ));
    }
    Some((columns, rows))
}

fn parse_free_output(stdout: &str) -> ParsedHostResult {
    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 2 || !lines[0].contains("total") || !lines[0].contains("used") {
        return None;
    }
    let header_cols: Vec<String> = lines[0]
        .split_whitespace()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    // Row tokens start with `Mem:`/`Swap:` at index 0, so header col `i` maps to `parts[i + 1]`.
    let avail_part_idx = header_cols
        .iter()
        .position(|c| c == "available")
        .map(|i| i + 1)
        .unwrap_or(6);
    let columns = vec![
        col("type", "Type", false),
        col("total", "Total", true),
        col("used", "Used", true),
        col("free", "Free", true),
        col("available", "Available", true),
        col("usePct", "Use %", true),
    ];
    let mut rows = Vec::new();
    for line in lines.iter().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 || !parts[0].ends_with(':') {
            continue;
        }
        let kind = parts[0].trim_end_matches(':');
        let total = parts[1];
        let used = parts[2];
        let free = parts[3];
        let avail = parts.get(avail_part_idx).copied().unwrap_or("-");

        let pct = match (total.parse::<f64>(), used.parse::<f64>()) {
            (Ok(t), Ok(u)) if t > 0.0 => Some(((u / t) * 1000.0).round() / 10.0),
            _ => None,
        };
        let (sev, reason) = if kind.eq_ignore_ascii_case("Mem") {
            match pct {
                Some(p) if p >= 95.0 => (
                    StructuredRowSeverity::Danger,
                    Some(format!("Memory usage {p:.1}% (>= 95%)")),
                ),
                Some(p) if p >= 85.0 => (
                    StructuredRowSeverity::Warn,
                    Some(format!("Memory usage {p:.1}% (>= 85%)")),
                ),
                _ => (StructuredRowSeverity::Normal, None),
            }
        } else {
            (StructuredRowSeverity::Normal, None)
        };
        rows.push((
            sev,
            reason,
            vec![
                safe_cell(kind),
                safe_cell(total),
                safe_cell(used),
                safe_cell(free),
                safe_cell(avail),
                pct.map(|p| format!("{p:.1}%"))
                    .unwrap_or_else(|| "-".into()),
            ],
        ));
    }
    if rows.is_empty() {
        return None;
    }
    Some((columns, rows))
}

fn parse_ps_output(stdout: &str) -> ParsedHostResult {
    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 2 {
        return None;
    }
    let header_tokens: Vec<&str> = lines[0].split_whitespace().collect();
    // Dedicated `ps aux` layout: USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND...
    if header_tokens.len() >= 11
        && header_tokens[0] == "USER"
        && header_tokens[1] == "PID"
        && header_tokens[2] == "%CPU"
    {
        let columns = vec![
            col("user", "User", false),
            col("pid", "PID", true),
            col("cpu", "%CPU", true),
            col("mem", "%MEM", true),
            col("stat", "Stat", false),
            col("command", "Command", false),
        ];
        let mut rows = Vec::new();
        for line in lines.iter().skip(1).take(MAX_ROWS_PER_HOST) {
            // Split into 11 segments so variable-width COMMAND with spaces stays intact!
            let mut segs: Vec<&str> = Vec::with_capacity(11);
            let mut rest = *line;
            for _ in 0..10 {
                rest = rest.trim_start();
                if let Some(ws) = rest.find(char::is_whitespace) {
                    segs.push(&rest[..ws]);
                    rest = &rest[ws..];
                } else {
                    break;
                }
            }
            rest = rest.trim_start();
            if segs.len() < 10 || rest.is_empty() {
                continue;
            }
            let user = segs[0];
            let pid = segs[1];
            let cpu_s = segs[2];
            let mem_s = segs[3];
            let stat = segs[7];
            let cpu_v = cpu_s.parse::<f64>().unwrap_or(0.0);
            let (sev, reason) = if stat.starts_with('Z') {
                (
                    StructuredRowSeverity::Danger,
                    Some(format!("Zombie process PID {pid}")),
                )
            } else if cpu_v >= 90.0 {
                (
                    StructuredRowSeverity::Warn,
                    Some(format!("High CPU {cpu_v:.1}% on PID {pid}")),
                )
            } else {
                (StructuredRowSeverity::Normal, None)
            };
            rows.push((
                sev,
                reason,
                vec![
                    safe_cell(user),
                    safe_cell(pid),
                    safe_cell(cpu_s),
                    safe_cell(mem_s),
                    safe_cell(stat),
                    safe_cell(rest),
                ],
            ));
        }
        if rows.is_empty() {
            return None;
        }
        return Some((columns, rows));
    }

    // `ps -ef` layout: UID PID PPID C STIME TTY TIME CMD...
    if header_tokens.len() >= 8
        && header_tokens[0] == "UID"
        && header_tokens[1] == "PID"
        && header_tokens[2] == "PPID"
    {
        let columns = vec![
            col("uid", "UID", false),
            col("pid", "PID", true),
            col("ppid", "PPID", true),
            col("time", "Time", true),
            col("cmd", "Command", false),
        ];
        let mut rows = Vec::new();
        for line in lines.iter().skip(1).take(MAX_ROWS_PER_HOST) {
            let mut segs: Vec<&str> = Vec::with_capacity(7);
            let mut rest = *line;
            for _ in 0..7 {
                rest = rest.trim_start();
                if let Some(ws) = rest.find(char::is_whitespace) {
                    segs.push(&rest[..ws]);
                    rest = &rest[ws..];
                } else {
                    break;
                }
            }
            rest = rest.trim_start();
            if segs.len() < 7 || rest.is_empty() {
                continue;
            }
            rows.push((
                StructuredRowSeverity::Normal,
                None,
                vec![
                    safe_cell(segs[0]),
                    safe_cell(segs[1]),
                    safe_cell(segs[2]),
                    safe_cell(segs[6]),
                    safe_cell(rest),
                ],
            ));
        }
        if rows.is_empty() {
            return None;
        }
        return Some((columns, rows));
    }

    None
}

fn json_scalar_display(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => {
            let s = other.to_string();
            if s.len() > 120 {
                format!("{}…", &s[..s.floor_char_boundary(120)])
            } else {
                s
            }
        }
    }
}

fn parse_json_auto_output(stdout: &str) -> ParsedHostResult {
    let trimmed = stdout.trim();
    if trimmed.is_empty() || (!trimmed.starts_with('{') && !trimmed.starts_with('[')) {
        return None;
    }

    let mut objects: Vec<serde_json::Map<String, Value>> = Vec::new();
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        match val {
            Value::Object(map) => objects.push(map),
            Value::Array(arr) => {
                if arr.is_empty() {
                    return Some((vec![col("value", "Value", false)], Vec::new()));
                }
                for item in arr.into_iter().take(MAX_ROWS_PER_HOST) {
                    match item {
                        Value::Object(map) => objects.push(map),
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
    } else {
        // Try strict NDJSON lines of JSON objects
        let lines: Vec<&str> = trimmed
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if lines.len() < 2 {
            return None;
        }
        for line in lines.into_iter().take(MAX_ROWS_PER_HOST) {
            let Value::Object(map) = serde_json::from_str::<Value>(line).ok()? else {
                return None;
            };
            objects.push(map);
        }
    }

    if objects.is_empty() {
        return None;
    }

    let mut keys: Vec<String> = Vec::new();
    let mut key_set = BTreeSet::new();
    for obj in &objects {
        for k in obj.keys() {
            if keys.len() >= MAX_JSON_COLUMNS {
                break;
            }
            if key_set.insert(k.clone()) {
                keys.push(k.clone());
            }
        }
    }
    if keys.is_empty() {
        return None;
    }

    let columns: Vec<StructuredColumn> = keys
        .iter()
        .map(|k| {
            let all_num = objects
                .iter()
                .filter_map(|o| o.get(k))
                .all(|v| v.is_number());
            col(k, k, all_num)
        })
        .collect();

    let rows = objects
        .into_iter()
        .map(|obj| {
            let cells = keys
                .iter()
                .map(|k| {
                    obj.get(k)
                        .map(|v| safe_cell(&json_scalar_display(v)))
                        .unwrap_or_default()
                })
                .collect();
            (StructuredRowSeverity::Normal, None, cells)
        })
        .collect();

    Some((columns, rows))
}

fn format_utc_epoch_secs(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant civil_from_days algorithm (exact proleptic Gregorian UTC)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02}")
}

fn parse_journalctl_output(stdout: &str) -> ParsedHostResult {
    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }

    let columns = vec![
        col("time", "Time", false),
        col("unit", "Unit", false),
        col("level", "Level", false),
        col("message", "Message", false),
    ];

    // 1. Machine-readable `-o json` NDJSON
    if lines[0].starts_with('{') {
        let mut rows = Vec::new();
        for line in lines.iter().take(MAX_ROWS_PER_HOST) {
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let Some(obj) = v.as_object() else {
                continue;
            };
            let msg = match obj.get("MESSAGE") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Array(arr)) => {
                    let bytes: Vec<u8> = arr
                        .iter()
                        .filter_map(|b| b.as_u64().and_then(|n| u8::try_from(n).ok()))
                        .collect();
                    String::from_utf8_lossy(&bytes).to_string()
                }
                Some(other) => json_scalar_display(other),
                None => continue,
            };
            let unit = obj
                .get("_SYSTEMD_UNIT")
                .or_else(|| obj.get("SYSLOG_IDENTIFIER"))
                .or_else(|| obj.get("_COMM"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            let prio_num = obj
                .get("PRIORITY")
                .and_then(|p| {
                    p.as_str()
                        .and_then(|s| s.parse::<u8>().ok())
                        .or_else(|| p.as_u64().map(|n| n as u8))
                })
                .unwrap_or(6);
            let (level_label, sev, reason) = match prio_num {
                0 => (
                    "EMERG",
                    StructuredRowSeverity::Danger,
                    Some(format!("{unit}: EMERG")),
                ),
                1 => (
                    "ALERT",
                    StructuredRowSeverity::Danger,
                    Some(format!("{unit}: ALERT")),
                ),
                2 => (
                    "CRIT",
                    StructuredRowSeverity::Danger,
                    Some(format!("{unit}: CRIT")),
                ),
                3 => (
                    "ERR",
                    StructuredRowSeverity::Danger,
                    Some(format!("{unit}: ERR")),
                ),
                4 => (
                    "WARNING",
                    StructuredRowSeverity::Warn,
                    Some(format!("{unit}: WARNING")),
                ),
                5 => ("NOTICE", StructuredRowSeverity::Normal, None),
                6 => ("INFO", StructuredRowSeverity::Normal, None),
                _ => ("DEBUG", StructuredRowSeverity::Muted, None),
            };
            let ts_raw = obj
                .get("__REALTIME_TIMESTAMP")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<i64>().ok())
                .map(|us| format_utc_epoch_secs(us / 1_000_000))
                .unwrap_or_else(|| "-".into());
            rows.push((
                sev,
                reason,
                vec![
                    safe_cell(&ts_raw),
                    safe_cell(unit),
                    level_label.into(),
                    safe_cell(&msg),
                ],
            ));
        }
        if !rows.is_empty() {
            return Some((columns, rows));
        }
    }

    // 2. Fallback standard syslog lines: `Dec 20 12:34:56 host unit[pid]: message`
    // or ISO timestamp: `2026-12-20T12:34:56+0000 host unit[pid]: message`
    let mut rows = Vec::new();
    for line in lines.iter().take(MAX_ROWS_PER_HOST) {
        if line.starts_with("-- ") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 {
            continue;
        }
        let (ts, rest_start_idx) = if tokens[0].contains('T') && tokens[0].len() >= 19 {
            (tokens[0].to_string(), 2usize)
        } else if tokens.len() >= 5 && tokens[2].contains(':') {
            (format!("{} {} {}", tokens[0], tokens[1], tokens[2]), 4usize)
        } else {
            continue;
        };
        if rest_start_idx >= tokens.len() {
            continue;
        }
        let remainder = tokens[rest_start_idx..].join(" ");
        let (unit, msg) = match remainder.split_once(':') {
            Some((u, m)) => (u.trim(), m.trim()),
            None => continue,
        };
        let msg_upper = msg.to_ascii_uppercase();
        let (level, sev, reason) = if msg_upper.contains("EMERG")
            || msg_upper.contains("ALERT")
            || msg_upper.contains("CRIT")
            || msg_upper.contains("FATAL")
            || msg_upper.contains("ERROR")
            || msg_upper.contains("ERR:")
            || msg_upper.contains("FAILED")
        {
            (
                "ERR",
                StructuredRowSeverity::Danger,
                Some(format!("{unit}: error log")),
            )
        } else if msg_upper.contains("WARN") {
            (
                "WARNING",
                StructuredRowSeverity::Warn,
                Some(format!("{unit}: warning log")),
            )
        } else {
            ("INFO", StructuredRowSeverity::Normal, None)
        };
        rows.push((
            sev,
            reason,
            vec![
                safe_cell(&ts),
                safe_cell(unit),
                level.into(),
                safe_cell(msg),
            ],
        ));
    }
    if rows.is_empty() {
        return None;
    }
    Some((columns, rows))
}

fn parse_lsof_output(stdout: &str) -> ParsedHostResult {
    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 2 {
        return None;
    }
    let hdr: Vec<&str> = lines[0].split_whitespace().collect();
    if hdr.len() < 8 || hdr[0] != "COMMAND" || hdr[1] != "PID" || hdr[2] != "USER" {
        return None;
    }
    let has_device_size = hdr.len() >= 9 && hdr[5] == "DEVICE";
    let prefix_cols = if has_device_size { 8 } else { 6 };

    let columns = vec![
        col("command", "Command", false),
        col("pid", "PID", true),
        col("user", "User", false),
        col("fd", "FD", false),
        col("type", "Type", false),
        col("node", "Node", false),
        col("name", "Name", false),
    ];

    let mut rows = Vec::new();
    for line in lines.iter().skip(1).take(MAX_ROWS_PER_HOST) {
        let mut segs: Vec<&str> = Vec::with_capacity(prefix_cols);
        let mut rest = *line;
        for _ in 0..prefix_cols {
            rest = rest.trim_start();
            if let Some(ws) = rest.find(char::is_whitespace) {
                segs.push(&rest[..ws]);
                rest = &rest[ws..];
            } else {
                break;
            }
        }
        rest = rest.trim_start();
        if segs.len() < prefix_cols || rest.is_empty() {
            continue;
        }
        let node = if has_device_size { segs[7] } else { segs[5] };
        let (sev, reason) = if rest.contains("CLOSE_WAIT") {
            (
                StructuredRowSeverity::Warn,
                Some(format!("{} (PID {}) in CLOSE_WAIT", segs[0], segs[1])),
            )
        } else if rest.contains("SYN_RECV") {
            (
                StructuredRowSeverity::Warn,
                Some(format!("{} (PID {}) in SYN_RECV", segs[0], segs[1])),
            )
        } else {
            (StructuredRowSeverity::Normal, None)
        };
        rows.push((
            sev,
            reason,
            vec![
                safe_cell(segs[0]),
                safe_cell(segs[1]),
                safe_cell(segs[2]),
                safe_cell(segs[3]),
                safe_cell(segs[4]),
                safe_cell(node),
                safe_cell(rest),
            ],
        ));
    }
    if rows.is_empty() {
        return None;
    }
    Some((columns, rows))
}

fn parse_git_status_output(stdout: &str) -> ParsedHostResult {
    let raw_lines: Vec<&str> = stdout
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty())
        .collect();
    if raw_lines.is_empty() {
        return None;
    }

    let columns = vec![
        col("state", "State", false),
        col("area", "Area", false),
        col("path", "Path", false),
    ];

    // 1. Machine-readable `--porcelain` / `-s`
    let mut porcelain_rows = Vec::new();
    let mut looks_porcelain = true;
    for line in raw_lines.iter().take(MAX_ROWS_PER_HOST) {
        if let Some(branch) = line.strip_prefix("## ") {
            porcelain_rows.push((
                StructuredRowSeverity::Muted,
                None,
                vec!["branch".into(), "head".into(), safe_cell(branch)],
            ));
            continue;
        }
        let bytes = line.as_bytes();
        if bytes.len() < 4 || bytes[2] != b' ' {
            looks_porcelain = false;
            break;
        }
        let xy = &line[..2];
        let valid_xy = xy.bytes().all(|b| {
            matches!(
                b,
                b' ' | b'M' | b'T' | b'A' | b'D' | b'R' | b'C' | b'U' | b'?' | b'!'
            )
        });
        if !valid_xy {
            looks_porcelain = false;
            break;
        }
        let path = line[3..].trim();
        let is_conflict = matches!(xy, "UU" | "AA" | "DD" | "AU" | "UA" | "DU" | "UD");
        let (area, sev, reason) = if is_conflict {
            (
                "conflict",
                StructuredRowSeverity::Danger,
                Some(format!("Merge conflict ({xy}): {path}")),
            )
        } else if xy == "??" {
            (
                "untracked",
                StructuredRowSeverity::Warn,
                Some(format!("Untracked file: {path}")),
            )
        } else if xy.starts_with(' ') {
            (
                "unstaged",
                StructuredRowSeverity::Warn,
                Some(format!("Unstaged change ({xy}): {path}")),
            )
        } else if xy.ends_with(' ') {
            (
                "staged",
                StructuredRowSeverity::Warn,
                Some(format!("Staged change ({xy}): {path}")),
            )
        } else {
            (
                "staged+unstaged",
                StructuredRowSeverity::Warn,
                Some(format!("Modified in index & worktree ({xy}): {path}")),
            )
        };
        porcelain_rows.push((
            sev,
            reason,
            vec![xy.trim().to_string(), area.into(), safe_cell(path)],
        ));
    }
    if looks_porcelain && !porcelain_rows.is_empty() {
        return Some((columns, porcelain_rows));
    }

    // 2. Fallback standard human `git status`
    let mut section = "";
    let mut rows = Vec::new();
    for line in raw_lines.iter().take(MAX_ROWS_PER_HOST) {
        let t = line.trim();
        if t.starts_with("Changes to be committed:") {
            section = "staged";
            continue;
        } else if t.starts_with("Changes not staged for commit:") {
            section = "unstaged";
            continue;
        } else if t.starts_with("Unmerged paths:") {
            section = "conflict";
            continue;
        } else if t.starts_with("Untracked files:") {
            section = "untracked";
            continue;
        } else if t.starts_with('(')
            || t.starts_with("On branch ")
            || t.starts_with("Your branch ")
            || t.starts_with("no changes added")
        {
            continue;
        }
        if section.is_empty() {
            continue;
        }
        if section == "untracked" {
            if !t.is_empty() && !t.starts_with("nothing to commit") {
                rows.push((
                    StructuredRowSeverity::Warn,
                    Some(format!("Untracked file: {t}")),
                    vec!["??".into(), "untracked".into(), safe_cell(t)],
                ));
            }
            continue;
        }
        if let Some((state, path)) = t.split_once(':') {
            let st = state.trim();
            let p = path.trim();
            if p.is_empty() {
                continue;
            }
            let (sev, reason) = if section == "conflict" || st.starts_with("both ") {
                (
                    StructuredRowSeverity::Danger,
                    Some(format!("Merge conflict ({st}): {p}")),
                )
            } else {
                (
                    StructuredRowSeverity::Warn,
                    Some(format!("{section} {st}: {p}")),
                )
            };
            rows.push((
                sev,
                reason,
                vec![safe_cell(st), section.into(), safe_cell(p)],
            ));
        }
    }
    if rows.is_empty() {
        return None;
    }
    Some((columns, rows))
}

fn parse_git_log_output(stdout: &str) -> ParsedHostResult {
    let lines: Vec<&str> = stdout.lines().map(|l| l.trim_end_matches('\r')).collect();
    if lines.iter().all(|l| l.trim().is_empty()) {
        return None;
    }

    // 1. Default multi-line `git log` blocks (`commit <hash>`)
    if lines.iter().any(|l| l.starts_with("commit ")) {
        let columns = vec![
            col("hash", "Hash", false),
            col("author", "Author", false),
            col("date", "Date", false),
            col("subject", "Subject", false),
        ];
        let mut rows = Vec::new();
        let mut cur_hash: Option<String> = None;
        let mut cur_author = String::new();
        let mut cur_date = String::new();
        let mut cur_subject = String::new();

        let flush =
            |hash: &mut Option<String>,
             author: &mut String,
             date: &mut String,
             subject: &mut String,
             out: &mut Vec<(StructuredRowSeverity, Option<String>, Vec<String>)>| {
                if let Some(h) = hash.take() {
                    let short_h: String = h.chars().take(10).collect();
                    out.push((
                        StructuredRowSeverity::Normal,
                        None,
                        vec![
                            safe_cell(&short_h),
                            safe_cell(author),
                            safe_cell(date),
                            safe_cell(subject),
                        ],
                    ));
                    author.clear();
                    date.clear();
                    subject.clear();
                }
            };

        for &line in &lines {
            if let Some(rest) = line.strip_prefix("commit ") {
                let tok = rest.split_whitespace().next().unwrap_or("");
                if tok.len() >= 7 && tok.chars().all(|c| c.is_ascii_hexdigit()) {
                    if rows.len() >= MAX_ROWS_PER_HOST {
                        break;
                    }
                    flush(
                        &mut cur_hash,
                        &mut cur_author,
                        &mut cur_date,
                        &mut cur_subject,
                        &mut rows,
                    );
                    cur_hash = Some(tok.to_string());
                    continue;
                }
            }
            if cur_hash.is_none() {
                continue;
            }
            if let Some(a) = line.strip_prefix("Author:") {
                cur_author = a.trim().to_string();
            } else if let Some(d) = line.strip_prefix("Date:") {
                cur_date = d.trim().to_string();
            } else if cur_subject.is_empty()
                && !line.trim().is_empty()
                && !line.starts_with("Merge:")
            {
                cur_subject = line.trim().to_string();
            }
        }
        flush(
            &mut cur_hash,
            &mut cur_author,
            &mut cur_date,
            &mut cur_subject,
            &mut rows,
        );
        if !rows.is_empty() {
            return Some((columns, rows));
        }
    }

    // 2. `--oneline` (`<7..40 hex> <subject>`)
    let columns = vec![col("hash", "Hash", false), col("subject", "Subject", false)];
    let mut rows = Vec::new();
    for line in lines
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .take(MAX_ROWS_PER_HOST)
    {
        let (h, subj) = line.split_once(char::is_whitespace)?;
        if !(7..=40).contains(&h.len()) || !h.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        rows.push((
            StructuredRowSeverity::Normal,
            None,
            vec![safe_cell(h), safe_cell(subj)],
        ));
    }
    if rows.is_empty() {
        return None;
    }
    Some((columns, rows))
}

fn parse_terraform_plan_output(stdout: &str) -> ParsedHostResult {
    let columns = vec![
        col("action", "Action", false),
        col("resource", "Resource", false),
        col("detail", "Detail", false),
    ];

    let mut rows = Vec::new();
    for line in stdout.lines() {
        if rows.len() >= MAX_ROWS_PER_HOST {
            break;
        }
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("# ") {
            let (action, sev, reason, addr) = if let Some(idx) = rest.find(" must be replaced") {
                let a = rest[..idx].trim();
                (
                    "replace",
                    StructuredRowSeverity::Danger,
                    Some(format!("{a} must be replaced")),
                    a,
                )
            } else if let Some(idx) = rest.find(" will be destroyed") {
                let a = rest[..idx].trim();
                (
                    "destroy",
                    StructuredRowSeverity::Danger,
                    Some(format!("{a} will be destroyed")),
                    a,
                )
            } else if let Some(idx) = rest.find(" will be updated in-place") {
                let a = rest[..idx].trim();
                (
                    "update",
                    StructuredRowSeverity::Warn,
                    Some(format!("{a} will be updated in-place")),
                    a,
                )
            } else if let Some(idx) = rest.find(" will be created") {
                let a = rest[..idx].trim();
                ("create", StructuredRowSeverity::Normal, None, a)
            } else if let Some(idx) = rest.find(" will be read during apply") {
                let a = rest[..idx].trim();
                ("read", StructuredRowSeverity::Muted, None, a)
            } else {
                continue;
            };
            rows.push((
                sev,
                reason,
                vec![action.into(), safe_cell(addr), safe_cell(rest)],
            ));
        } else if t.starts_with("Plan:") && t.contains("to add") && t.contains("to destroy") {
            let has_destroy = !t.contains("0 to destroy");
            let has_change = !t.contains("0 to change");
            let (sev, reason) = if has_destroy {
                (StructuredRowSeverity::Danger, Some(t.to_string()))
            } else if has_change {
                (StructuredRowSeverity::Warn, Some(t.to_string()))
            } else {
                (StructuredRowSeverity::Normal, None)
            };
            rows.push((
                sev,
                reason,
                vec!["summary".into(), "Plan".into(), safe_cell(t)],
            ));
        }
    }
    if rows.is_empty() {
        return None;
    }
    Some((columns, rows))
}

fn parse_helm_list_output(stdout: &str) -> ParsedHostResult {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }

    let columns = vec![
        col("name", "Name", false),
        col("namespace", "Namespace", false),
        col("revision", "Rev", true),
        col("status", "Status", false),
        col("chart", "Chart", false),
        col("appVersion", "App Version", false),
    ];

    let classify_helm_status = |name: &str, status: &str| {
        let lower = status.to_ascii_lowercase();
        if lower == "failed" {
            (
                StructuredRowSeverity::Danger,
                Some(format!("Helm release '{name}' failed")),
            )
        } else if lower.starts_with("pending") || lower == "uninstalling" {
            (
                StructuredRowSeverity::Warn,
                Some(format!("Helm release '{name}' is {status}")),
            )
        } else {
            (StructuredRowSeverity::Normal, None)
        }
    };

    // 1. Machine-readable `helm list -o json`
    if trimmed.starts_with('[')
        && let Ok(Value::Array(items)) = serde_json::from_str::<Value>(trimmed)
    {
        let mut rows = Vec::new();
        for item in items.iter().take(MAX_ROWS_PER_HOST) {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let Some(name) = obj.get("name").and_then(Value::as_str) else {
                continue;
            };
            let ns = obj.get("namespace").and_then(Value::as_str).unwrap_or("-");
            let rev = obj
                .get("revision")
                .map(json_scalar_display)
                .unwrap_or_else(|| "-".into());
            let status = obj.get("status").and_then(Value::as_str).unwrap_or("-");
            let chart = obj.get("chart").and_then(Value::as_str).unwrap_or("-");
            let app_ver = obj
                .get("app_version")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let (sev, reason) = classify_helm_status(name, status);
            rows.push((
                sev,
                reason,
                vec![
                    safe_cell(name),
                    safe_cell(ns),
                    safe_cell(&rev),
                    safe_cell(status),
                    safe_cell(chart),
                    safe_cell(app_ver),
                ],
            ));
        }
        if !rows.is_empty() {
            return Some((columns, rows));
        }
    }

    // 2. Fallback table (`NAME\tNAMESPACE\tREVISION\tUPDATED\tSTATUS\tCHART\tAPP VERSION`)
    let lines: Vec<&str> = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 2 || !lines[0].starts_with("NAME") || !lines[0].contains("STATUS") {
        return None;
    }
    let mut rows = Vec::new();
    for line in lines.iter().skip(1).take(MAX_ROWS_PER_HOST) {
        let cols_tab: Vec<&str> = line.split('\t').map(str::trim).collect();
        if cols_tab.len() >= 6 {
            let name = cols_tab[0];
            let ns = cols_tab[1];
            let rev = cols_tab[2];
            let status = cols_tab[4];
            let chart = cols_tab[5];
            let app_ver = cols_tab.get(6).copied().unwrap_or("-");
            let (sev, reason) = classify_helm_status(name, status);
            rows.push((
                sev,
                reason,
                vec![
                    safe_cell(name),
                    safe_cell(ns),
                    safe_cell(rev),
                    safe_cell(status),
                    safe_cell(chart),
                    safe_cell(app_ver),
                ],
            ));
        }
    }
    if rows.is_empty() {
        return None;
    }
    Some((columns, rows))
}

fn parse_network_diag_output(stdout: &str) -> ParsedHostResult {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. `ping` summary parser
    if trimmed.contains("packet loss") || trimmed.starts_with("PING ") {
        let mut target = String::new();
        let mut tx = String::new();
        let mut rx = String::new();
        let mut loss_str = String::new();
        let mut loss_pct: Option<f64> = None;
        let mut rtt_min = "-".to_string();
        let mut rtt_avg = "-".to_string();
        let mut rtt_max = "-".to_string();

        for line in trimmed.lines() {
            let t = line.trim();
            if target.is_empty() && t.starts_with("PING ") {
                let parts: Vec<&str> = t.split_whitespace().collect();
                if parts.len() >= 2 {
                    target = parts[1].to_string();
                }
            }
            if t.contains("packet loss") {
                for seg in t.split(',') {
                    let s = seg.trim();
                    if s.contains("transmitted") {
                        tx = s.split_whitespace().next().unwrap_or("").to_string();
                    } else if s.contains("received") {
                        rx = s.split_whitespace().next().unwrap_or("").to_string();
                    } else if s.contains("packet loss") {
                        let tok = s.split_whitespace().next().unwrap_or("");
                        loss_str = tok.to_string();
                        loss_pct = tok.trim_end_matches('%').parse::<f64>().ok();
                    }
                }
            }
            if (t.starts_with("rtt ") || t.starts_with("round-trip "))
                && let Some((_, rhs)) = t.split_once('=')
            {
                let vals: Vec<&str> = rhs
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .split('/')
                    .collect();
                if vals.len() >= 3 {
                    rtt_min = format!("{} ms", vals[0]);
                    rtt_avg = format!("{} ms", vals[1]);
                    rtt_max = format!("{} ms", vals[2]);
                }
            }
        }
        if !loss_str.is_empty() || !tx.is_empty() {
            let avg_num = rtt_avg.trim_end_matches(" ms").parse::<f64>().ok();
            let (sev, reason) = if loss_pct.is_some_and(|p| p > 0.0) || rx == "0" {
                (
                    StructuredRowSeverity::Danger,
                    Some(format!("Packet loss {loss_str} to {target}")),
                )
            } else if avg_num.is_some_and(|ms| ms >= 200.0) {
                (
                    StructuredRowSeverity::Warn,
                    Some(format!("High average RTT ({rtt_avg}) to {target}")),
                )
            } else {
                (StructuredRowSeverity::Normal, None)
            };
            let columns = vec![
                col("target", "Target", false),
                col("txRx", "Tx / Rx", true),
                col("loss", "Loss", true),
                col("min", "Min RTT", true),
                col("avg", "Avg RTT", true),
                col("max", "Max RTT", true),
            ];
            return Some((
                columns,
                vec![(
                    sev,
                    reason,
                    vec![
                        safe_cell(if target.is_empty() { "-" } else { &target }),
                        safe_cell(&format!("{tx}/{rx}")),
                        safe_cell(&loss_str),
                        safe_cell(&rtt_min),
                        safe_cell(&rtt_avg),
                        safe_cell(&rtt_max),
                    ],
                )],
            ));
        }
    }

    // 2. `dig` ANSWER SECTION + HEADER status parser
    if trimmed.contains(";; ->>HEADER<<-")
        || trimmed.contains(";; ANSWER SECTION:")
        || trimmed.contains("timed out")
    {
        let columns = vec![
            col("name", "Name", false),
            col("ttl", "TTL", true),
            col("type", "Type", false),
            col("value", "Value", false),
        ];
        let mut status = String::new();
        let mut in_answer = false;
        let mut rows = Vec::new();
        for line in trimmed.lines() {
            let t = line.trim();
            if t.contains("status:")
                && let Some((_, rest)) = t.split_once("status:")
            {
                status = rest.split(',').next().unwrap_or("").trim().to_string();
            }
            if t == ";; ANSWER SECTION:" {
                in_answer = true;
                continue;
            }
            if in_answer {
                if t.is_empty() || t.starts_with(";;") {
                    in_answer = false;
                    continue;
                }
                let parts: Vec<&str> = t.split_whitespace().collect();
                if parts.len() >= 5 {
                    let val = parts[4..].join(" ");
                    rows.push((
                        StructuredRowSeverity::Normal,
                        None,
                        vec![
                            safe_cell(parts[0]),
                            safe_cell(parts[1]),
                            safe_cell(parts[3]),
                            safe_cell(&val),
                        ],
                    ));
                }
            }
        }
        let status_upper = status.to_ascii_uppercase();
        if matches!(status_upper.as_str(), "NXDOMAIN" | "SERVFAIL" | "REFUSED")
            || trimmed.contains("connection timed out")
        {
            let err_label = if status_upper.is_empty() {
                "TIMEOUT"
            } else {
                status_upper.as_str()
            };
            rows.push((
                StructuredRowSeverity::Danger,
                Some(format!("DNS query failed: {err_label}")),
                vec!["DNS".into(), "-".into(), "STATUS".into(), err_label.into()],
            ));
        }
        if !rows.is_empty() {
            return Some((columns, rows));
        }
    }

    None
}

fn parse_git_diff_output(stdout: &str) -> ParsedHostResult {
    let lines: Vec<&str> = stdout.lines().map(|l| l.trim_end_matches('\r')).collect();
    if lines.is_empty() {
        return None;
    }

    let has_git_hdr = lines.iter().any(|l| l.starts_with("diff --git "));
    let has_unified_hunk = lines.iter().any(|l| l.starts_with("@@ -"))
        && lines.iter().any(|l| l.starts_with("--- "))
        && lines.iter().any(|l| l.starts_with("+++ "));
    if !has_git_hdr && !has_unified_hunk {
        return None;
    }

    let columns = vec![
        col("file", "File", false),
        col("status", "Status", false),
        col("added", "+Added", true),
        col("removed", "-Removed", true),
        col("hunks", "Hunks", true),
    ];

    struct FileAcc {
        path: String,
        status: String,
        added: usize,
        removed: usize,
        hunks: usize,
        in_hunk: bool,
    }

    let clean_diff_path = |raw: &str| -> String {
        let first = raw.split('\t').next().unwrap_or(raw).trim();
        first
            .strip_prefix("a/")
            .or_else(|| first.strip_prefix("b/"))
            .unwrap_or(first)
            .to_string()
    };

    let mut files: Vec<FileAcc> = Vec::new();
    let mut cur: Option<FileAcc> = None;

    let flush_cur = |cur: &mut Option<FileAcc>, files: &mut Vec<FileAcc>| {
        if let Some(f) = cur.take()
            && !f.path.is_empty()
            && files.len() < MAX_ROWS_PER_HOST
        {
            files.push(f);
        }
    };

    for &line in &lines {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_cur(&mut cur, &mut files);
            let mut parts = rest.split_whitespace();
            let a_part = parts.next().unwrap_or("");
            let b_part = parts.next().unwrap_or(a_part);
            cur = Some(FileAcc {
                path: clean_diff_path(b_part),
                status: "modified".into(),
                added: 0,
                removed: 0,
                hunks: 0,
                in_hunk: false,
            });
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            if cur.is_none() || cur.as_ref().is_some_and(|c| c.in_hunk) {
                flush_cur(&mut cur, &mut files);
                let p = clean_diff_path(rest);
                cur = Some(FileAcc {
                    path: if p == "/dev/null" { String::new() } else { p },
                    status: if rest.trim() == "/dev/null" {
                        "added".into()
                    } else {
                        "modified".into()
                    },
                    added: 0,
                    removed: 0,
                    hunks: 0,
                    in_hunk: false,
                });
            } else if rest.trim() == "/dev/null"
                && let Some(ref mut c) = cur
            {
                c.status = "added".into();
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            if let Some(ref mut c) = cur {
                if rest.trim() == "/dev/null" {
                    c.status = "deleted".into();
                } else {
                    let p = clean_diff_path(rest);
                    if !p.is_empty() {
                        c.path = p;
                    }
                }
            }
            continue;
        }
        if let Some(ref mut c) = cur {
            if line.starts_with("new file mode ") {
                c.status = "added".into();
            } else if line.starts_with("deleted file mode ") {
                c.status = "deleted".into();
            } else if line.starts_with("rename to ") {
                c.status = "renamed".into();
                let target = line.trim_start_matches("rename to ").trim();
                if !target.is_empty() {
                    c.path = target.to_string();
                }
            } else if line.starts_with("Binary files ") || line == "GIT binary patch" {
                c.status = "binary".into();
            } else if line.starts_with("@@ ") {
                c.hunks += 1;
                c.in_hunk = true;
            } else if c.in_hunk {
                if line.starts_with('+') && !line.starts_with("+++") {
                    c.added += 1;
                } else if line.starts_with('-') && !line.starts_with("---") {
                    c.removed += 1;
                }
            }
        }
    }
    flush_cur(&mut cur, &mut files);

    if files.is_empty() {
        return None;
    }

    let rows = files
        .into_iter()
        .map(|f| {
            let (sev, reason) = if f.status == "deleted" {
                (
                    StructuredRowSeverity::Warn,
                    Some(format!("deleted file ({} lines removed)", f.removed)),
                )
            } else if f.removed >= 100 {
                (
                    StructuredRowSeverity::Warn,
                    Some(format!("large deletion (-{} lines)", f.removed)),
                )
            } else {
                (StructuredRowSeverity::Normal, None)
            };
            (
                sev,
                reason,
                vec![
                    safe_cell(&f.path),
                    f.status,
                    f.added.to_string(),
                    f.removed.to_string(),
                    f.hunks.to_string(),
                ],
            )
        })
        .collect();

    Some((columns, rows))
}

fn parse_single_host_for_lens(lens: ClusterLensKind, stdout: &str) -> ParsedHostResult {
    match lens {
        ClusterLensKind::DiskUsage => parse_df_output(stdout),
        ClusterLensKind::DockerPs => parse_docker_ps_output(stdout),
        ClusterLensKind::KubectlPods => parse_kubectl_output(stdout, true),
        ClusterLensKind::KubectlResources => parse_kubectl_output(stdout, false),
        ClusterLensKind::SystemctlServices => parse_systemctl_output(stdout),
        ClusterLensKind::ListeningPorts => parse_ss_output(stdout),
        ClusterLensKind::MemoryUsage => parse_free_output(stdout),
        ClusterLensKind::ProcessList => parse_ps_output(stdout),
        ClusterLensKind::JsonDocument => parse_json_auto_output(stdout),
        ClusterLensKind::JournalctlLogs => parse_journalctl_output(stdout),
        ClusterLensKind::OpenFiles => parse_lsof_output(stdout),
        ClusterLensKind::GitStatus => parse_git_status_output(stdout),
        ClusterLensKind::GitLog => parse_git_log_output(stdout),
        ClusterLensKind::GitDiff => parse_git_diff_output(stdout),
        ClusterLensKind::TerraformPlan => parse_terraform_plan_output(stdout),
        ClusterLensKind::HelmReleases => parse_helm_list_output(stdout),
        ClusterLensKind::NetworkDiag => parse_network_diag_output(stdout),
        ClusterLensKind::Custom => None,
    }
}

/// Parse structured multi-host output across `results`, updating each host's decoupled
/// `parse_status` without ever altering `all_complete` or host execution status.
///
/// Truncated or non-succeeded hosts are strictly skipped (`SkippedIncomplete`) and never merged
/// into the aggregated table.
pub fn parse_cluster_results_structured(
    command: &str,
    results: &mut [ClusterHostResult],
) -> (ClusterParseStatus, Option<StructuredTable>) {
    parse_cluster_results_structured_with_custom(command, results, &[])
}

/// Multi-host structured parsing supporting declarative user custom lenses (v0.5.1 M2).
/// Precedence: custom rule with `override_builtin=true` > built-in lens > custom rule (`override_builtin=false`) > auto JSON.
pub fn parse_cluster_results_structured_with_custom(
    command: &str,
    results: &mut [ClusterHostResult],
    custom_rules: &[CustomLensRule],
) -> (ClusterParseStatus, Option<StructuredTable>) {
    let override_custom = find_matching_custom_rule(command, custom_rules, true);
    let detected_lens = detect_display_lens(command);
    let fallback_custom = if override_custom.is_none() && detected_lens.is_none() {
        find_matching_custom_rule(command, custom_rules, false)
    } else {
        None
    };
    let active_custom = override_custom.or(fallback_custom);
    let mut active_lens = if active_custom.is_some() {
        Some(ClusterLensKind::Custom)
    } else {
        detected_lens
    };

    let mut columns: Option<Vec<StructuredColumn>> = None;
    let mut rows: Vec<StructuredRow> = Vec::new();
    let mut parsed_host_count = 0usize;
    let mut fallback_host_count = 0usize;
    let mut skipped_incomplete_hosts: Vec<String> = Vec::new();
    let mut any_non_empty_complete = false;

    for host in results.iter_mut() {
        // Hard invariant: incomplete (truncated or non-succeeded) hosts NEVER enter the structured table!
        if host.status != ClusterHostStatus::Succeeded || host.truncated {
            host.parse_status = ClusterParseStatus::SkippedIncomplete;
            skipped_incomplete_hosts.push(host.host_label.clone());
            continue;
        }

        if !host.stdout.trim().is_empty() {
            any_non_empty_complete = true;
        }

        let mut used_custom_for_host = false;
        let parsed = if let Some(rule) = active_custom {
            if let Some(res) = parse_single_host_with_custom_rule(rule, &host.stdout) {
                used_custom_for_host = true;
                Some(res)
            } else if override_custom.is_some()
                && let Some(builtin_lens) = detected_lens
            {
                parse_single_host_for_lens(builtin_lens, &host.stdout)
            } else {
                None
            }
        } else {
            let target_lens = active_lens.unwrap_or(ClusterLensKind::JsonDocument);
            parse_single_host_for_lens(target_lens, &host.stdout)
        };

        if let Some((host_cols, host_rows)) = parsed {
            if !used_custom_for_host && override_custom.is_some() && detected_lens.is_some() {
                active_lens = detected_lens;
            }
            if active_lens.is_none() {
                active_lens = Some(ClusterLensKind::JsonDocument);
            }
            if columns.is_none() {
                columns = Some(host_cols);
            }
            // Ensure cell count aligns with first host's column schema
            let expected_cols = columns.as_ref().map_or(0, Vec::len);
            if expected_cols > 0 {
                host.parse_status = ClusterParseStatus::Parsed;
                parsed_host_count += 1;
                for (severity, anomaly_reason, mut cells) in host_rows {
                    cells.resize(expected_cols, String::new());
                    rows.push(StructuredRow {
                        host_label: host.host_label.clone(),
                        target_key: host.target_key.clone(),
                        environment: host.environment,
                        severity,
                        anomaly_reason,
                        cells,
                    });
                }
            } else {
                host.parse_status = ClusterParseStatus::FallbackRaw;
                fallback_host_count += 1;
            }
        } else {
            host.parse_status = ClusterParseStatus::FallbackRaw;
            fallback_host_count += 1;
        }
    }

    if let (Some(lens), Some(cols)) = (active_lens, columns)
        && parsed_host_count > 0
    {
        let anomaly_row_count = rows
            .iter()
            .filter(|r| {
                matches!(
                    r.severity,
                    StructuredRowSeverity::Warn | StructuredRowSeverity::Danger
                )
            })
            .count();
        let title = if lens == ClusterLensKind::Custom
            && let Some(rule) = active_custom
        {
            rule.name.clone()
        } else {
            lens.title().into()
        };
        let table = StructuredTable {
            lens,
            title,
            columns: cols,
            rows,
            parsed_host_count,
            fallback_host_count,
            skipped_incomplete_hosts,
            anomaly_row_count,
        };
        return (ClusterParseStatus::Parsed, Some(table));
    }

    if !skipped_incomplete_hosts.is_empty() && parsed_host_count == 0 && fallback_host_count == 0 {
        return (ClusterParseStatus::SkippedIncomplete, None);
    }

    if detected_lens.is_some()
        || active_custom.is_some()
        || any_non_empty_complete
        || fallback_host_count > 0
    {
        return (ClusterParseStatus::FallbackRaw, None);
    }

    (ClusterParseStatus::NotApplicable, None)
}

/// Parse structured output for a single interactive terminal command block (v0.4.x Command Lenses).
///
/// # Security & Completeness Invariants
/// - **Display-only**: NEVER used to classify command safety or exempt approvals.
/// - **Completeness guard**: Truncated or non-zero-exit commands strictly return `SkippedIncomplete`
///   so partial/failed output never misleads operators as a complete structured table.
/// - Input `redacted_output` MUST already be ANSI-stripped and redacted via `crate::redact`.
pub fn parse_single_command_lens(
    command: &str,
    redacted_output: &str,
    exit_code: Option<i32>,
    truncated: bool,
) -> (ClusterParseStatus, Option<StructuredTable>) {
    parse_single_command_lens_with_custom(command, redacted_output, exit_code, truncated, &[])
}

pub fn parse_single_command_lens_with_custom(
    command: &str,
    redacted_output: &str,
    exit_code: Option<i32>,
    truncated: bool,
    custom_rules: &[CustomLensRule],
) -> (ClusterParseStatus, Option<StructuredTable>) {
    if truncated || exit_code != Some(0) {
        return (ClusterParseStatus::SkippedIncomplete, None);
    }

    let trimmed = redacted_output.trim();
    if trimmed.is_empty() {
        return (ClusterParseStatus::NotApplicable, None);
    }

    let override_custom = find_matching_custom_rule(command, custom_rules, true);
    let detected_lens = detect_display_lens(command);
    let fallback_custom = if override_custom.is_none() && detected_lens.is_none() {
        find_matching_custom_rule(command, custom_rules, false)
    } else {
        None
    };

    let (target_lens, title, parsed_opt) = if let Some(rule) = override_custom {
        if let Some(parsed) = parse_single_host_with_custom_rule(rule, redacted_output) {
            (ClusterLensKind::Custom, rule.name.clone(), Some(parsed))
        } else if let Some(lens) = detected_lens {
            (
                lens,
                lens.title().to_string(),
                parse_single_host_for_lens(lens, redacted_output),
            )
        } else {
            (ClusterLensKind::Custom, rule.name.clone(), None)
        }
    } else if let Some(lens) = detected_lens {
        (
            lens,
            lens.title().to_string(),
            parse_single_host_for_lens(lens, redacted_output),
        )
    } else if let Some(rule) = fallback_custom {
        (
            ClusterLensKind::Custom,
            rule.name.clone(),
            parse_single_host_with_custom_rule(rule, redacted_output),
        )
    } else {
        if let Some(json_parsed) =
            parse_single_host_for_lens(ClusterLensKind::JsonDocument, redacted_output)
        {
            (
                ClusterLensKind::JsonDocument,
                ClusterLensKind::JsonDocument.title().to_string(),
                Some(json_parsed),
            )
        } else if let Some(diff_parsed) = parse_git_diff_output(redacted_output) {
            (
                ClusterLensKind::GitDiff,
                ClusterLensKind::GitDiff.title().to_string(),
                Some(diff_parsed),
            )
        } else {
            (
                ClusterLensKind::JsonDocument,
                ClusterLensKind::JsonDocument.title().to_string(),
                None,
            )
        }
    };

    if let Some((columns, parsed_rows)) = parsed_opt
        && !columns.is_empty()
    {
        let expected_cols = columns.len();
        let rows: Vec<StructuredRow> = parsed_rows
            .into_iter()
            .map(|(severity, anomaly_reason, mut cells)| {
                cells.resize(expected_cols, String::new());
                StructuredRow {
                    host_label: String::new(),
                    target_key: String::new(),
                    environment: HostEnvironment::Unknown,
                    severity,
                    anomaly_reason,
                    cells,
                }
            })
            .collect();
        let anomaly_row_count = rows
            .iter()
            .filter(|r| {
                matches!(
                    r.severity,
                    StructuredRowSeverity::Warn | StructuredRowSeverity::Danger
                )
            })
            .count();
        let table = StructuredTable {
            lens: target_lens,
            title,
            columns,
            rows,
            parsed_host_count: 1,
            fallback_host_count: 0,
            skipped_incomplete_hosts: Vec::new(),
            anomaly_row_count,
        };
        return (ClusterParseStatus::Parsed, Some(table));
    }

    (ClusterParseStatus::FallbackRaw, None)
}

/// Export a single-pane `StructuredTable` to RFC 4180 CSV with strict spreadsheet formula-injection
/// sanitization (`=`, `+`, `-`, `@`, `\t`, `\r`) on every cell.
pub fn export_single_table_csv(table: &StructuredTable) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(table.rows.len() + 1);
    let mut header: Vec<String> = vec![sanitize_csv_cell("Severity"), sanitize_csv_cell("Anomaly")];
    for col in &table.columns {
        header.push(sanitize_csv_cell(&col.label));
    }
    lines.push(header.join(","));

    for row in &table.rows {
        let sev = serde_json::to_string(&row.severity)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        let mut vals = vec![
            sanitize_csv_cell(&sev),
            sanitize_csv_cell(row.anomaly_reason.as_deref().unwrap_or("")),
        ];
        for cell in &row.cells {
            vals.push(sanitize_csv_cell(cell));
        }
        lines.push(vals.join(","));
    }
    lines.join("\n")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterCsvExportMode {
    Structured,
    RawSummary,
}

/// Export a cluster task report to RFC 4180 CSV with strict spreadsheet formula-injection
/// sanitization (`=`, `+`, `-`, `@`, `\t`, `\r`) on every cell.
pub fn export_cluster_report_csv(report: &ClusterTaskReport, mode: ClusterCsvExportMode) -> String {
    let mut lines: Vec<String> = Vec::new();
    if mode == ClusterCsvExportMode::Structured
        && let Some(ref table) = report.structured
    {
        let mut header: Vec<String> = vec![
            sanitize_csv_cell("Host"),
            sanitize_csv_cell("Environment"),
            sanitize_csv_cell("Severity"),
            sanitize_csv_cell("Anomaly"),
        ];
        for col in &table.columns {
            header.push(sanitize_csv_cell(&col.label));
        }
        lines.push(header.join(","));

        for row in &table.rows {
            let sev = serde_json::to_string(&row.severity)
                .unwrap_or_default()
                .trim_matches('"')
                .to_string();
            let mut vals = vec![
                sanitize_csv_cell(&row.host_label),
                sanitize_csv_cell(row.environment.as_str()),
                sanitize_csv_cell(&sev),
                sanitize_csv_cell(row.anomaly_reason.as_deref().unwrap_or("")),
            ];
            for cell in &row.cells {
                vals.push(sanitize_csv_cell(cell));
            }
            lines.push(vals.join(","));
        }
        return lines.join("\n");
    }

    // Raw summary fallback
    let header = [
        "Host",
        "Environment",
        "Status",
        "Channel",
        "ExitCode",
        "Truncated",
        "ParseStatus",
        "DurationMs",
        "Stdout",
        "Stderr",
        "Error",
    ]
    .iter()
    .map(|h| sanitize_csv_cell(h))
    .collect::<Vec<_>>()
    .join(",");
    lines.push(header);

    for r in &report.results {
        let status = serde_json::to_string(&r.status)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        let ch = serde_json::to_string(&r.channel_used)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        let ps = serde_json::to_string(&r.parse_status)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        let row = [
            sanitize_csv_cell(&r.host_label),
            sanitize_csv_cell(r.environment.as_str()),
            sanitize_csv_cell(&status),
            sanitize_csv_cell(&ch),
            sanitize_csv_cell(&r.exit_code.map(|c| c.to_string()).unwrap_or_default()),
            sanitize_csv_cell(if r.truncated { "true" } else { "false" }),
            sanitize_csv_cell(&ps),
            sanitize_csv_cell(&r.duration_ms.to_string()),
            sanitize_csv_cell(&r.stdout),
            sanitize_csv_cell(&r.stderr),
            sanitize_csv_cell(r.error.as_deref().unwrap_or("")),
        ]
        .join(",");
        lines.push(row);
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::ClusterChannelUsed;

    fn mk_host_result(
        label: &str,
        status: ClusterHostStatus,
        truncated: bool,
        stdout: &str,
    ) -> ClusterHostResult {
        ClusterHostResult {
            index: 0,
            target_key: format!("host:{label}"),
            host_id: Some(label.into()),
            session_id: None,
            host_label: label.into(),
            environment: HostEnvironment::Prod,
            status,
            channel_used: ClusterChannelUsed::Exec,
            exit_code: if status == ClusterHostStatus::Succeeded {
                Some(0)
            } else {
                Some(1)
            },
            exit_signal: None,
            stdout: stdout.into(),
            stderr: String::new(),
            stdout_truncated: truncated,
            stderr_truncated: false,
            truncated,
            parse_status: ClusterParseStatus::NotApplicable,
            duration_ms: 42,
            error: None,
        }
    }

    #[test]
    fn df_parser_filters_pseudo_fs_flags_thresholds_and_skips_truncated_host() {
        let df_ok = "\
Filesystem     1024-blocks      Used Available Capacity Mounted on
/dev/sda1        104857600  47185920  57671680      45% /
/dev/sdb1        104857600  98566144   6291456      94% /var/lib/docker
tmpfs              4096000   4055040     40960      99% /run
";
        let mut results = vec![
            mk_host_result("prod-01", ClusterHostStatus::Succeeded, false, df_ok),
            mk_host_result("prod-02", ClusterHostStatus::Succeeded, true, df_ok),
        ];

        let (status, table_opt) = parse_cluster_results_structured("df -Pk", &mut results);
        assert_eq!(status, ClusterParseStatus::Parsed);
        assert_eq!(results[0].parse_status, ClusterParseStatus::Parsed);
        assert_eq!(
            results[1].parse_status,
            ClusterParseStatus::SkippedIncomplete
        );

        let table = table_opt.expect("structured table");
        assert_eq!(table.parsed_host_count, 1);
        assert_eq!(table.skipped_incomplete_hosts, vec!["prod-02"]);
        // Only / and /var/lib/docker from prod-01 (tmpfs filtered out, prod-02 skipped!)
        assert_eq!(table.rows.len(), 2);
        assert_eq!(table.anomaly_row_count, 1);
        assert_eq!(table.rows[1].severity, StructuredRowSeverity::Danger);
        assert_eq!(table.rows[1].cells[0], "/var/lib/docker");
    }

    #[test]
    fn docker_ndjson_and_kubectl_json_detect_anomalies() {
        let ndjson = "\
{\"ID\":\"abc1234567890000\",\"Names\":\"api\",\"Image\":\"nginx:1.25\",\"State\":\"running\",\"Status\":\"Up 2 hours (healthy)\",\"Ports\":\"80/tcp\"}
{\"ID\":\"def9876543210000\",\"Names\":\"worker\",\"Image\":\"app:v2\",\"State\":\"exited\",\"Status\":\"Exited (137) 3 minutes ago\",\"Ports\":\"\"}
";
        let mut res = vec![mk_host_result(
            "app-01",
            ClusterHostStatus::Succeeded,
            false,
            ndjson,
        )];
        let (st, tbl) =
            parse_cluster_results_structured("docker ps -a --format '{{json .}}'", &mut res);
        assert_eq!(st, ClusterParseStatus::Parsed);
        let tbl = tbl.unwrap();
        assert_eq!(tbl.rows.len(), 2);
        assert_eq!(tbl.rows[0].severity, StructuredRowSeverity::Normal);
        assert_eq!(tbl.rows[1].severity, StructuredRowSeverity::Danger);

        let k8s = r#"{
            "kind": "PodList",
            "items": [
                {
                    "kind": "Pod",
                    "metadata": {"name": "api-1", "namespace": "prod"},
                    "spec": {"nodeName": "node-a"},
                    "status": {
                        "phase": "Running",
                        "containerStatuses": [{"ready": true, "restartCount": 0, "state": {"running": {}}}]
                    }
                },
                {
                    "kind": "Pod",
                    "metadata": {"name": "worker-2", "namespace": "prod"},
                    "spec": {"nodeName": "node-b"},
                    "status": {
                        "phase": "Running",
                        "containerStatuses": [{"ready": false, "restartCount": 12, "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]
                    }
                }
            ]
        }"#;
        let mut kres = vec![mk_host_result(
            "k8s-cp",
            ClusterHostStatus::Succeeded,
            false,
            k8s,
        )];
        let (kst, ktbl) =
            parse_cluster_results_structured("kubectl get pods -A -o json", &mut kres);
        assert_eq!(kst, ClusterParseStatus::Parsed);
        let ktbl = ktbl.unwrap();
        assert_eq!(ktbl.rows.len(), 2);
        assert_eq!(ktbl.anomaly_row_count, 1);
        assert_eq!(ktbl.rows[1].cells[3], "CrashLoopBackOff");
        assert_eq!(ktbl.rows[1].severity, StructuredRowSeverity::Danger);
    }

    #[test]
    fn unparseable_complete_output_falls_back_cleanly() {
        let mut res = vec![mk_host_result(
            "app-01",
            ClusterHostStatus::Succeeded,
            false,
            "not a table at all\njust freeform log text",
        )];
        let (st, tbl) = parse_cluster_results_structured("docker ps", &mut res);
        assert_eq!(st, ClusterParseStatus::FallbackRaw);
        assert!(tbl.is_none());
        assert_eq!(res[0].parse_status, ClusterParseStatus::FallbackRaw);
    }

    #[test]
    fn ps_aux_preserves_spaces_in_command_and_flags_zombies() {
        let ps_out = "\
USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root         1  0.0  0.1 169316 11200 ?        Ss   Dec01   0:12 /sbin/init splash
app       4242 95.3  4.2 512000 42000 ?        R    10:00   5:12 python3 /opt/app/worker.py --threads 8
app       9999  0.0  0.0      0     0 ?        Z    10:05   0:00 [defunct] <defunct>
";
        let mut res = vec![mk_host_result(
            "srv-01",
            ClusterHostStatus::Succeeded,
            false,
            ps_out,
        )];
        let (st, tbl) = parse_cluster_results_structured("ps aux", &mut res);
        assert_eq!(st, ClusterParseStatus::Parsed);
        let tbl = tbl.unwrap();
        assert_eq!(tbl.rows.len(), 3);
        assert_eq!(
            tbl.rows[1].cells[5],
            "python3 /opt/app/worker.py --threads 8"
        );
        assert_eq!(tbl.rows[1].severity, StructuredRowSeverity::Warn);
        assert_eq!(tbl.rows[2].severity, StructuredRowSeverity::Danger);
    }

    #[test]
    fn csv_export_sanitizes_formula_injection() {
        let mut res = vec![mk_host_result(
            "=cmd|' /C calc'!A0",
            ClusterHostStatus::Succeeded,
            false,
            "{\"k\":\"+SUM(A1:A2)\",\"v\":\"-1+1\",\"m\":\"@evil\"}",
        )];
        let (_, tbl) = parse_cluster_results_structured("curl -s http://localhost/info", &mut res);
        let report = ClusterTaskReport {
            task_id: "t1".into(),
            owner_window: "main".into(),
            created_at: "2026-12-20T00:00:00Z".into(),
            command: "curl -s http://localhost/info".into(),
            exec_mode: crate::cluster::ClusterExecMode::ExecOnly,
            private_task: false,
            summary: crate::cluster::ClusterTaskSummary {
                target_total: 1,
                succeeded: 1,
                failed: 0,
                timed_out: 0,
                truncated: 0,
                unknown_outcome: 0,
                missing_exit: 0,
                cancelled: 0,
                skipped: 0,
                blocked_by_policy: 0,
                connect_failed: 0,
                all_complete: true,
                all_identical: true,
                consensus: crate::cluster::ClusterConsensus::Identical,
                parse_status: ClusterParseStatus::Parsed,
                strategy: crate::cluster::ClusterStrategy::Parallel,
                aborted_by_fail_fast: false,
            },
            results: res,
            output_groups: Vec::new(),
            structured: tbl,
            outliers: Vec::new(),
            truncated_hosts: Vec::new(),
            unknown_outcome_hosts: Vec::new(),
        };
        let csv = export_cluster_report_csv(&report, ClusterCsvExportMode::Structured);
        assert!(csv.contains("'=cmd|' /C calc'!A0"));
        assert!(csv.contains("'+SUM(A1:A2)"));
        assert!(csv.contains("'-1+1"));
        assert!(csv.contains("'@evil"));
    }

    #[test]
    fn parser_edge_cases_utf8_docker_id_free_wide_and_ss_without_netid() {
        // 1. Docker JSON with multi-byte UTF-8 ID must never panic on char boundary
        let utf8_docker = "{\"ID\":\"容器编号一二三四五六七八九十\",\"Names\":\"cn-app\",\"Image\":\"nginx\",\"State\":\"running\",\"Status\":\"Up 1m\",\"Ports\":\"\"}";
        let mut dres = vec![mk_host_result(
            "cn-01",
            ClusterHostStatus::Succeeded,
            false,
            utf8_docker,
        )];
        let (dst, dtbl) =
            parse_cluster_results_structured("docker ps --format '{{json .}}'", &mut dres);
        assert_eq!(dst, ClusterParseStatus::Parsed);
        assert_eq!(dtbl.unwrap().rows[0].cells[5].chars().count(), 12);

        // 2. `ss -ulnp` without Netid column should report `-` rather than mislabeling as `tcp`
        let ss_udp = "State   Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nUNCONN  0      0      0.0.0.0:53         0.0.0.0:*         users:((\"dnsmasq\",pid=99,fd=4))\n";
        let mut sres = vec![mk_host_result(
            "dns-01",
            ClusterHostStatus::Succeeded,
            false,
            ss_udp,
        )];
        let (sst, stbl) = parse_cluster_results_structured("ss -ulnp", &mut sres);
        assert_eq!(sst, ClusterParseStatus::Parsed);
        assert_eq!(stbl.unwrap().rows[0].cells[0], "-");

        // 3. `free -w` splits buffers and cache into two columns, shifting `available` to index 7
        let free_w = "              total        used        free      shared     buffers       cache   available\nMem:          16000        4000        8000         100         500        3500       11500\n";
        let mut fres = vec![mk_host_result(
            "mem-01",
            ClusterHostStatus::Succeeded,
            false,
            free_w,
        )];
        let (fst, ftbl) = parse_cluster_results_structured("free -w", &mut fres);
        assert_eq!(fst, ClusterParseStatus::Parsed);
        assert_eq!(ftbl.unwrap().rows[0].cells[4], "11500");
    }

    #[test]
    fn single_pane_lens_handles_macos_df_json_truncation_nonzero_and_formula_csv() {
        // 1. macOS `df -h` with `iused ifree %iused` columns + mount point with space
        let mac_df = concat!(
            "Filesystem        Size    Used   Avail Capacity iused ifree %iused  Mounted on\n",
            "/dev/disk3s1s1   460Gi    11Gi    89Gi    12%    425k  936M    0%   /\n",
            "/dev/disk3s5     460Gi   380Gi    20Gi    95%    1.2M  200M    1%   /Volumes/My Disk\n",
            "devfs            205Ki   205Ki     0Bi   100%     710     0  100%   /dev\n",
        );
        let (st, tbl) = parse_single_command_lens("df -h", mac_df, Some(0), false);
        assert_eq!(st, ClusterParseStatus::Parsed);
        let tbl = tbl.unwrap();
        assert_eq!(tbl.lens, ClusterLensKind::DiskUsage);
        assert_eq!(tbl.rows.len(), 2, "devfs must be filtered");
        assert_eq!(tbl.rows[0].cells[0], "/");
        assert_eq!(tbl.rows[0].cells[5], "12%");
        assert_eq!(tbl.rows[1].cells[0], "/Volumes/My Disk");
        assert_eq!(tbl.rows[1].cells[5], "95%");
        assert_eq!(tbl.rows[1].severity, StructuredRowSeverity::Danger);
        assert_eq!(tbl.anomaly_row_count, 1);

        // 2. Truncated or non-zero exit strictly returns SkippedIncomplete
        let (st_trunc, tbl_trunc) = parse_single_command_lens("df -h", mac_df, Some(0), true);
        assert_eq!(st_trunc, ClusterParseStatus::SkippedIncomplete);
        assert!(tbl_trunc.is_none());

        let (st_err, tbl_err) = parse_single_command_lens("df -h", mac_df, Some(1), false);
        assert_eq!(st_err, ClusterParseStatus::SkippedIncomplete);
        assert!(tbl_err.is_none());

        // 3. Auto JSON lens + CSV formula neutralization
        let json_out = "[{\"service\":\"=cmd|' /C calc'!A0\",\"status\":\"ok\",\"port\":8080}]";
        let (jst, jtbl) = parse_single_command_lens(
            "curl -s http://localhost/health | jq .",
            json_out,
            Some(0),
            false,
        );
        assert_eq!(jst, ClusterParseStatus::Parsed);
        let jtbl = jtbl.unwrap();
        assert_eq!(jtbl.lens, ClusterLensKind::JsonDocument);
        let csv = export_single_table_csv(&jtbl);
        assert!(csv.contains("'=cmd|' /C calc'!A0"));
        assert!(
            !csv.starts_with("Host,"),
            "single-pane CSV omits Host column"
        );
    }
}
