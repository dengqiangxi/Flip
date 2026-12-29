//! Kubernetes operational runtime: managed `kubectl port-forward` tunnels and redacted
//! Pod log snapshot / live streaming (`kubectl logs -f`).
//!
//! Security & resource invariants:
//! - Every CLI parameter (`context`, `namespace`, `resource`, `container`, `since`) is strictly
//!   validated against flag injection (`-`), whitespace, and control characters before spawn.
//! - All Pod log lines are passed through Flip's redaction engine (`crate::redact::redact_text`)
//!   before leaving Rust core.
//! - Child processes use `kill_on_drop(true)` and are tracked inside bounded managers with
//!   explicit `stop` / `stop_all` cleanup.

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command as TokioCommand;
use tokio::sync::{Notify, broadcast, oneshot};

use crate::discovery::{find_cli_binary, run_command_bounded, validate_safe_cli_token};
use crate::error::{FlipError, FlipResult};
use crate::pf::is_loopback_bind;
use crate::redact::redact_text;
use crate::store::{new_uuid_v7, now_iso_utc};

pub const MAX_ACTIVE_KUBE_FORWARDS: usize = 24;
pub const MAX_ACTIVE_KUBE_LOG_STREAMS: usize = 8;
const MAX_KUBE_LOG_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;
const MAX_KUBE_LOG_LINE_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubePortForwardStartRequest {
    #[serde(default)]
    pub context: Option<String>,
    pub namespace: String,
    /// Resource target: `pod/<name>`, `svc/<name>`, `service/<name>`, `deployment/<name>`, `statefulset/<name>`, or bare `<pod-name>`.
    pub resource: String,
    #[serde(default)]
    pub bind_address: Option<String>,
    /// Local port to listen on (`0` lets kubectl pick an ephemeral local port).
    #[serde(default)]
    pub local_port: u16,
    pub remote_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubePortForwardInfo {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    pub namespace: String,
    pub resource: String,
    pub bind_address: String,
    pub local_port: u16,
    pub remote_port: u16,
    /// `"starting"` | `"running"` | `"stopped"` | `"error"`
    pub status: String,
    pub non_loopback_warning: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub started_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubePodLogRequest {
    #[serde(default)]
    pub context: Option<String>,
    pub namespace: String,
    pub pod: String,
    #[serde(default)]
    pub container: Option<String>,
    #[serde(default)]
    pub tail_lines: Option<u32>,
    /// Optional Go-style relative duration (e.g. `10m`, `1h`, `30s`).
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub timestamps: bool,
    #[serde(default)]
    pub follow: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeLogChunkEvent {
    pub stream_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    pub namespace: String,
    pub pod: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    pub lines: Vec<String>,
    pub redacted_count: usize,
    pub ended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubePodLogSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    pub namespace: String,
    pub pod: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    pub lines: Vec<String>,
    pub redacted_count: usize,
    pub truncated: bool,
}

pub(crate) fn validate_kube_resource(raw: &str) -> FlipResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.starts_with('-') {
        return Err(FlipError::InvalidArgument(format!(
            "invalid Kubernetes resource '{raw}'"
        )));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | ';' | '|' | '&' | '$'))
    {
        return Err(FlipError::InvalidArgument(format!(
            "Kubernetes resource contains disallowed characters: '{raw}'"
        )));
    }
    if let Some((kind, name)) = trimmed.split_once('/') {
        let allowed_kind = matches!(
            kind.to_ascii_lowercase().as_str(),
            "pod"
                | "pods"
                | "po"
                | "svc"
                | "service"
                | "services"
                | "deploy"
                | "deployment"
                | "deployments"
                | "sts"
                | "statefulset"
                | "statefulsets"
                | "rs"
                | "replicaset"
        );
        if !allowed_kind || name.is_empty() || name.contains('/') || name.starts_with('-') {
            return Err(FlipError::InvalidArgument(format!(
                "unsupported Kubernetes resource target '{raw}'; expected pod/<name>, svc/<name>, deployment/<name>, or bare pod name"
            )));
        }
        return Ok(format!("{}/{name}", kind.to_ascii_lowercase()));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn validate_kube_bind_address(raw: Option<&str>) -> FlipResult<String> {
    let addr = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1");
    if addr.len() > 128
        || addr.starts_with('-')
        || !addr
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-'))
    {
        return Err(FlipError::InvalidArgument(format!(
            "invalid bind address '{addr}'"
        )));
    }
    Ok(addr.to_string())
}

pub(crate) fn validate_kube_since(raw: &str) -> FlipResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 16 {
        return Err(FlipError::InvalidArgument(
            "Kubernetes since duration must be 1..=16 characters (e.g. '10m', '1h')".into(),
        ));
    }
    let bytes = trimmed.as_bytes();
    let unit = *bytes.last().unwrap_or(&0);
    let num_part = &trimmed[..trimmed.len() - 1];
    if !matches!(unit, b's' | b'm' | b'h')
        || num_part.is_empty()
        || !num_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(FlipError::InvalidArgument(format!(
            "invalid Kubernetes since duration '{trimmed}'; expected forms like '30s', '15m', or '2h'"
        )));
    }
    Ok(trimmed.to_string())
}

/// Extract the actual local bound port from `kubectl port-forward` stdout, e.g.:
/// `Forwarding from 127.0.0.1:54321 -> 8080` or `Forwarding from [::1]:54321 -> 8080`.
pub(crate) fn parse_kubectl_forwarding_port(line: &str) -> Option<u16> {
    let trimmed = line.trim();
    let after = trimmed.strip_prefix("Forwarding from ")?;
    let lhs = after.split("->").next()?.trim();
    let port_str = lhs.rsplit(':').next()?.trim();
    port_str.parse::<u16>().ok().filter(|&p| p > 0)
}

struct RunningKubeForward {
    info: Arc<Mutex<KubePortForwardInfo>>,
    stop_notify: Arc<Notify>,
}

pub struct KubePortForwardManager {
    active: Arc<Mutex<HashMap<String, RunningKubeForward>>>,
    events_tx: broadcast::Sender<Vec<KubePortForwardInfo>>,
}

impl Default for KubePortForwardManager {
    fn default() -> Self {
        Self::new()
    }
}

impl KubePortForwardManager {
    pub fn new() -> Self {
        let (events_tx, _) = broadcast::channel(64);
        Self {
            active: Arc::new(Mutex::new(HashMap::new())),
            events_tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Vec<KubePortForwardInfo>> {
        self.events_tx.subscribe()
    }

    pub fn list(&self) -> Vec<KubePortForwardInfo> {
        let guard = self.active.lock().unwrap();
        let mut items: Vec<KubePortForwardInfo> = guard
            .values()
            .map(|r| r.info.lock().unwrap().clone())
            .collect();
        items.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        items
    }

    fn emit_snapshot(&self) {
        let _ = self.events_tx.send(self.list());
    }

    pub async fn start(&self, req: KubePortForwardStartRequest) -> FlipResult<KubePortForwardInfo> {
        {
            let guard = self.active.lock().unwrap();
            let running_count = guard
                .values()
                .filter(|r| {
                    let st = &r.info.lock().unwrap().status;
                    st == "running" || st == "starting"
                })
                .count();
            if running_count >= MAX_ACTIVE_KUBE_FORWARDS {
                return Err(FlipError::Constraint(format!(
                    "maximum active Kubernetes port-forwards ({MAX_ACTIVE_KUBE_FORWARDS}) reached"
                )));
            }
        }

        let kubectl_bin = find_cli_binary("kubectl")
            .ok_or_else(|| FlipError::NotFound("`kubectl` CLI not found in PATH".into()))?;
        let ns = validate_safe_cli_token(&req.namespace, "Kubernetes namespace")?;
        let resource = validate_kube_resource(&req.resource)?;
        let context = match req
            .context
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(c) => Some(validate_safe_cli_token(c, "Kubernetes context")?),
            None => None,
        };
        let bind_address = validate_kube_bind_address(req.bind_address.as_deref())?;
        if req.remote_port == 0 {
            return Err(FlipError::InvalidArgument(
                "remotePort must be between 1 and 65535".into(),
            ));
        }

        let mut args: Vec<String> = Vec::new();
        if let Some(ref ctx) = context {
            args.push("--context".into());
            args.push(ctx.clone());
        }
        args.extend([
            "-n".into(),
            ns.clone(),
            "port-forward".into(),
            "--address".into(),
            bind_address.clone(),
            resource.clone(),
            format!("{}:{}", req.local_port, req.remote_port),
        ]);

        let mut cmd = TokioCommand::new(&kubectl_bin);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| {
            FlipError::Storage(format!("failed to start kubectl port-forward: {e}"))
        })?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let id = format!("kpf-{}", new_uuid_v7());
        let non_loopback_warning = !is_loopback_bind(&bind_address);
        let info_arc = Arc::new(Mutex::new(KubePortForwardInfo {
            id: id.clone(),
            context,
            namespace: ns,
            resource,
            bind_address,
            local_port: req.local_port,
            remote_port: req.remote_port,
            status: "starting".into(),
            non_loopback_warning,
            error: None,
            started_at: now_iso_utc(),
        }));
        let stop_notify = Arc::new(Notify::new());

        {
            let mut guard = self.active.lock().unwrap();
            guard.insert(
                id.clone(),
                RunningKubeForward {
                    info: Arc::clone(&info_arc),
                    stop_notify: Arc::clone(&stop_notify),
                },
            );
        }

        let (ready_tx, ready_rx) = oneshot::channel::<Result<u16, String>>();
        let ready_tx_shared = Arc::new(Mutex::new(Some(ready_tx)));
        let err_buf = Arc::new(Mutex::new(String::new()));

        if let Some(out) = stdout {
            let ready_tx_c = Arc::clone(&ready_tx_shared);
            let info_c = Arc::clone(&info_arc);
            tokio::spawn(async move {
                let mut lines = BufReader::new(out).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(bound_port) = parse_kubectl_forwarding_port(&line) {
                        let first_bind = {
                            let mut guard = info_c.lock().unwrap();
                            if guard.status != "running" {
                                guard.local_port = bound_port;
                                guard.status = "running".into();
                                true
                            } else {
                                false
                            }
                        };
                        if first_bind && let Some(tx) = ready_tx_c.lock().unwrap().take() {
                            let _ = tx.send(Ok(bound_port));
                        }
                    }
                }
            });
        }

        if let Some(err) = stderr {
            let err_buf_c = Arc::clone(&err_buf);
            tokio::spawn(async move {
                let mut lines = BufReader::new(err).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let mut buf = err_buf_c.lock().unwrap();
                    if buf.len() < 4096 {
                        if !buf.is_empty() {
                            buf.push('\n');
                        }
                        buf.push_str(&redact_text(&line, &[]).redacted_text);
                    }
                }
            });
        }

        let active_map = Arc::clone(&self.active);
        let events_tx = self.events_tx.clone();
        let id_c = id.clone();
        let info_monitor = Arc::clone(&info_arc);
        let stop_monitor = Arc::clone(&stop_notify);
        let ready_tx_exit = Arc::clone(&ready_tx_shared);
        let err_buf_exit = Arc::clone(&err_buf);

        tokio::spawn(async move {
            tokio::select! {
                _ = stop_monitor.notified() => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    {
                        let mut guard = info_monitor.lock().unwrap();
                        guard.status = "stopped".into();
                    }
                    active_map.lock().unwrap().remove(&id_c);
                }
                exit_res = child.wait() => {
                    let stderr_text = err_buf_exit.lock().unwrap().trim().to_string();
                    let detail = match exit_res {
                        Ok(st) if st.success() => None,
                        Ok(st) => Some(if stderr_text.is_empty() {
                            format!("kubectl port-forward exited with {st}")
                        } else {
                            stderr_text
                        }),
                        Err(e) => Some(format!("kubectl port-forward wait error: {e}")),
                    };
                    if let Some(tx) = ready_tx_exit.lock().unwrap().take() {
                        let _ = tx.send(Err(detail.clone().unwrap_or_else(|| {
                            "kubectl port-forward exited before binding port".into()
                        })));
                    }
                    {
                        let mut guard = info_monitor.lock().unwrap();
                        guard.status = if detail.is_some() {
                            "error".into()
                        } else {
                            "stopped".into()
                        };
                        guard.error = detail.clone();
                    }
                    if detail.is_none() {
                        active_map.lock().unwrap().remove(&id_c);
                    }
                }
            }
            let snap: Vec<KubePortForwardInfo> = {
                let g = active_map.lock().unwrap();
                let mut v: Vec<_> = g.values().map(|r| r.info.lock().unwrap().clone()).collect();
                v.sort_by(|a, b| b.started_at.cmp(&a.started_at));
                v
            };
            let _ = events_tx.send(snap);
        });

        match tokio::time::timeout(Duration::from_secs(6), ready_rx).await {
            Ok(Ok(Ok(_port))) => {
                self.emit_snapshot();
                Ok(info_arc.lock().unwrap().clone())
            }
            Ok(Ok(Err(msg))) => {
                self.active.lock().unwrap().remove(&id);
                self.emit_snapshot();
                Err(FlipError::Storage(msg))
            }
            Ok(Err(_)) => {
                self.active.lock().unwrap().remove(&id);
                self.emit_snapshot();
                Err(FlipError::Storage(
                    "kubectl port-forward terminated unexpectedly".into(),
                ))
            }
            Err(_) => {
                stop_notify.notify_waiters();
                self.active.lock().unwrap().remove(&id);
                self.emit_snapshot();
                let stderr_text = err_buf.lock().unwrap().trim().to_string();
                Err(FlipError::Storage(if stderr_text.is_empty() {
                    "kubectl port-forward timed out waiting for local port bind".into()
                } else {
                    format!("kubectl port-forward timed out: {stderr_text}")
                }))
            }
        }
    }

    pub fn stop(&self, id: &str) -> bool {
        let removed = self.active.lock().unwrap().remove(id);
        if let Some(entry) = removed {
            entry.stop_notify.notify_waiters();
            self.emit_snapshot();
            true
        } else {
            false
        }
    }

    pub fn stop_all(&self) {
        let entries: Vec<RunningKubeForward> = {
            let mut guard = self.active.lock().unwrap();
            guard.drain().map(|(_, v)| v).collect()
        };
        for entry in entries {
            entry.stop_notify.notify_waiters();
        }
        self.emit_snapshot();
    }
}

impl Drop for KubePortForwardManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

pub struct KubeLogStreamManager {
    streams: Arc<Mutex<HashMap<String, Arc<Notify>>>>,
    chunks_tx: broadcast::Sender<KubeLogChunkEvent>,
}

impl Default for KubeLogStreamManager {
    fn default() -> Self {
        Self::new()
    }
}

impl KubeLogStreamManager {
    pub fn new() -> Self {
        let (chunks_tx, _) = broadcast::channel(256);
        Self {
            streams: Arc::new(Mutex::new(HashMap::new())),
            chunks_tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<KubeLogChunkEvent> {
        self.chunks_tx.subscribe()
    }

    fn build_kubectl_logs_args(
        req: &KubePodLogRequest,
    ) -> FlipResult<(Vec<String>, Option<String>, String, String, Option<String>)> {
        let ns = validate_safe_cli_token(&req.namespace, "Kubernetes namespace")?;
        let pod = validate_safe_cli_token(&req.pod, "Kubernetes pod name")?;
        let context = match req
            .context
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(c) => Some(validate_safe_cli_token(c, "Kubernetes context")?),
            None => None,
        };
        let container = match req
            .container
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(c) => Some(validate_safe_cli_token(c, "Kubernetes container")?),
            None => None,
        };
        let since = match req
            .since
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => Some(validate_kube_since(s)?),
            None => None,
        };
        let tail = req.tail_lines.unwrap_or(200).clamp(1, 5_000);

        let mut args: Vec<String> = Vec::new();
        if let Some(ref ctx) = context {
            args.push("--context".into());
            args.push(ctx.clone());
        }
        args.extend(["logs".into(), "-n".into(), ns.clone(), pod.clone()]);
        if let Some(ref c) = container {
            args.push("-c".into());
            args.push(c.clone());
        }
        args.push(format!("--tail={tail}"));
        if let Some(ref s) = since {
            args.push(format!("--since={s}"));
        }
        if req.timestamps {
            args.push("--timestamps".into());
        }
        if req.follow {
            args.push("-f".into());
        }
        Ok((args, context, ns, pod, container))
    }

    /// One-shot bounded & redacted Pod log snapshot.
    pub fn fetch_snapshot(req: &KubePodLogRequest) -> FlipResult<KubePodLogSnapshot> {
        let kubectl_bin = find_cli_binary("kubectl")
            .ok_or_else(|| FlipError::NotFound("`kubectl` CLI not found in PATH".into()))?;
        let mut snap_req = req.clone();
        snap_req.follow = false;
        let (args, context, ns, pod, container) = Self::build_kubectl_logs_args(&snap_req)?;
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let raw =
            run_command_bounded(&kubectl_bin, &arg_refs, Duration::from_secs(12)).map_err(|e| {
                FlipError::Storage(format!(
                    "kubectl logs failed: {}",
                    redact_text(&e, &[]).redacted_text
                ))
            })?;

        let truncated = raw.len() > MAX_KUBE_LOG_SNAPSHOT_BYTES;
        let slice = if truncated {
            let mut end = MAX_KUBE_LOG_SNAPSHOT_BYTES;
            while end > 0 && !raw.is_char_boundary(end) {
                end -= 1;
            }
            &raw[..end]
        } else {
            &raw
        };

        let mut lines = Vec::new();
        let mut redacted_count = 0usize;
        for line in slice.lines() {
            let r = redact_text(line, &[]);
            redacted_count += r.hits.len();
            lines.push(r.redacted_text);
        }

        Ok(KubePodLogSnapshot {
            context,
            namespace: ns,
            pod,
            container,
            lines,
            redacted_count,
            truncated,
        })
    }

    /// Start a live streaming `kubectl logs -f` task that emits redacted chunks over `subscribe()`.
    pub async fn start_stream(&self, req: KubePodLogRequest) -> FlipResult<String> {
        {
            let guard = self.streams.lock().unwrap();
            if guard.len() >= MAX_ACTIVE_KUBE_LOG_STREAMS {
                return Err(FlipError::Constraint(format!(
                    "maximum concurrent Kubernetes log streams ({MAX_ACTIVE_KUBE_LOG_STREAMS}) reached"
                )));
            }
        }

        let kubectl_bin = find_cli_binary("kubectl")
            .ok_or_else(|| FlipError::NotFound("`kubectl` CLI not found in PATH".into()))?;
        let mut stream_req = req;
        stream_req.follow = true;
        let (args, context, ns, pod, container) = Self::build_kubectl_logs_args(&stream_req)?;

        let mut cmd = TokioCommand::new(&kubectl_bin);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| FlipError::Storage(format!("failed to start kubectl logs -f: {e}")))?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| FlipError::Storage("kubectl logs stdout unavailable".into()))?;
        let stderr = child.stderr.take();

        let stream_id = format!("klog-{}", new_uuid_v7());
        let stop_notify = Arc::new(Notify::new());
        self.streams
            .lock()
            .unwrap()
            .insert(stream_id.clone(), Arc::clone(&stop_notify));

        let streams_map = Arc::clone(&self.streams);
        let chunks_tx = self.chunks_tx.clone();
        let sid_c = stream_id.clone();

        tokio::spawn(async move {
            let err_buf = Arc::new(Mutex::new(String::new()));
            if let Some(err) = stderr {
                let err_buf_c = Arc::clone(&err_buf);
                tokio::spawn(async move {
                    let mut err_lines = BufReader::new(err).lines();
                    while let Ok(Some(line)) = err_lines.next_line().await {
                        let mut b = err_buf_c.lock().unwrap();
                        if b.len() < 4096 {
                            if !b.is_empty() {
                                b.push('\n');
                            }
                            b.push_str(&redact_text(&line, &[]).redacted_text);
                        }
                    }
                });
            }

            let mut reader = BufReader::new(stdout).lines();
            let mut batch: Vec<String> = Vec::new();
            let mut batch_redactions = 0usize;
            let mut flush_tick = tokio::time::interval(Duration::from_millis(80));
            flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut stopped_by_user = false;
            loop {
                tokio::select! {
                    _ = stop_notify.notified() => {
                        stopped_by_user = true;
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        break;
                    }
                    _ = flush_tick.tick() => {
                        if !batch.is_empty() {
                            let _ = chunks_tx.send(KubeLogChunkEvent {
                                stream_id: sid_c.clone(),
                                context: context.clone(),
                                namespace: ns.clone(),
                                pod: pod.clone(),
                                container: container.clone(),
                                lines: std::mem::take(&mut batch),
                                redacted_count: batch_redactions,
                                ended: false,
                                error: None,
                            });
                            batch_redactions = 0;
                        }
                    }
                    line_res = reader.next_line() => {
                        match line_res {
                            Ok(Some(raw_line)) => {
                                let clipped = if raw_line.len() > MAX_KUBE_LOG_LINE_BYTES {
                                    let mut end = MAX_KUBE_LOG_LINE_BYTES;
                                    while end > 0 && !raw_line.is_char_boundary(end) {
                                        end -= 1;
                                    }
                                    format!("{}… [truncated]", &raw_line[..end])
                                } else {
                                    raw_line
                                };
                                let r = redact_text(&clipped, &[]);
                                batch_redactions += r.hits.len();
                                batch.push(r.redacted_text);
                                if batch.len() >= 64 {
                                    let _ = chunks_tx.send(KubeLogChunkEvent {
                                        stream_id: sid_c.clone(),
                                        context: context.clone(),
                                        namespace: ns.clone(),
                                        pod: pod.clone(),
                                        container: container.clone(),
                                        lines: std::mem::take(&mut batch),
                                        redacted_count: batch_redactions,
                                        ended: false,
                                        error: None,
                                    });
                                    batch_redactions = 0;
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                let mut b = err_buf.lock().unwrap();
                                if b.is_empty() {
                                    b.push_str(&format!("stream read error: {e}"));
                                }
                                break;
                            }
                        }
                    }
                }
            }

            let exit_err = if stopped_by_user {
                None
            } else {
                match child.wait().await {
                    Ok(st) if st.success() => None,
                    Ok(st) => {
                        let stderr_msg = err_buf.lock().unwrap().trim().to_string();
                        Some(if stderr_msg.is_empty() {
                            format!("kubectl logs exited with {st}")
                        } else {
                            stderr_msg
                        })
                    }
                    Err(e) => Some(format!("kubectl logs wait error: {e}")),
                }
            };

            streams_map.lock().unwrap().remove(&sid_c);
            let _ = chunks_tx.send(KubeLogChunkEvent {
                stream_id: sid_c,
                context,
                namespace: ns,
                pod,
                container,
                lines: batch,
                redacted_count: batch_redactions,
                ended: true,
                error: exit_err,
            });
        });

        Ok(stream_id)
    }

    pub fn stop_stream(&self, stream_id: &str) -> bool {
        if let Some(notify) = self.streams.lock().unwrap().remove(stream_id) {
            notify.notify_waiters();
            true
        } else {
            false
        }
    }

    pub fn stop_all(&self) {
        let items: Vec<Arc<Notify>> = {
            let mut guard = self.streams.lock().unwrap();
            guard.drain().map(|(_, n)| n).collect()
        };
        for n in items {
            n.notify_waiters();
        }
    }
}

impl Drop for KubeLogStreamManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kubectl_forwarding_output_ipv4_and_ipv6() {
        assert_eq!(
            parse_kubectl_forwarding_port("Forwarding from 127.0.0.1:54321 -> 8080"),
            Some(54321)
        );
        assert_eq!(
            parse_kubectl_forwarding_port("Forwarding from [::1]:39100 -> 5432"),
            Some(39100)
        );
        assert_eq!(
            parse_kubectl_forwarding_port("Handling connection for 54321"),
            None
        );
    }

    #[test]
    fn validates_kube_resources_bind_address_and_since() {
        assert_eq!(validate_kube_resource("pod/api-0").unwrap(), "pod/api-0");
        assert_eq!(
            validate_kube_resource("SVC/postgres").unwrap(),
            "svc/postgres"
        );
        assert_eq!(validate_kube_resource("web-7b8d9").unwrap(), "web-7b8d9");
        assert!(validate_kube_resource("--kubeconfig=/etc/passwd").is_err());
        assert!(validate_kube_resource("secret/db-creds").is_err());
        assert!(validate_kube_resource("pod/api;rm -rf /").is_err());

        assert_eq!(validate_kube_bind_address(None).unwrap(), "127.0.0.1");
        assert_eq!(validate_kube_bind_address(Some("::1")).unwrap(), "::1");
        assert!(validate_kube_bind_address(Some("-v")).is_err());

        assert_eq!(validate_kube_since("15m").unwrap(), "15m");
        assert_eq!(validate_kube_since("2h").unwrap(), "2h");
        assert!(validate_kube_since("10d").is_err());
        assert!(validate_kube_since("--all").is_err());
    }
}
