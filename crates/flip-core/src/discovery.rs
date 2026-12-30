use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};

// =========================================================================
// SSH Agent Discovery (1Password, Secretive/Touch ID, macOS launchd, Custom)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAgentOption {
    pub id: String,
    pub label: String,
    pub path: Option<String>,
    pub available: bool,
    pub kind: String,
}

fn expand_tilde_path(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

pub fn discover_ssh_agents() -> Vec<SshAgentOption> {
    let mut out = Vec::new();
    let env_sock = std::env::var("SSH_AUTH_SOCK")
        .ok()
        .filter(|s| !s.trim().is_empty());

    out.push(SshAgentOption {
        id: "auto".into(),
        label: "System Default (SSH_AUTH_SOCK)".into(),
        path: env_sock.clone(),
        available: env_sock
            .as_deref()
            .map(|p| Path::new(p).exists())
            .unwrap_or(false),
        kind: "system".into(),
    });

    if let Some(home) = dirs::home_dir() {
        let onepass = home
            .join("Library")
            .join("Group Containers")
            .join("2BUA8C4S2C.com.1password")
            .join("t")
            .join("agent.sock");
        out.push(SshAgentOption {
            id: "1password".into(),
            label: "1Password SSH Agent".into(),
            path: Some(onepass.display().to_string()),
            available: onepass.exists(),
            kind: "1password".into(),
        });

        let secretive = home
            .join("Library")
            .join("Containers")
            .join("com.maxgoedjen.Secretive.SecretAgent")
            .join("Data")
            .join("socket.ssh");
        out.push(SshAgentOption {
            id: "secretive".into(),
            label: "Secretive (Secure Enclave / Touch ID)".into(),
            path: Some(secretive.display().to_string()),
            available: secretive.exists(),
            kind: "hardware".into(),
        });
    }

    out.push(SshAgentOption {
        id: "none".into(),
        label: "Disabled (No SSH Agent)".into(),
        path: None,
        available: true,
        kind: "disabled".into(),
    });

    out
}

/// Resolve a host `identity_agent` setting into a concrete Unix socket path.
/// Returns `None` when disabled (`"none"`) or unavailable.
pub fn resolve_identity_agent_path(pref: Option<&str>) -> Option<PathBuf> {
    let trimmed = pref.map(str::trim).unwrap_or("");
    if trimmed.eq_ignore_ascii_case("none") {
        return None;
    }
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("auto")
        || trimmed.eq_ignore_ascii_case("macos")
    {
        return std::env::var("SSH_AUTH_SOCK")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
    }
    if trimmed.eq_ignore_ascii_case("1password") {
        return dirs::home_dir().map(|h| {
            h.join("Library")
                .join("Group Containers")
                .join("2BUA8C4S2C.com.1password")
                .join("t")
                .join("agent.sock")
        });
    }
    if trimmed.eq_ignore_ascii_case("secretive") {
        return dirs::home_dir().map(|h| {
            h.join("Library")
                .join("Containers")
                .join("com.maxgoedjen.Secretive.SecretAgent")
                .join("Data")
                .join("socket.ssh")
        });
    }
    Some(expand_tilde_path(trimmed))
}

// =========================================================================
// Local Docker & Kubernetes Container Discovery
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerTarget {
    pub id: String,
    /// `"docker"` | `"k8s"`
    pub runtime: String,
    pub name: String,
    pub namespace: Option<String>,
    pub container_name: Option<String>,
    #[serde(default)]
    pub containers: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    pub image: String,
    pub status: String,
    pub context: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeContextInfo {
    pub name: String,
    pub cluster: String,
    pub user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub is_current: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeContextsResult {
    pub kubectl_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_context: Option<String>,
    pub contexts: Vec<KubeContextInfo>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerDiscoveryResult {
    pub docker_available: bool,
    pub kubectl_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_kube_context: Option<String>,
    pub targets: Vec<ContainerTarget>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerExecRequest {
    /// `"docker"` | `"k8s"`
    pub runtime: String,
    /// Docker container ID/name OR Kubernetes pod name
    pub name: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub container_name: Option<String>,
    #[serde(default)]
    pub context: Option<String>,
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
    #[serde(default)]
    pub private_mode: bool,
}

fn default_cols() -> u16 {
    120
}
fn default_rows() -> u16 {
    34
}

pub(crate) fn is_cli_executable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: the NUL-terminated path is valid for the duration of access().
        unsafe { libc::access(path.as_ptr(), libc::X_OK) == 0 }
    }
    #[cfg(not(unix))]
    true
}

pub(crate) fn find_cli_binary(name: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    let candidates: Vec<String> = vec![
        format!("{name}.exe"),
        format!("{name}.cmd"),
        format!("{name}.bat"),
        name.to_string(),
    ];
    #[cfg(not(windows))]
    let candidates: Vec<String> = vec![name.to_string()];

    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            for cand_name in &candidates {
                let cand = dir.join(cand_name);
                if is_cli_executable(&cand) {
                    return Some(cand);
                }
            }
        }
    }
    #[cfg(not(windows))]
    for prefix in [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/Applications/Docker.app/Contents/Resources/bin",
    ] {
        let cand = Path::new(prefix).join(name);
        if is_cli_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

const MAX_DISCOVERY_PIPE_BYTES: usize = 16 * 1024 * 1024;

fn drain_bounded<R: Read>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = n.min(cap - out.len());
                    out.extend_from_slice(&chunk[..take]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

/// Runs a discovery CLI with dedicated stdout/stderr drain threads so outputs > 64 KiB
/// (e.g. large `kubectl get pods -A -o json` clusters) NEVER deadlock the OS pipe buffer.
pub(crate) fn run_command_bounded(
    bin: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<String, String> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn failed: {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        stdout_pipe
            .map(|r| drain_bounded(r, MAX_DISCOVERY_PIPE_BYTES))
            .unwrap_or_default()
    });
    let err_thread = std::thread::spawn(move || {
        stderr_pipe
            .map(|r| drain_bounded(r, 256 * 1024))
            .unwrap_or_default()
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err("timed out".to_string());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => break Err(format!("wait failed: {e}")),
        }
    };

    let stdout_bytes = out_thread.join().unwrap_or_default();
    let stderr_bytes = err_thread.join().unwrap_or_default();

    let st = status?;
    if st.success() {
        Ok(String::from_utf8_lossy(&stdout_bytes).to_string())
    } else {
        let err = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        Err(if err.is_empty() {
            format!("exited with {st}")
        } else {
            err
        })
    }
}

pub(crate) fn parse_kube_contexts_json(raw: &str) -> Result<KubeContextsResult, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid kubectl config JSON: {e}"))?;
    let current = val["current-context"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut contexts = Vec::new();
    if let Some(arr) = val["contexts"].as_array() {
        for item in arr.iter().take(100) {
            let name = item["name"].as_str().unwrap_or("").trim().to_string();
            if name.is_empty() {
                continue;
            }
            let ctx_obj = &item["context"];
            let cluster = ctx_obj["cluster"].as_str().unwrap_or("").trim().to_string();
            let user = ctx_obj["user"].as_str().unwrap_or("").trim().to_string();
            let namespace = ctx_obj["namespace"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let is_current = current.as_deref() == Some(name.as_str());
            contexts.push(KubeContextInfo {
                name,
                cluster,
                user,
                namespace,
                is_current,
            });
        }
    }
    contexts.sort_by(|a, b| b.is_current.cmp(&a.is_current).then(a.name.cmp(&b.name)));
    Ok(KubeContextsResult {
        kubectl_available: true,
        current_context: current,
        contexts,
        warnings: Vec::new(),
    })
}

/// Discover all kubeconfig contexts read-only via `kubectl config view -o json`.
pub fn list_kube_contexts() -> KubeContextsResult {
    let Some(bin) = find_cli_binary("kubectl") else {
        return KubeContextsResult {
            kubectl_available: false,
            current_context: None,
            contexts: Vec::new(),
            warnings: Vec::new(),
        };
    };
    match run_command_bounded(
        &bin,
        &["config", "view", "-o", "json"],
        Duration::from_secs(3),
    ) {
        Ok(stdout) => match parse_kube_contexts_json(&stdout) {
            Ok(res) => res,
            Err(e) => KubeContextsResult {
                kubectl_available: true,
                current_context: None,
                contexts: Vec::new(),
                warnings: vec![format!(
                    "Kubernetes config: {}",
                    crate::redact::redact_text(&e, &[]).redacted_text
                )],
            },
        },
        Err(e) => KubeContextsResult {
            kubectl_available: true,
            current_context: None,
            contexts: Vec::new(),
            warnings: vec![format!(
                "Kubernetes config: {}",
                crate::redact::redact_text(&e, &[]).redacted_text
            )],
        },
    }
}

pub(crate) fn parse_k8s_pods_json(raw: &str, context: Option<&str>) -> Vec<ContainerTarget> {
    let mut targets = Vec::new();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return targets;
    };
    let Some(items) = val["items"].as_array() else {
        return targets;
    };
    let ctx_owned = context.map(str::to_string);
    for pod in items.iter().take(120) {
        let pod_name = pod["metadata"]["name"].as_str().unwrap_or("").to_string();
        let ns = pod["metadata"]["namespace"]
            .as_str()
            .unwrap_or("default")
            .to_string();
        let phase = pod["status"]["phase"]
            .as_str()
            .unwrap_or("Running")
            .to_string();
        if pod_name.is_empty() {
            continue;
        }
        let containers_arr = pod["spec"]["containers"].as_array();
        let mut container_names = Vec::new();
        let mut ports = Vec::new();
        let mut first_image = String::new();
        if let Some(arr) = containers_arr {
            for (idx, c) in arr.iter().enumerate() {
                if let Some(cn) = c["name"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    container_names.push(cn.to_string());
                }
                if idx == 0 {
                    first_image = c["image"].as_str().unwrap_or("").to_string();
                }
                if let Some(ps) = c["ports"].as_array() {
                    for p in ps {
                        if let Some(cp) = p["containerPort"].as_u64()
                            && cp > 0
                            && cp <= u16::MAX as u64
                        {
                            let port_u16 = cp as u16;
                            if !ports.contains(&port_u16) {
                                ports.push(port_u16);
                            }
                        }
                    }
                }
            }
        }
        let cname = container_names.first().cloned();
        let id = match ctx_owned.as_deref() {
            Some(ctx) => format!("k8s:{ctx}:{ns}/{pod_name}"),
            None => format!("k8s:{ns}/{pod_name}"),
        };
        targets.push(ContainerTarget {
            id,
            runtime: "k8s".into(),
            name: pod_name,
            namespace: Some(ns),
            container_name: cname,
            containers: container_names,
            ports,
            image: first_image,
            status: phase,
            context: ctx_owned.clone(),
        });
    }
    targets
}

pub fn discover_containers() -> ContainerDiscoveryResult {
    discover_containers_with_context(None)
}

pub fn discover_containers_with_context(kube_context: Option<&str>) -> ContainerDiscoveryResult {
    let mut targets = Vec::new();
    let mut warnings = Vec::new();

    let docker_bin = find_cli_binary("docker");
    let docker_available = docker_bin.is_some();
    if let Some(ref bin) = docker_bin {
        match run_command_bounded(
            bin,
            &["ps", "--format", "{{json .}}"],
            Duration::from_secs(3),
        ) {
            Ok(stdout) => {
                for line in stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
                        let id = val["ID"].as_str().unwrap_or("").to_string();
                        let name = val["Names"].as_str().unwrap_or(&id).to_string();
                        let image = val["Image"].as_str().unwrap_or("").to_string();
                        let status = val["Status"].as_str().unwrap_or("running").to_string();
                        if !id.is_empty() {
                            targets.push(ContainerTarget {
                                id: format!("docker:{id}"),
                                runtime: "docker".into(),
                                name,
                                namespace: None,
                                container_name: Some(id),
                                containers: Vec::new(),
                                ports: Vec::new(),
                                image,
                                status,
                                context: None,
                            });
                        }
                    }
                }
            }
            Err(e) => warnings.push(format!(
                "Docker: {}",
                crate::redact::redact_text(&e, &[]).redacted_text
            )),
        }
    }

    let kubectl_bin = find_cli_binary("kubectl");
    let kubectl_available = kubectl_bin.is_some();
    let mut active_kube_context = None;
    let mut kube_context_invalid = false;
    let requested_ctx = match kube_context.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ctx) => match validate_safe_cli_token(ctx, "Kubernetes context") {
            Ok(safe) => Some(safe),
            Err(e) => {
                warnings.push(format!(
                    "Kubernetes: {}",
                    crate::redact::redact_text(&e.to_string(), &[]).redacted_text
                ));
                kube_context_invalid = true;
                None
            }
        },
        None => None,
    };
    if let Some(ref bin) = kubectl_bin
        && !kube_context_invalid
    {
        let resolved_ctx = requested_ctx.clone().or_else(|| {
            run_command_bounded(bin, &["config", "current-context"], Duration::from_secs(2))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
        active_kube_context = resolved_ctx.clone();

        let mut args: Vec<&str> = Vec::new();
        if let Some(ref ctx) = requested_ctx {
            args.push("--context");
            args.push(ctx.as_str());
        }
        args.extend([
            "get",
            "pods",
            "-A",
            "--field-selector=status.phase=Running",
            "-o",
            "json",
        ]);

        match run_command_bounded(bin, &args, Duration::from_secs(5)) {
            Ok(stdout) => {
                targets.extend(parse_k8s_pods_json(&stdout, resolved_ctx.as_deref()));
            }
            Err(e) => warnings.push(format!(
                "Kubernetes: {}",
                crate::redact::redact_text(&e, &[]).redacted_text
            )),
        }
    }

    ContainerDiscoveryResult {
        docker_available,
        kubectl_available,
        active_kube_context,
        targets,
        warnings,
    }
}

pub(crate) fn validate_safe_cli_token(val: &str, label: &str) -> FlipResult<String> {
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(FlipError::InvalidArgument(format!(
            "invalid {label}: {val}"
        )));
    }
    Ok(trimmed.to_string())
}

pub fn build_container_exec_command(
    req: &ContainerExecRequest,
) -> FlipResult<(String, Vec<String>, String)> {
    let shell_cmd = match req
        .shell
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(sh) => vec![validate_safe_cli_token(sh, "shell")?],
        None => vec![
            "sh".into(),
            "-c".into(),
            "command -v bash >/dev/null 2>&1 && exec bash || exec sh".into(),
        ],
    };

    match req.runtime.as_str() {
        "docker" => {
            let bin = find_cli_binary("docker")
                .ok_or_else(|| FlipError::NotFound("`docker` CLI not found in PATH".into()))?;
            let raw_target = req
                .container_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&req.name);
            let target = validate_safe_cli_token(raw_target, "Docker container target")?;
            let mut args = vec!["exec".into(), "-it".into(), target];
            args.extend(shell_cmd);
            Ok((
                bin.display().to_string(),
                args,
                format!("docker: {}", req.name),
            ))
        }
        "k8s" => {
            let bin = find_cli_binary("kubectl")
                .ok_or_else(|| FlipError::NotFound("`kubectl` CLI not found in PATH".into()))?;
            let pod = validate_safe_cli_token(&req.name, "Kubernetes pod name")?;
            let ns = match req
                .namespace
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw_ns) => validate_safe_cli_token(raw_ns, "Kubernetes namespace")?,
                None => "default".to_string(),
            };
            let mut args = vec![
                "exec".into(),
                "-it".into(),
                "-n".into(),
                ns.clone(),
                pod.clone(),
            ];
            if let Some(ctx) = req
                .context
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let safe_ctx = validate_safe_cli_token(ctx, "Kubernetes context")?;
                args.insert(0, safe_ctx);
                args.insert(0, "--context".into());
            }
            if let Some(c) = req
                .container_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let safe_c = validate_safe_cli_token(c, "Kubernetes container name")?;
                args.push("-c".into());
                args.push(safe_c);
            }
            args.push("--".into());
            args.extend(shell_cmd);
            Ok((bin.display().to_string(), args, format!("k8s: {ns}/{pod}")))
        }
        other => Err(FlipError::InvalidArgument(format!(
            "unsupported container runtime: {other}"
        ))),
    }
}

// =========================================================================
// Tailscale Peer Auto-Discovery (`tailscale status --json`)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TailscalePeer {
    pub id: String,
    pub host_name: String,
    pub dns_name: String,
    pub tailscale_ips: Vec<String>,
    pub os: String,
    pub online: bool,
    pub active: bool,
    pub is_self: bool,
    pub exit_node: bool,
    pub ssh_host_keys_present: bool,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TailscaleDiscoveryResult {
    pub tailscale_available: bool,
    pub backend_state: Option<String>,
    pub magic_dns_suffix: Option<String>,
    pub self_host: Option<String>,
    pub peers: Vec<TailscalePeer>,
    pub warnings: Vec<String>,
}

fn find_tailscale_binary() -> Option<PathBuf> {
    if let Some(bin) = find_cli_binary("tailscale") {
        return Some(bin);
    }
    let app_bin = Path::new("/Applications/Tailscale.app/Contents/MacOS/Tailscale");
    if app_bin.is_file() {
        return Some(app_bin.to_path_buf());
    }
    None
}

fn parse_tailscale_peer_node(
    key: &str,
    node: &serde_json::Value,
    is_self: bool,
) -> Option<TailscalePeer> {
    let host_name = node["HostName"].as_str().unwrap_or("").trim().to_string();
    let dns_name = node["DNSName"]
        .as_str()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_string();
    let tailscale_ips: Vec<String> = node["TailscaleIPs"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim))
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();

    if host_name.is_empty() && dns_name.is_empty() && tailscale_ips.is_empty() {
        return None;
    }

    let id = node["ID"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(key)
        .to_string();
    let os = node["OS"].as_str().unwrap_or("unknown").to_string();
    let online = node["Online"].as_bool().unwrap_or(is_self);
    let active = node["Active"].as_bool().unwrap_or(false);
    let exit_node = node["ExitNodeOption"].as_bool().unwrap_or(false)
        || node["ExitNode"].as_bool().unwrap_or(false);
    let ssh_host_keys_present = node["sshHostKeys"]
        .as_array()
        .is_some_and(|arr| !arr.is_empty());
    let tags: Vec<String> = node["Tags"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.strip_prefix("tag:").unwrap_or(s).to_string())
                .collect()
        })
        .unwrap_or_default();

    let display_host = if !host_name.is_empty() {
        host_name
    } else if !dns_name.is_empty() {
        dns_name.split('.').next().unwrap_or(&dns_name).to_string()
    } else {
        tailscale_ips[0].clone()
    };

    Some(TailscalePeer {
        id,
        host_name: display_host,
        dns_name,
        tailscale_ips,
        os,
        online,
        active,
        is_self,
        exit_node,
        ssh_host_keys_present,
        tags,
    })
}

pub fn parse_tailscale_status_json(raw: &str) -> FlipResult<TailscaleDiscoveryResult> {
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| FlipError::Storage(format!("failed to parse tailscale status JSON: {e}")))?;

    let backend_state = val["BackendState"].as_str().map(|s| s.to_string());
    let magic_dns_suffix = val["MagicDNSSuffix"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let mut warnings = Vec::new();
    if let Some(ref st) = backend_state
        && st != "Running"
    {
        warnings.push(format!(
            "Tailscale backend state is '{st}' (expected Running)."
        ));
    }

    let self_host = val["Self"]["HostName"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let mut peers = Vec::new();
    if let Some(peer_map) = val["Peer"].as_object() {
        for (k, node) in peer_map {
            if let Some(peer) = parse_tailscale_peer_node(k, node, false) {
                peers.push(peer);
            }
        }
    }

    // Sort online peers first, then active, then alphabetically by hostname
    peers.sort_by(|a, b| {
        b.online
            .cmp(&a.online)
            .then_with(|| b.active.cmp(&a.active))
            .then_with(|| a.host_name.to_lowercase().cmp(&b.host_name.to_lowercase()))
    });

    Ok(TailscaleDiscoveryResult {
        tailscale_available: true,
        backend_state,
        magic_dns_suffix,
        self_host,
        peers,
        warnings,
    })
}

pub fn discover_tailscale_peers() -> TailscaleDiscoveryResult {
    let Some(bin) = find_tailscale_binary() else {
        return TailscaleDiscoveryResult {
            tailscale_available: false,
            backend_state: None,
            magic_dns_suffix: None,
            self_host: None,
            peers: Vec::new(),
            warnings: Vec::new(),
        };
    };

    match run_command_bounded(&bin, &["status", "--json"], Duration::from_secs(3)) {
        Ok(stdout) => match parse_tailscale_status_json(&stdout) {
            Ok(res) => res,
            Err(e) => TailscaleDiscoveryResult {
                tailscale_available: true,
                backend_state: None,
                magic_dns_suffix: None,
                self_host: None,
                peers: Vec::new(),
                warnings: vec![format!("Tailscale: {e}")],
            },
        },
        Err(e) => TailscaleDiscoveryResult {
            tailscale_available: true,
            backend_state: None,
            magic_dns_suffix: None,
            self_host: None,
            peers: Vec::new(),
            warnings: vec![format!("Tailscale: {e}")],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_agent_resolver_handles_none_and_custom_paths() {
        assert!(resolve_identity_agent_path(Some("none")).is_none());
        let custom = resolve_identity_agent_path(Some("/tmp/custom-agent.sock")).unwrap();
        assert_eq!(custom, PathBuf::from("/tmp/custom-agent.sock"));
        let agents = discover_ssh_agents();
        assert!(agents.iter().any(|a| a.id == "auto"));
        assert!(agents.iter().any(|a| a.id == "none"));
    }

    #[test]
    fn container_exec_rejects_flag_injection_names() {
        let bad = ContainerExecRequest {
            runtime: "docker".into(),
            name: "--privileged".into(),
            namespace: None,
            container_name: None,
            context: None,
            shell: None,
            cols: 80,
            rows: 24,
            private_mode: false,
        };
        assert!(build_container_exec_command(&bad).is_err());

        let bad_ns = ContainerExecRequest {
            runtime: "k8s".into(),
            name: "web-0".into(),
            namespace: Some("--token=evil".into()),
            container_name: None,
            context: None,
            shell: None,
            cols: 80,
            rows: 24,
            private_mode: false,
        };
        assert!(build_container_exec_command(&bad_ns).is_err());
    }

    #[test]
    fn bounded_command_drains_large_stdout_above_pipe_buffer_without_deadlock() {
        let out = run_command_bounded(
            Path::new("/bin/sh"),
            &["-c", "head -c 200000 /dev/zero | tr '\\0' 'A'"],
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(out.len(), 200_000);
    }

    #[test]
    fn tailscale_status_json_parser_sorts_online_first_and_extracts_metadata() {
        let sample = r#"{
            "BackendState": "Running",
            "MagicDNSSuffix": "tailnet-1234.ts.net",
            "Self": { "HostName": "macbook-pro", "Online": true, "TailscaleIPs": ["100.64.0.1"] },
            "Peer": {
                "nodekey:offline": {
                    "ID": "n2",
                    "HostName": "archive-box",
                    "DNSName": "archive-box.tailnet-1234.ts.net.",
                    "TailscaleIPs": ["100.64.0.22"],
                    "OS": "linux",
                    "Online": false,
                    "Active": false
                },
                "nodekey:prod": {
                    "ID": "n1",
                    "HostName": "prod-gateway",
                    "DNSName": "prod-gateway.tailnet-1234.ts.net.",
                    "TailscaleIPs": ["100.64.0.10", "fd7a:115c:a1e0::10"],
                    "OS": "linux",
                    "Online": true,
                    "Active": true,
                    "ExitNodeOption": true,
                    "Tags": ["tag:prod", "tag:ssh"],
                    "sshHostKeys": ["ssh-ed25519 AAAA..."]
                }
            }
        }"#;
        let res = parse_tailscale_status_json(sample).unwrap();
        assert!(res.tailscale_available);
        assert_eq!(res.backend_state.as_deref(), Some("Running"));
        assert_eq!(res.magic_dns_suffix.as_deref(), Some("tailnet-1234.ts.net"));
        assert_eq!(res.self_host.as_deref(), Some("macbook-pro"));
        assert!(res.warnings.is_empty());
        assert_eq!(res.peers.len(), 2);
        assert_eq!(res.peers[0].host_name, "prod-gateway");
        assert!(res.peers[0].online);
        assert!(res.peers[0].ssh_host_keys_present);
        assert!(res.peers[0].exit_node);
        assert_eq!(res.peers[0].tags, vec!["prod", "ssh"]);
        assert_eq!(res.peers[0].dns_name, "prod-gateway.tailnet-1234.ts.net");
        assert_eq!(res.peers[1].host_name, "archive-box");
        assert!(!res.peers[1].online);
    }

    #[test]
    fn kube_contexts_and_pods_parsers_extract_multi_context_containers_and_ports() {
        let cfg_json = r#"{
            "current-context": "prod-eks",
            "contexts": [
                { "name": "staging-gke", "context": { "cluster": "gke-stg", "user": "ops", "namespace": "apps" } },
                { "name": "prod-eks", "context": { "cluster": "eks-prod", "user": "sre" } }
            ]
        }"#;
        let ctxs = parse_kube_contexts_json(cfg_json).unwrap();
        assert!(ctxs.kubectl_available);
        assert_eq!(ctxs.current_context.as_deref(), Some("prod-eks"));
        assert_eq!(ctxs.contexts.len(), 2);
        assert_eq!(ctxs.contexts[0].name, "prod-eks");
        assert!(ctxs.contexts[0].is_current);
        assert_eq!(ctxs.contexts[1].name, "staging-gke");
        assert_eq!(ctxs.contexts[1].namespace.as_deref(), Some("apps"));

        let pods_json = r#"{
            "items": [
                {
                    "metadata": { "name": "api-7f9b", "namespace": "payments" },
                    "status": { "phase": "Running" },
                    "spec": {
                        "containers": [
                            { "name": "app", "image": "acme/api:v2", "ports": [{ "containerPort": 8080 }, { "containerPort": 9090 }] },
                            { "name": "envoy", "image": "envoyproxy/envoy:v1", "ports": [{ "containerPort": 8080 }, { "containerPort": 15000 }] }
                        ]
                    }
                }
            ]
        }"#;
        let pods = parse_k8s_pods_json(pods_json, Some("prod-eks"));
        assert_eq!(pods.len(), 1);
        assert_eq!(pods[0].context.as_deref(), Some("prod-eks"));
        assert_eq!(pods[0].containers, vec!["app", "envoy"]);
        assert_eq!(pods[0].ports, vec![8080, 9090, 15000]);
    }

    #[test]
    fn discover_containers_rejects_invalid_kube_context_without_falling_back() {
        let res = discover_containers_with_context(Some("--kubeconfig=/etc/passwd"));
        assert!(res.active_kube_context.is_none());
        assert!(res.targets.iter().all(|t| t.runtime != "k8s"));
        assert!(
            res.warnings
                .iter()
                .any(|w| w.contains("invalid Kubernetes context")),
            "expected invalid context warning, got: {:?}",
            res.warnings
        );
    }
}
