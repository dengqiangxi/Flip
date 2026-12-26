use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore};

use crate::error::{FlipError, FlipResult};
use crate::ssh::client::{
    SshConnectContext, make_non_interactive_tofu_prompt_requester, open_ssh_authenticated_handle,
    resolve_connect_target,
};
use crate::ssh::types::SshConnectRequest;
use crate::store::Store;

const MAX_CONCURRENT_TCP_PROBES: usize = 16;
const MIN_PROBE_TIMEOUT_MS: u64 = 500;
const MAX_PROBE_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_PROBE_TIMEOUT_MS: u64 = 2_500;
const BANNER_READ_TIMEOUT_MS: u64 = 600;
const AUTH_TEST_TIMEOUT_SECS: u64 = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostTcpProbeResult {
    pub host_id: String,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub ssh_banner: Option<String>,
    pub via: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostTestConnectionRequest {
    #[serde(default)]
    pub host_id: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub host_chain_id: Option<String>,
    #[serde(default)]
    pub proxy_command: Option<String>,
    #[serde(default)]
    pub verify_auth: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostTestConnectionResult {
    pub ok: bool,
    pub tcp_ok: bool,
    pub tcp_latency_ms: Option<u64>,
    pub ssh_banner: Option<String>,
    pub auth_checked: bool,
    pub auth_ok: bool,
    pub total_latency_ms: u64,
    pub via: Option<String>,
    pub stage: String,
    pub detail: String,
}

struct TcpProbeOutcome {
    reachable: bool,
    latency_ms: Option<u64>,
    ssh_banner: Option<String>,
    error: Option<String>,
}

async fn probe_tcp_and_banner(address: &str, port: u16, timeout_ms: u64) -> TcpProbeOutcome {
    let addr = address.trim();
    if addr.is_empty() {
        return TcpProbeOutcome {
            reachable: false,
            latency_ms: None,
            ssh_banner: None,
            error: Some("empty host address".into()),
        };
    }
    let start = Instant::now();
    let timeout = Duration::from_millis(timeout_ms);
    let stream = match tokio::time::timeout(timeout, TcpStream::connect((addr, port))).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return TcpProbeOutcome {
                reachable: false,
                latency_ms: None,
                ssh_banner: None,
                error: Some(e.to_string()),
            };
        }
        Err(_) => {
            return TcpProbeOutcome {
                reachable: false,
                latency_ms: None,
                ssh_banner: None,
                error: Some(format!("timed out after {timeout_ms}ms")),
            };
        }
    };
    let latency_ms = start.elapsed().as_millis().max(1) as u64;

    // Best-effort peek of the SSH identification string (RFC 4253 §4.2) without blocking long.
    let mut stream = stream;
    let mut buf = [0u8; 192];
    let banner = match tokio::time::timeout(
        Duration::from_millis(BANNER_READ_TIMEOUT_MS),
        stream.read(&mut buf),
    )
    .await
    {
        Ok(Ok(n)) if n > 0 => {
            let text = String::from_utf8_lossy(&buf[..n]);
            text.lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(|line| {
                    if line.len() > 96 {
                        format!("{}…", &line[..96])
                    } else {
                        line.to_string()
                    }
                })
        }
        _ => None,
    };
    drop(stream);

    TcpProbeOutcome {
        reachable: true,
        latency_ms: Some(latency_ms),
        ssh_banner: banner,
        error: None,
    }
}

fn resolve_probe_endpoint_for_saved_host(
    store: &Store,
    host_id: &str,
) -> Result<(String, u16, String), String> {
    let cfg = store
        .resolve_merged_host_config(host_id)
        .map_err(|e| e.to_string())?;
    if let Some(ref chain_id) = cfg.host_chain_id
        && let Ok(chain) = store.get_host_chain(chain_id)
        && let Some(first_hop_id) = chain.hop_host_ids.first()
        && let Ok(hop_cfg) = store.resolve_merged_host_config(first_hop_id)
    {
        return Ok((
            hop_cfg.address,
            hop_cfg.port,
            format!("jump:{}", hop_cfg.label),
        ));
    }
    if let Some(ref proxy) = cfg.proxy {
        return Ok((
            proxy.host.clone(),
            proxy.port,
            format!("proxy:{:?}", proxy.proxy_type).to_ascii_lowercase(),
        ));
    }
    if cfg
        .proxy_command
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Err("proxy_command".into());
    }
    Ok((cfg.address, cfg.port, "direct".into()))
}

/// Concurrently probe TCP reachability & SSH banner for a list of saved host IDs.
pub async fn probe_hosts_tcp(
    store: Arc<Store>,
    host_ids: Vec<String>,
    timeout_ms: Option<u64>,
) -> Vec<HostTcpProbeResult> {
    let effective_timeout = timeout_ms
        .unwrap_or(DEFAULT_PROBE_TIMEOUT_MS)
        .clamp(MIN_PROBE_TIMEOUT_MS, MAX_PROBE_TIMEOUT_MS);
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_PROBES));
    let mut set = tokio::task::JoinSet::new();

    for (idx, host_id) in host_ids.into_iter().enumerate() {
        let store = Arc::clone(&store);
        let sem = Arc::clone(&sem);
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let result = match resolve_probe_endpoint_for_saved_host(&store, &host_id) {
                Ok((addr, port, via)) => {
                    let out = probe_tcp_and_banner(&addr, port, effective_timeout).await;
                    HostTcpProbeResult {
                        host_id,
                        reachable: out.reachable,
                        latency_ms: out.latency_ms,
                        ssh_banner: out.ssh_banner,
                        via: Some(via),
                        error: out.error,
                    }
                }
                Err(code) if code == "proxy_command" => HostTcpProbeResult {
                    host_id,
                    reachable: false,
                    latency_ms: None,
                    ssh_banner: None,
                    via: Some("proxy_command".into()),
                    error: Some("ProxyCommand host (TCP probe skipped)".into()),
                },
                Err(err) => HostTcpProbeResult {
                    host_id,
                    reachable: false,
                    latency_ms: None,
                    ssh_banner: None,
                    via: None,
                    error: Some(err),
                },
            };
            (idx, result)
        });
    }

    let mut collected = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            collected.push(item);
        }
    }
    collected.sort_by_key(|(idx, _)| *idx);
    collected.into_iter().map(|(_, res)| res).collect()
}

/// Test a saved or draft host connection (TCP + SSH banner, plus optional non-interactive SSH auth test).
pub async fn test_host_connection(
    store: Arc<Store>,
    req: HostTestConnectionRequest,
) -> FlipResult<HostTestConnectionResult> {
    let overall_start = Instant::now();
    let timeout_ms = 4_000u64;

    // Resolve TCP probe target from saved host OR draft fields
    let (tcp_target, has_proxy_command) = if let Some(ref hid) = req.host_id {
        match resolve_probe_endpoint_for_saved_host(&store, hid) {
            Ok((addr, port, via)) => (Some((addr, port, via)), false),
            Err(code) if code == "proxy_command" => (None, true),
            Err(err) => {
                return Err(FlipError::NotFound(err));
            }
        }
    } else {
        let addr = req.address.as_deref().unwrap_or("").trim().to_string();
        if addr.is_empty() {
            return Err(FlipError::InvalidArgument(
                "address is required to test connection".into(),
            ));
        }
        let port = req.port.unwrap_or(22);
        if req
            .proxy_command
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            (None, true)
        } else if let Some(ref cid) = req.host_chain_id
            && let Ok(chain) = store.get_host_chain(cid)
            && let Some(first_hop_id) = chain.hop_host_ids.first()
            && let Ok(hop_cfg) = store.resolve_merged_host_config(first_hop_id)
        {
            (
                Some((
                    hop_cfg.address,
                    hop_cfg.port,
                    format!("jump:{}", hop_cfg.label),
                )),
                false,
            )
        } else {
            (Some((addr, port, "direct".into())), false)
        }
    };

    let (tcp_ok, tcp_latency_ms, ssh_banner, via, tcp_err) =
        if let Some((addr, port, via_str)) = tcp_target {
            let out = probe_tcp_and_banner(&addr, port, timeout_ms).await;
            (
                out.reachable,
                out.latency_ms,
                out.ssh_banner,
                Some(via_str),
                out.error,
            )
        } else {
            (
                false,
                None,
                None,
                Some("proxy_command".into()),
                Some("ProxyCommand configured".into()),
            )
        };

    if !has_proxy_command && !tcp_ok {
        return Ok(HostTestConnectionResult {
            ok: false,
            tcp_ok: false,
            tcp_latency_ms: None,
            ssh_banner: None,
            auth_checked: false,
            auth_ok: false,
            total_latency_ms: overall_start.elapsed().as_millis().max(1) as u64,
            via,
            stage: "tcp".into(),
            detail: tcp_err.unwrap_or_else(|| "TCP connection failed".into()),
        });
    }

    // Optional full non-interactive SSH authentication check for saved hosts
    if req.verify_auth
        && let Some(ref hid) = req.host_id
    {
        let target = resolve_connect_target(
            &store,
            &SshConnectRequest {
                host_id: Some(hid.clone()),
                enable_shell_integration: false,
                ..Default::default()
            },
        );
        match target {
            Ok(resolved) => {
                let ctx = Arc::new(SshConnectContext {
                    session_id: format!("probe-{}", hid),
                    store: Arc::clone(&store),
                    request_prompt: make_non_interactive_tofu_prompt_requester(),
                    emit_log: Arc::new(|_| {}),
                    emit_stage: Arc::new(|_| {}),
                    cancel: Arc::new(Notify::new()),
                });
                let auth_res = tokio::time::timeout(
                    Duration::from_secs(AUTH_TEST_TIMEOUT_SECS),
                    open_ssh_authenticated_handle(ctx, resolved),
                )
                .await;
                let total_ms = overall_start.elapsed().as_millis().max(1) as u64;
                match auth_res {
                    Ok(Ok(mut authed)) => {
                        let _ = authed
                            .handle
                            .disconnect(
                                russh::Disconnect::ByApplication,
                                "flip connection test",
                                "en",
                            )
                            .await;
                        if let Some(cg) = authed.chain_guard.take() {
                            cg.teardown_now();
                        }
                        let banner_note = ssh_banner
                            .as_deref()
                            .map(|b| format!(" · {b}"))
                            .unwrap_or_default();
                        return Ok(HostTestConnectionResult {
                            ok: true,
                            tcp_ok: true,
                            tcp_latency_ms,
                            ssh_banner,
                            auth_checked: true,
                            auth_ok: true,
                            total_latency_ms: total_ms,
                            via,
                            stage: "done".into(),
                            detail: format!("SSH auth verified ({total_ms}ms){banner_note}"),
                        });
                    }
                    Ok(Err(err)) => {
                        return Ok(HostTestConnectionResult {
                            ok: false,
                            tcp_ok,
                            tcp_latency_ms,
                            ssh_banner,
                            auth_checked: true,
                            auth_ok: false,
                            total_latency_ms: total_ms,
                            via,
                            stage: "auth".into(),
                            detail: format!(
                                "{} · SSH auth: {}",
                                tcp_latency_ms
                                    .map(|ms| format!("TCP {ms}ms"))
                                    .unwrap_or_else(|| "ProxyCommand".into()),
                                err
                            ),
                        });
                    }
                    Err(_) => {
                        return Ok(HostTestConnectionResult {
                            ok: false,
                            tcp_ok,
                            tcp_latency_ms,
                            ssh_banner,
                            auth_checked: true,
                            auth_ok: false,
                            total_latency_ms: total_ms,
                            via,
                            stage: "auth".into(),
                            detail: format!(
                                "SSH handshake/auth timed out after {AUTH_TEST_TIMEOUT_SECS}s"
                            ),
                        });
                    }
                }
            }
            Err(err) => {
                let total_ms = overall_start.elapsed().as_millis().max(1) as u64;
                return Ok(HostTestConnectionResult {
                    ok: tcp_ok,
                    tcp_ok,
                    tcp_latency_ms,
                    ssh_banner,
                    auth_checked: false,
                    auth_ok: false,
                    total_latency_ms: total_ms,
                    via,
                    stage: "banner".into(),
                    detail: format!("TCP OK · auth check skipped: {err}"),
                });
            }
        }
    }

    let total_ms = overall_start.elapsed().as_millis().max(1) as u64;
    let detail = if has_proxy_command {
        "ProxyCommand host: save first to verify full SSH handshake".into()
    } else if let Some(ref b) = ssh_banner {
        format!("TCP {}ms · {b}", tcp_latency_ms.unwrap_or(total_ms))
    } else {
        format!(
            "TCP reachable ({}ms, no SSH banner)",
            tcp_latency_ms.unwrap_or(total_ms)
        )
    };
    Ok(HostTestConnectionResult {
        ok: tcp_ok,
        tcp_ok,
        tcp_latency_ms,
        ssh_banner,
        auth_checked: false,
        auth_ok: false,
        total_latency_ms: total_ms,
        via,
        stage: "banner".into(),
        detail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn probe_tcp_reads_ssh_banner_and_latency() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.write_all(b"SSH-2.0-OpenSSH_9.7 FlipTest\r\n").await;
                let _ = sock.shutdown().await;
            }
        });

        let out = probe_tcp_and_banner("127.0.0.1", port, 2000).await;
        server.await.unwrap();
        assert!(out.reachable);
        assert!(out.latency_ms.is_some());
        assert_eq!(
            out.ssh_banner.as_deref(),
            Some("SSH-2.0-OpenSSH_9.7 FlipTest")
        );
    }

    #[tokio::test]
    async fn probe_tcp_reports_unreachable_closed_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let out = probe_tcp_and_banner("127.0.0.1", port, 1000).await;
        assert!(!out.reachable);
        assert!(out.error.is_some());
    }
}
