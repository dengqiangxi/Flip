use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh::client;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, broadcast, watch};
use tokio::task::JoinHandle;

use crate::error::{FlipError, FlipResult};
use crate::ssh::client::{
    FlipSshHandler, HandleProbeOutcome, JumpChainGuard, PromptRequester, RemoteForwardTable,
    RemoteForwardTarget, SshConnectContext, probe_ssh_handle_alive, resolve_connect_target,
};
use crate::ssh::pool::{PooledSshLease, SshTransportPool};
use crate::ssh::types::{ConnectionLogEntry, SshConnectRequest};
use crate::store::entities::PortForwardRuleRecord;
use crate::store::{Store, new_uuid_v7};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PfRuntimeStatus {
    Stopped,
    Starting,
    Running,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortForwardState {
    pub rule_id: String,
    pub host_id: String,
    pub rule_type: String,
    pub bind_address: String,
    pub bound_port: Option<u16>,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
    pub status: PfRuntimeStatus,
    pub non_loopback_warning: bool,
    pub active_connections: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub error: Option<String>,
}

/// Ownership of the SSH handle backing a running port-forward rule (v0.6.1 P1-05).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PfHandleOwnership {
    /// Dedicated SSH handle opened exclusively by a persistent PF rule: MUST disconnect on stop.
    Owned,
    /// Borrowed SSH handle from an active terminal session: NEVER disconnect the handle on stop!
    Borrowed {
        session_id: String,
        ssh_conn_epoch: u64,
    },
}

/// Snapshot of an active session-scoped temporary loopback forward (v0.6.1 P1-05 & P2-03).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EphemeralForwardInfo {
    pub rule_id: String,
    pub session_id: String,
    pub ssh_conn_epoch: u64,
    pub host_id: Option<String>,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
    pub active_connections: u64,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PfHealthOutcome {
    Alive,
    NotRunning,
    TaskFinished,
    ZombieTimeout,
    Dead(String),
}

struct RunningRule {
    host_id: String,
    state: Mutex<PortForwardState>,
    shutdown: Arc<Notify>,
    active_conn_cancel: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    /// Dedicated or borrowed SSH handle depending on `ownership`.
    ssh_handle: Arc<client::Handle<FlipSshHandler>>,
    /// Ownership of the SSH handle backing a running port-forward rule.
    ownership: PfHandleOwnership,
    /// Optional pooled SSH transport lease held by persistent rules (released on stop without killing shared tabs).
    _pool_lease: Option<Arc<PooledSshLease>>,
    ephemeral: bool,
    created_at_ms: u64,
    _chain_guard: Option<Arc<JumpChainGuard>>,
    remote_forwards: RemoteForwardTable,
    remote_bound_port: Option<u32>,
    bind_address: String,
    socks5_auth: Option<(String, Zeroizing<String>)>,
    active_conns: Arc<AtomicU64>,
    bytes_tx: Arc<AtomicU64>,
    bytes_rx: Arc<AtomicU64>,
}

pub fn is_loopback_bind(addr: &str) -> bool {
    let trimmed = addr.trim();
    trimmed.is_empty()
        || trimmed == "127.0.0.1"
        || trimmed == "::1"
        || trimmed.eq_ignore_ascii_case("localhost")
}

/// Normalize and validate remote host for ephemeral terminal loopback forwards (v0.6.1 §4.4).
/// Accepts ONLY `127.0.0.1`, `localhost`, `0.0.0.0`, `::1`, `[::1]`, `::`, or `[::]`; rejects all other targets.
pub fn normalize_ephemeral_remote_loopback_host(raw: &str) -> FlipResult<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "127.0.0.1" | "localhost" | "0.0.0.0" => Ok("127.0.0.1".to_string()),
        "::1" | "[::1]" | "::" | "[::]" => Ok("::1".to_string()),
        _ => Err(FlipError::PolicyDenied {
            code: "PF_EPHEMERAL_NON_LOOPBACK_DENIED".into(),
            stage: "port_forward".into(),
            message: format!(
                "Temporary terminal forwarding only permits loopback targets (127.0.0.1 / localhost / 0.0.0.0 / ::1); rejected '{raw}'."
            ),
        }),
    }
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
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Manages Local (`direct-tcpip`), Remote (`forward-tcpip`), and Dynamic (self-implemented
/// RFC 1928 CONNECT-only SOCKS5 server) port forwarding rules (§6.9 / E1.7),
/// plus session-scoped borrowed ephemeral loopback forwards (v0.6.1 P1-05).
pub struct PortForwardManager {
    running: Mutex<HashMap<String, Arc<RunningRule>>>,
    /// Rule IDs suspended by unexpected host disconnect / network drop, eligible for Stage 3 recovery (v0.3 M1).
    suspended_by_host: Mutex<HashMap<String, HashSet<String>>>,
    /// In-memory SOCKS5 auth remembered only across unexpected suspend -> recovery (zeroized on drop).
    suspended_socks5_auth: Mutex<HashMap<String, (String, Zeroizing<String>)>>,
    /// Rule IDs explicitly stopped by the user; prevents Stage 3 recovery from resurrecting them.
    user_stopped: Mutex<HashSet<String>>,
    ssh_pool: Mutex<Arc<SshTransportPool>>,
    events_tx: broadcast::Sender<PortForwardState>,
}

impl Default for PortForwardManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PortForwardManager {
    pub fn new() -> Self {
        let (events_tx, _) = broadcast::channel(256);
        Self {
            running: Mutex::new(HashMap::new()),
            suspended_by_host: Mutex::new(HashMap::new()),
            suspended_socks5_auth: Mutex::new(HashMap::new()),
            user_stopped: Mutex::new(HashSet::new()),
            ssh_pool: Mutex::new(Arc::new(SshTransportPool::new())),
            events_tx,
        }
    }

    pub fn set_transport_pool(&self, pool: Arc<SshTransportPool>) {
        *self.ssh_pool.lock().unwrap() = pool;
    }

    pub fn transport_pool(&self) -> Arc<SshTransportPool> {
        Arc::clone(&self.ssh_pool.lock().unwrap())
    }

    pub fn subscribe_states(&self) -> broadcast::Receiver<PortForwardState> {
        self.events_tx.subscribe()
    }

    /// List runtime states of persistent (non-ephemeral) port-forward rules.
    pub fn list_states(&self) -> Vec<PortForwardState> {
        self.running
            .lock()
            .unwrap()
            .values()
            .filter(|r| !r.ephemeral)
            .map(|r| snapshot_rule_state(r))
            .collect()
    }

    /// List active ephemeral loopback forwards strictly belonging to `session_id` (v0.6.1 P2-03).
    pub fn list_ephemeral_forwards_for_session(
        &self,
        session_id: &str,
    ) -> Vec<EphemeralForwardInfo> {
        let mut items: Vec<EphemeralForwardInfo> = self
            .running
            .lock()
            .unwrap()
            .values()
            .filter_map(|r| {
                if !r.ephemeral {
                    return None;
                }
                let PfHandleOwnership::Borrowed {
                    session_id: ref sid,
                    ssh_conn_epoch,
                } = r.ownership
                else {
                    return None;
                };
                if sid != session_id {
                    return None;
                }
                let st = snapshot_rule_state(r);
                Some(EphemeralForwardInfo {
                    rule_id: st.rule_id,
                    session_id: sid.clone(),
                    ssh_conn_epoch,
                    host_id: if r.host_id.is_empty() {
                        None
                    } else {
                        Some(r.host_id.clone())
                    },
                    local_port: st.bound_port.unwrap_or(0),
                    remote_host: st.target_host.unwrap_or_else(|| "127.0.0.1".into()),
                    remote_port: st.target_port.unwrap_or(0),
                    active_connections: st.active_connections,
                    created_at_ms: r.created_at_ms,
                })
            })
            .collect();
        items.sort_by_key(|x| x.created_at_ms);
        items
    }

    /// Start or reuse a session-scoped temporary loopback forward borrowing an active SSH handle (v0.6.1 P1-05).
    /// - Strictly binds `127.0.0.1:0` locally;
    /// - Strictly restricts remote target to loopback (`127.0.0.1`/`localhost`/`0.0.0.0`/`::1`);
    /// - Reuse key is strictly `(session_id, ssh_conn_epoch, normalized_remote_host, remote_port)`;
    /// - Never writes to SQLite and is excluded from sleep/wake automatic recovery;
    /// - Stopping it NEVER disconnects the borrowed terminal SSH handle.
    pub async fn start_ephemeral_local_forward(
        &self,
        session_id: String,
        ssh_conn_epoch: u64,
        host_id: Option<String>,
        ssh_handle: Arc<client::Handle<FlipSshHandler>>,
        remote_host: &str,
        remote_port: u16,
    ) -> FlipResult<EphemeralForwardInfo> {
        if ssh_conn_epoch == 0 {
            return Err(FlipError::InvalidArgument(
                "SSH session is not connected yet".into(),
            ));
        }
        if remote_port == 0 {
            return Err(FlipError::InvalidArgument(
                "remote port must be between 1 and 65535".into(),
            ));
        }
        if ssh_handle.is_closed() {
            return Err(FlipError::SshProtocol {
                stage: "port_forward".into(),
                message: "SSH session connection is closed".into(),
            });
        }
        let normalized_remote = normalize_ephemeral_remote_loopback_host(remote_host)?;

        // Check reuse strictly keyed by (session_id, ssh_conn_epoch, normalized_remote, remote_port)
        {
            let guard = self.running.lock().unwrap();
            for rt in guard.values() {
                if !rt.ephemeral {
                    continue;
                }
                if let PfHandleOwnership::Borrowed {
                    session_id: ref sid,
                    ssh_conn_epoch: ep,
                } = rt.ownership
                    && sid == &session_id
                    && ep == ssh_conn_epoch
                    && !rt.ssh_handle.is_closed()
                    && rt.task.as_ref().is_none_or(|t| !t.is_finished())
                {
                    let st = snapshot_rule_state(rt);
                    if st.target_host.as_deref() == Some(normalized_remote.as_str())
                        && st.target_port == Some(remote_port)
                        && let Some(local_port) = st.bound_port
                    {
                        return Ok(EphemeralForwardInfo {
                            rule_id: st.rule_id,
                            session_id,
                            ssh_conn_epoch,
                            host_id: if rt.host_id.is_empty() {
                                None
                            } else {
                                Some(rt.host_id.clone())
                            },
                            local_port,
                            remote_host: normalized_remote,
                            remote_port,
                            active_connections: st.active_connections,
                            created_at_ms: rt.created_at_ms,
                        });
                    }
                }
            }
        }

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| {
            FlipError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to bind local 127.0.0.1:0 for temporary forward: {e}"),
            ))
        })?;
        let actual_port = listener.local_addr()?.port();
        let shutdown = Arc::new(Notify::new());
        let (active_conn_cancel, _) = watch::channel(false);
        let active_conns = Arc::new(AtomicU64::new(0));
        let bytes_tx = Arc::new(AtomicU64::new(0));
        let bytes_rx = Arc::new(AtomicU64::new(0));

        let h = Arc::clone(&ssh_handle);
        let sd = Arc::clone(&shutdown);
        let cancel_tx_accept = active_conn_cancel.clone();
        let ac = Arc::clone(&active_conns);
        let tx_cnt = Arc::clone(&bytes_tx);
        let rx_cnt = Arc::clone(&bytes_rx);
        let th_outer = normalized_remote.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = sd.notified() => break,
                    accepted = listener.accept() => {
                        let Ok((mut client_tcp, peer)) = accepted else { break };
                        let ssh = Arc::clone(&h);
                        let th = th_outer.clone();
                        let ac2 = Arc::clone(&ac);
                        let tx2 = Arc::clone(&tx_cnt);
                        let rx2 = Arc::clone(&rx_cnt);
                        let mut cancel_rx = cancel_tx_accept.subscribe();
                        tokio::spawn(async move {
                            ac2.fetch_add(1, Ordering::Relaxed);
                            let ch_res = tokio::select! {
                                _ = wait_cancelled(&mut cancel_rx) => None,
                                res = ssh.channel_open_direct_tcpip(
                                    th,
                                    remote_port as u32,
                                    peer.ip().to_string(),
                                    peer.port() as u32,
                                ) => res.ok(),
                            };
                            if let Some(ch) = ch_res {
                                let mut stream = ch.into_stream();
                                tokio::select! {
                                    _ = wait_cancelled(&mut cancel_rx) => {}
                                    copied = tokio::io::copy_bidirectional(&mut client_tcp, &mut stream) => {
                                        if let Ok((up, dn)) = copied {
                                            tx2.fetch_add(up, Ordering::Relaxed);
                                            rx2.fetch_add(dn, Ordering::Relaxed);
                                        }
                                    }
                                }
                            }
                            ac2.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                }
            }
        });

        let rule_id = format!("epf-{}", new_uuid_v7());
        let created_at_ms = now_unix_ms();
        let host_id_str = host_id.clone().unwrap_or_default();
        let st = PortForwardState {
            rule_id: rule_id.clone(),
            host_id: host_id_str.clone(),
            rule_type: "local".into(),
            bind_address: "127.0.0.1".into(),
            bound_port: Some(actual_port),
            target_host: Some(normalized_remote.clone()),
            target_port: Some(remote_port),
            status: PfRuntimeStatus::Running,
            non_loopback_warning: false,
            active_connections: 0,
            bytes_tx: 0,
            bytes_rx: 0,
            error: None,
        };

        let runtime = Arc::new(RunningRule {
            host_id: host_id_str,
            state: Mutex::new(st),
            shutdown,
            active_conn_cancel,
            task: Some(task),
            ssh_handle,
            ownership: PfHandleOwnership::Borrowed {
                session_id: session_id.clone(),
                ssh_conn_epoch,
            },
            _pool_lease: None,
            ephemeral: true,
            created_at_ms,
            _chain_guard: None,
            remote_forwards: Arc::new(Mutex::new(HashMap::new())),
            remote_bound_port: None,
            bind_address: "127.0.0.1".into(),
            socks5_auth: None,
            active_conns,
            bytes_tx,
            bytes_rx,
        });

        {
            let mut guard = self.running.lock().unwrap();
            for rt in guard.values() {
                if !rt.ephemeral {
                    continue;
                }
                if let PfHandleOwnership::Borrowed {
                    session_id: ref sid,
                    ssh_conn_epoch: ep,
                } = rt.ownership
                    && sid == &session_id
                    && ep == ssh_conn_epoch
                    && !rt.ssh_handle.is_closed()
                    && rt.task.as_ref().is_none_or(|t| !t.is_finished())
                {
                    let st = snapshot_rule_state(rt);
                    if st.target_host.as_deref() == Some(normalized_remote.as_str())
                        && st.target_port == Some(remote_port)
                        && let Some(local_port) = st.bound_port
                    {
                        runtime.shutdown.notify_waiters();
                        let _ = runtime.active_conn_cancel.send(true);
                        if let Some(ref t) = runtime.task {
                            t.abort();
                        }
                        return Ok(EphemeralForwardInfo {
                            rule_id: st.rule_id,
                            session_id,
                            ssh_conn_epoch,
                            host_id: if rt.host_id.is_empty() {
                                None
                            } else {
                                Some(rt.host_id.clone())
                            },
                            local_port,
                            remote_host: normalized_remote,
                            remote_port,
                            active_connections: st.active_connections,
                            created_at_ms: rt.created_at_ms,
                        });
                    }
                }
            }
            guard.insert(rule_id.clone(), runtime);
        }

        Ok(EphemeralForwardInfo {
            rule_id,
            session_id,
            ssh_conn_epoch,
            host_id,
            local_port: actual_port,
            remote_host: normalized_remote,
            remote_port,
            active_connections: 0,
            created_at_ms,
        })
    }

    /// Stop a single ephemeral forward by `rule_id` without disconnecting the borrowed SSH session.
    /// Returns the owning `session_id` if an ephemeral forward was stopped.
    pub async fn stop_ephemeral_local_forward(&self, rule_id: &str) -> FlipResult<Option<String>> {
        let owner_session_id = {
            let guard = self.running.lock().unwrap();
            let Some(rt) = guard.get(rule_id) else {
                return Ok(None);
            };
            if !rt.ephemeral {
                return Err(FlipError::InvalidArgument(
                    "target rule is not an ephemeral temporary forward".into(),
                ));
            }
            match &rt.ownership {
                PfHandleOwnership::Borrowed { session_id, .. } => Some(session_id.clone()),
                PfHandleOwnership::Owned => None,
            }
        };
        let _ = self.stop_rule_internal(rule_id, None).await?;
        Ok(owner_session_id)
    }

    /// Stop all ephemeral forwards belonging strictly to `session_id` (v0.6.1 P1-05).
    /// Never affects persistent rules or ephemeral forwards belonging to sibling sessions on the same host.
    pub async fn stop_ephemeral_rules_for_session(
        &self,
        session_id: &str,
        reason: &str,
    ) -> Vec<String> {
        let ids: Vec<String> = self
            .running
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(id, r)| {
                if !r.ephemeral {
                    return None;
                }
                match &r.ownership {
                    PfHandleOwnership::Borrowed {
                        session_id: sid, ..
                    } if sid == session_id => Some(id.clone()),
                    _ => None,
                }
            })
            .collect();
        for id in &ids {
            let _ = self.stop_rule_internal(id, Some(reason.to_string())).await;
        }
        ids
    }

    /// Stop any ephemeral forwards belonging to `session_id` whose `ssh_conn_epoch` differs from `current_epoch`.
    pub async fn stop_ephemeral_rules_for_session_stale_epochs(
        &self,
        session_id: &str,
        current_epoch: u64,
        reason: &str,
    ) -> Vec<String> {
        let ids: Vec<String> = self
            .running
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(id, r)| {
                if !r.ephemeral {
                    return None;
                }
                match &r.ownership {
                    PfHandleOwnership::Borrowed {
                        session_id: sid,
                        ssh_conn_epoch,
                    } if sid == session_id && *ssh_conn_epoch != current_epoch => Some(id.clone()),
                    _ => None,
                }
            })
            .collect();
        for id in &ids {
            let _ = self.stop_rule_internal(id, Some(reason.to_string())).await;
        }
        ids
    }

    pub async fn start_rule(
        &self,
        store: Arc<Store>,
        rule: PortForwardRuleRecord,
        connect_override: Option<SshConnectRequest>,
        socks5_auth: Option<(String, String)>,
        request_prompt: PromptRequester,
    ) -> FlipResult<PortForwardState> {
        // Stop existing runtime if already active without flagging as user-stopped
        let _ = self.stop_rule_internal(&rule.id, None).await;
        let stored_socks5_auth = socks5_auth
            .as_ref()
            .map(|(u, p)| (u.clone(), Zeroizing::new(p.clone())));

        let req = connect_override.unwrap_or_else(|| SshConnectRequest {
            host_id: Some(rule.host_id.clone()),
            enable_shell_integration: false,
            ..Default::default()
        });
        let target = resolve_connect_target(&store, &req)?;

        let ctx = Arc::new(SshConnectContext {
            session_id: format!("pf-{}", rule.id),
            store: Arc::clone(&store),
            request_prompt,
            emit_log: Arc::new(|_e: ConnectionLogEntry| {}),
            emit_stage: Arc::new(|_| {}),
            cancel: Arc::new(Notify::new()),
        });
        let pool = self.transport_pool();
        let lease = Arc::new(pool.acquire_or_connect(ctx, target).await?);
        let ssh_handle = Arc::clone(lease.handle());
        let chain_guard = lease.chain_guard().cloned();
        let remote_forwards = lease.remote_forwards().clone();

        let bind_addr = if rule.bind_address.trim().is_empty() {
            "127.0.0.1".to_string()
        } else {
            rule.bind_address.trim().to_string()
        };
        let non_loopback_warning = !is_loopback_bind(&bind_addr);
        let shutdown = Arc::new(Notify::new());
        let (active_conn_cancel, _) = watch::channel(false);
        let active_conns = Arc::new(AtomicU64::new(0));
        let bytes_tx = Arc::new(AtomicU64::new(0));
        let bytes_rx = Arc::new(AtomicU64::new(0));

        let (bound_port, task, remote_bound_port): (u16, Option<JoinHandle<()>>, Option<u32>) =
            match rule.rule_type.as_str() {
                "local" => {
                    let target_host = rule.target_host.clone().ok_or_else(|| {
                        FlipError::InvalidArgument("local forward requires targetHost".into())
                    })?;
                    let target_port = rule.target_port.ok_or_else(|| {
                        FlipError::InvalidArgument("local forward requires targetPort".into())
                    })?;
                    let listener = TcpListener::bind((bind_addr.as_str(), rule.local_port))
                        .await
                        .map_err(|e| {
                            FlipError::Io(std::io::Error::new(
                                e.kind(),
                                format!("failed to bind {bind_addr}:{}: {e}", rule.local_port),
                            ))
                        })?;
                    let actual_port = listener.local_addr()?.port();
                    let h = Arc::clone(&ssh_handle);
                    let sd = Arc::clone(&shutdown);
                    let cancel_tx_accept = active_conn_cancel.clone();
                    let ac = Arc::clone(&active_conns);
                    let tx_cnt = Arc::clone(&bytes_tx);
                    let rx_cnt = Arc::clone(&bytes_rx);

                    let handle = tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = sd.notified() => break,
                                accepted = listener.accept() => {
                                    let Ok((mut client_tcp, peer)) = accepted else { break };
                                    let ssh = Arc::clone(&h);
                                    let th = target_host.clone();
                                    let ac2 = Arc::clone(&ac);
                                    let tx2 = Arc::clone(&tx_cnt);
                                    let rx2 = Arc::clone(&rx_cnt);
                                    let mut cancel_rx = cancel_tx_accept.subscribe();
                                    tokio::spawn(async move {
                                        ac2.fetch_add(1, Ordering::Relaxed);
                                        let ch_res = tokio::select! {
                                            _ = wait_cancelled(&mut cancel_rx) => None,
                                            res = ssh.channel_open_direct_tcpip(
                                                th,
                                                target_port as u32,
                                                peer.ip().to_string(),
                                                peer.port() as u32,
                                            ) => res.ok(),
                                        };
                                        if let Some(ch) = ch_res {
                                            let mut stream = ch.into_stream();
                                            tokio::select! {
                                                _ = wait_cancelled(&mut cancel_rx) => {}
                                                copied = tokio::io::copy_bidirectional(&mut client_tcp, &mut stream) => {
                                                    if let Ok((up, dn)) = copied {
                                                        tx2.fetch_add(up, Ordering::Relaxed);
                                                        rx2.fetch_add(dn, Ordering::Relaxed);
                                                    }
                                                }
                                            }
                                        }
                                        ac2.fetch_sub(1, Ordering::Relaxed);
                                    });
                                }
                            }
                        }
                    });
                    (actual_port, Some(handle), None)
                }
                "remote" => {
                    let target_host = rule.target_host.clone().ok_or_else(|| {
                        FlipError::InvalidArgument("remote forward requires targetHost".into())
                    })?;
                    let target_port = rule.target_port.ok_or_else(|| {
                        FlipError::InvalidArgument("remote forward requires targetPort".into())
                    })?;
                    let actual_port = ssh_handle
                        .tcpip_forward(&bind_addr, rule.local_port as u32)
                        .await
                        .map_err(|e| FlipError::SshProtocol {
                            stage: "port_forward".into(),
                            message: format!(
                                "remote tcpip_forward on {bind_addr}:{} failed (check remote GatewayPorts/AllowTcpForwarding): {e}",
                                rule.local_port
                            ),
                        })?;
                    let eff_port = if actual_port == 0 {
                        rule.local_port as u32
                    } else {
                        actual_port
                    };
                    remote_forwards.lock().unwrap().insert(
                        eff_port,
                        RemoteForwardTarget {
                            host: target_host,
                            port: target_port,
                            active_conns: Arc::clone(&active_conns),
                            bytes_tx: Arc::clone(&bytes_tx),
                            bytes_rx: Arc::clone(&bytes_rx),
                        },
                    );
                    (eff_port as u16, None, Some(eff_port))
                }
                "dynamic" => {
                    let listener = TcpListener::bind((bind_addr.as_str(), rule.local_port))
                        .await
                        .map_err(|e| {
                            FlipError::Io(std::io::Error::new(
                                e.kind(),
                                format!(
                                    "failed to bind SOCKS5 {bind_addr}:{}: {e}",
                                    rule.local_port
                                ),
                            ))
                        })?;
                    let actual_port = listener.local_addr()?.port();
                    let h = Arc::clone(&ssh_handle);
                    let sd = Arc::clone(&shutdown);
                    let cancel_tx_accept = active_conn_cancel.clone();
                    let ac = Arc::clone(&active_conns);
                    let tx_cnt = Arc::clone(&bytes_tx);
                    let rx_cnt = Arc::clone(&bytes_rx);

                    let handle = tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = sd.notified() => break,
                                accepted = listener.accept() => {
                                    let Ok((mut client_tcp, _)) = accepted else { break };
                                    let ssh = Arc::clone(&h);
                                    let auth_cfg = socks5_auth.clone();
                                    let ac2 = Arc::clone(&ac);
                                    let tx2 = Arc::clone(&tx_cnt);
                                    let rx2 = Arc::clone(&rx_cnt);
                                    let mut cancel_rx = cancel_tx_accept.subscribe();
                                    tokio::spawn(async move {
                                        ac2.fetch_add(1, Ordering::Relaxed);
                                        tokio::select! {
                                            _ = wait_cancelled(&mut cancel_rx) => {}
                                            res = handle_socks5_client(&mut client_tcp, ssh, auth_cfg.as_ref()) => {
                                                if let Ok((up, dn)) = res {
                                                    tx2.fetch_add(up, Ordering::Relaxed);
                                                    rx2.fetch_add(dn, Ordering::Relaxed);
                                                }
                                            }
                                        }
                                        ac2.fetch_sub(1, Ordering::Relaxed);
                                    });
                                }
                            }
                        }
                    });
                    (actual_port, Some(handle), None)
                }
                other => {
                    return Err(FlipError::InvalidArgument(format!(
                        "unsupported port forward type: {other}"
                    )));
                }
            };

        let st = PortForwardState {
            rule_id: rule.id.clone(),
            host_id: rule.host_id.clone(),
            rule_type: rule.rule_type.clone(),
            bind_address: bind_addr.clone(),
            bound_port: Some(bound_port),
            target_host: rule.target_host,
            target_port: rule.target_port,
            status: PfRuntimeStatus::Running,
            non_loopback_warning,
            active_connections: 0,
            bytes_tx: 0,
            bytes_rx: 0,
            error: None,
        };

        let host_id_key = rule.host_id.clone();
        let rule_id_key = rule.id.clone();
        let runtime = Arc::new(RunningRule {
            host_id: rule.host_id,
            state: Mutex::new(st.clone()),
            shutdown,
            active_conn_cancel,
            task,
            ssh_handle,
            ownership: PfHandleOwnership::Owned,
            _pool_lease: Some(lease),
            ephemeral: false,
            created_at_ms: now_unix_ms(),
            _chain_guard: chain_guard,
            remote_forwards,
            remote_bound_port,
            bind_address: bind_addr,
            socks5_auth: stored_socks5_auth,
            active_conns,
            bytes_tx,
            bytes_rx,
        });
        self.running.lock().unwrap().insert(rule.id, runtime);
        self.user_stopped.lock().unwrap().remove(&rule_id_key);
        self.suspended_socks5_auth
            .lock()
            .unwrap()
            .remove(&rule_id_key);
        if let Some(set) = self.suspended_by_host.lock().unwrap().get_mut(&host_id_key) {
            set.remove(&rule_id_key);
        }
        let _ = self.events_tx.send(st.clone());
        Ok(st)
    }

    async fn stop_rule_internal(
        &self,
        rule_id: &str,
        reason: Option<String>,
    ) -> FlipResult<Option<PortForwardState>> {
        let removed = self.running.lock().unwrap().remove(rule_id);
        let Some(rt) = removed else {
            return Ok(None);
        };
        rt.shutdown.notify_waiters();
        let _ = rt.active_conn_cancel.send(true);
        if let Some(ref t) = rt.task {
            t.abort();
        }
        if let Some(rport) = rt.remote_bound_port {
            rt.remote_forwards.lock().unwrap().remove(&rport);
            let _ = tokio::time::timeout(
                Duration::from_millis(800),
                rt.ssh_handle.cancel_tcpip_forward(&rt.bind_address, rport),
            )
            .await;
        }
        // CRITICAL (v0.6.1 P1-05): Only disconnect SSH handle when Owned AND NOT backed by a pooled lease.
        // Pooled leases release cleanly on Drop (lingering or staying alive while sibling tabs/SFTP use it);
        // Borrowed handles belong to a live terminal session and MUST NEVER be disconnected here!
        if matches!(rt.ownership, PfHandleOwnership::Owned) && rt._pool_lease.is_none() {
            let _ = tokio::time::timeout(
                Duration::from_millis(800),
                rt.ssh_handle.disconnect(
                    russh::Disconnect::ByApplication,
                    "port forward stopped",
                    "en",
                ),
            )
            .await;
        }
        if let Some(ref lease) = rt._pool_lease {
            if reason.is_some() {
                lease.invalidate_transport();
            }
            lease.release_now();
        }

        let mut st = snapshot_rule_state(&rt);
        st.status = if reason.is_some() {
            PfRuntimeStatus::Error
        } else {
            PfRuntimeStatus::Stopped
        };
        st.error = reason;
        if !rt.ephemeral {
            let _ = self.events_tx.send(st.clone());
        }
        Ok(Some(st))
    }

    /// Explicitly stop a rule on user action (marks `user_stopped` so wake recovery will NOT resurrect it).
    pub async fn stop_rule_user(&self, rule_id: &str) -> FlipResult<Option<PortForwardState>> {
        let is_ephemeral = self
            .running
            .lock()
            .unwrap()
            .get(rule_id)
            .is_some_and(|r| r.ephemeral);
        if !is_ephemeral {
            self.user_stopped
                .lock()
                .unwrap()
                .insert(rule_id.to_string());
            self.suspended_socks5_auth.lock().unwrap().remove(rule_id);
            for set in self.suspended_by_host.lock().unwrap().values_mut() {
                set.remove(rule_id);
            }
        }
        self.stop_rule_internal(rule_id, None).await
    }

    pub async fn stop_rule(
        &self,
        rule_id: &str,
        reason: Option<String>,
    ) -> FlipResult<Option<PortForwardState>> {
        if reason.is_none() {
            return self.stop_rule_user(rule_id).await;
        }
        self.stop_rule_internal(rule_id, reason).await
    }

    /// Stop all running persistent rules for `host_id` due to an unexpected disconnect / network drop,
    /// recording them in `suspended_by_host` so Stage 3 of recovery can automatically restart them (v0.3 M1).
    /// Ephemeral borrowed rules are strictly excluded from automatic recovery (v0.6.1 P1-05).
    pub async fn suspend_rules_for_host(&self, host_id: &str, reason: &str) -> Vec<String> {
        let targets: Vec<(String, Option<(String, Zeroizing<String>)>)> = {
            let guard = self.running.lock().unwrap();
            guard
                .iter()
                .filter(|(_, r)| !r.ephemeral && r.host_id == host_id)
                .map(|(id, r)| (id.clone(), r.socks5_auth.clone()))
                .collect()
        };
        let mut suspended_ids = Vec::with_capacity(targets.len());
        if !targets.is_empty() {
            let mut by_host = self.suspended_by_host.lock().unwrap();
            let entry = by_host.entry(host_id.to_string()).or_default();
            let mut auth_cache = self.suspended_socks5_auth.lock().unwrap();
            for (id, auth) in &targets {
                entry.insert(id.clone());
                if let Some(a) = auth {
                    auth_cache.insert(id.clone(), a.clone());
                }
                suspended_ids.push(id.clone());
            }
        }
        for (id, _) in targets {
            let _ = self.stop_rule_internal(&id, Some(reason.to_string())).await;
        }
        suspended_ids
    }

    /// Suspend a single unhealthy persistent rule (e.g. detected by `probe_rule_health`) before recovery restarts it.
    /// Ephemeral borrowed rules are strictly excluded from automatic recovery (v0.6.1 P1-05).
    pub async fn suspend_rule(
        &self,
        rule_id: &str,
        reason: &str,
    ) -> Option<(String, Option<(String, String)>)> {
        let meta = {
            let guard = self.running.lock().unwrap();
            guard.get(rule_id).and_then(|r| {
                if r.ephemeral {
                    None
                } else {
                    Some((r.host_id.clone(), r.socks5_auth.clone()))
                }
            })
        };
        if let Some((host_id, auth)) = meta {
            self.suspended_by_host
                .lock()
                .unwrap()
                .entry(host_id.clone())
                .or_default()
                .insert(rule_id.to_string());
            if let Some(ref a) = auth {
                self.suspended_socks5_auth
                    .lock()
                    .unwrap()
                    .insert(rule_id.to_string(), a.clone());
            }
            let _ = self
                .stop_rule_internal(rule_id, Some(reason.to_string()))
                .await;
            return Some((host_id, auth.map(|(u, p)| (u, p.to_string()))));
        }
        None
    }

    pub fn suspended_rule_ids_for_host(&self, host_id: &str) -> Vec<String> {
        self.suspended_by_host
            .lock()
            .unwrap()
            .get(host_id)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn suspended_host_ids(&self) -> Vec<String> {
        self.suspended_by_host
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, s)| !s.is_empty())
            .map(|(h, _)| h.clone())
            .collect()
    }

    pub fn take_suspended_socks5_auth(&self, rule_id: &str) -> Option<(String, String)> {
        self.suspended_socks5_auth
            .lock()
            .unwrap()
            .get(rule_id)
            .map(|(u, p)| (u.clone(), p.to_string()))
    }

    pub fn is_user_stopped(&self, rule_id: &str) -> bool {
        self.user_stopped.lock().unwrap().contains(rule_id)
    }

    /// Actively probe whether a running port-forward rule's SSH transport AND accept task are healthy (v0.3 M1).
    pub async fn probe_rule_health(&self, rule_id: &str, timeout: Duration) -> PfHealthOutcome {
        let rt = match self.running.lock().unwrap().get(rule_id).cloned() {
            Some(r) => r,
            None => return PfHealthOutcome::NotRunning,
        };
        if let Some(ref task) = rt.task
            && task.is_finished()
        {
            return PfHealthOutcome::TaskFinished;
        }
        match probe_ssh_handle_alive(&rt.ssh_handle, timeout).await {
            HandleProbeOutcome::Alive => PfHealthOutcome::Alive,
            HandleProbeOutcome::ZombieTimeout => PfHealthOutcome::ZombieTimeout,
            HandleProbeOutcome::Dead(e) => PfHealthOutcome::Dead(e),
        }
    }

    /// Automatically stop all running persistent rules belonging to a host when the user closes its last session (§6.9).
    /// Clears any suspended recovery entries for that host.
    pub async fn stop_rules_for_host(&self, host_id: &str, reason: &str) {
        if let Some(removed_set) = self.suspended_by_host.lock().unwrap().remove(host_id) {
            let mut auth_cache = self.suspended_socks5_auth.lock().unwrap();
            for rid in removed_set {
                auth_cache.remove(&rid);
            }
        }
        let ids: Vec<String> = self
            .running
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, r)| !r.ephemeral && r.host_id == host_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            let _ = self.stop_rule_internal(&id, Some(reason.to_string())).await;
        }
    }

    pub async fn stop_all(&self) {
        self.suspended_by_host.lock().unwrap().clear();
        self.suspended_socks5_auth.lock().unwrap().clear();
        let ids: Vec<String> = self.running.lock().unwrap().keys().cloned().collect();
        for id in ids {
            let _ = self.stop_rule_internal(&id, None).await;
        }
    }
}

fn snapshot_rule_state(rt: &RunningRule) -> PortForwardState {
    let mut st = rt.state.lock().unwrap().clone();
    st.active_connections = rt.active_conns.load(Ordering::Relaxed);
    st.bytes_tx = rt.bytes_tx.load(Ordering::Relaxed);
    st.bytes_rx = rt.bytes_rx.load(Ordering::Relaxed);
    st
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

/// Self-implemented RFC 1928 CONNECT-only SOCKS5 server over SSH `direct-tcpip` (§6.9 / E1.7).
/// Supports no-auth (0x00) and RFC 1929 username/password (0x02); rejects BIND (0x02) & UDP (0x03).
async fn handle_socks5_client(
    client: &mut TcpStream,
    ssh_handle: Arc<client::Handle<FlipSshHandler>>,
    expected_auth: Option<&(String, String)>,
) -> FlipResult<(u64, u64)> {
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(FlipError::InvalidArgument("invalid SOCKS5 version".into()));
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    client.read_exact(&mut methods).await?;

    if let Some((exp_u, exp_p)) = expected_auth {
        if !methods.contains(&0x02) {
            client.write_all(&[0x05, 0xff]).await?;
            return Err(FlipError::SshAuthFailed {
                stage: "port_forward".into(),
                message: "SOCKS5 client lacks username/password auth".into(),
            });
        }
        client.write_all(&[0x05, 0x02]).await?;
        let mut ver_ulen = [0u8; 2];
        client.read_exact(&mut ver_ulen).await?;
        if ver_ulen[0] != 0x01 {
            client.write_all(&[0x01, 0x01]).await?;
            return Err(FlipError::SshAuthFailed {
                stage: "port_forward".into(),
                message: "invalid RFC 1929 auth subnegotiation version".into(),
            });
        }
        let mut u = vec![0u8; ver_ulen[1] as usize];
        client.read_exact(&mut u).await?;
        let mut plen = [0u8; 1];
        client.read_exact(&mut plen).await?;
        let mut p = Zeroizing::new(vec![0u8; plen[0] as usize]);
        client.read_exact(p.as_mut_slice()).await?;
        let u_ok = constant_time_eq(&u, exp_u.as_bytes());
        let p_ok = constant_time_eq(p.as_slice(), exp_p.as_bytes());
        if u_ok && p_ok {
            client.write_all(&[0x01, 0x00]).await?;
        } else {
            client.write_all(&[0x01, 0x01]).await?;
            return Err(FlipError::SshAuthFailed {
                stage: "port_forward".into(),
                message: "SOCKS5 authentication failed".into(),
            });
        }
    } else if methods.contains(&0x00) {
        client.write_all(&[0x05, 0x00]).await?;
    } else {
        client.write_all(&[0x05, 0xff]).await?;
        return Err(FlipError::InvalidArgument(
            "no acceptable SOCKS5 auth method".into(),
        ));
    }

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Err(FlipError::InvalidArgument(
            "invalid SOCKS5 request version".into(),
        ));
    }
    // Strictly reject BIND (0x02) and UDP ASSOCIATE (0x03) with reply 0x07 (Command not supported)
    if req[1] != 0x01 {
        client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Err(FlipError::InvalidArgument(format!(
            "SOCKS5 command {} not supported (CONNECT only)",
            req[1]
        )));
    }

    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            client.read_exact(&mut dom).await?;
            String::from_utf8(dom)
                .map_err(|_| FlipError::InvalidArgument("invalid SOCKS5 domain UTF-8".into()))?
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        _ => {
            client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Err(FlipError::InvalidArgument("unsupported SOCKS5 ATYP".into()));
        }
    };

    let mut port_b = [0u8; 2];
    client.read_exact(&mut port_b).await?;
    let port = u16::from_be_bytes(port_b);

    let channel = match ssh_handle
        .channel_open_direct_tcpip(host, port as u32, "127.0.0.1", 0)
        .await
    {
        Ok(ch) => ch,
        Err(e) => {
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(FlipError::SshProtocol {
                stage: "port_forward".into(),
                message: format!("SOCKS5 direct-tcpip failed: {e}"),
            });
        }
    };

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await?;
    let mut ch_stream = channel.into_stream();
    let (up, dn) = tokio::io::copy_bidirectional(client, &mut ch_stream).await?;
    Ok((up, dn))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_bind_detection_flags_public_interfaces() {
        assert!(is_loopback_bind("127.0.0.1"));
        assert!(is_loopback_bind("::1"));
        assert!(is_loopback_bind("localhost"));
        assert!(!is_loopback_bind("0.0.0.0"));
        assert!(!is_loopback_bind("192.168.1.5"));
        assert!(constant_time_eq(b"secret123", b"secret123"));
        assert!(!constant_time_eq(b"secret123", b"secret124"));
        assert!(!constant_time_eq(b"secret123", b"secret12"));
    }
}
