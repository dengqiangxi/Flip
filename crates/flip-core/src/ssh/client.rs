use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use russh::client::{self, AuthResult, ChannelOpenHandle, KeyboardInteractiveAuthResponse, Msg};
use russh::keys::agent::client::AgentClient;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, MethodKind, MethodSet};
use ssh_key::{Certificate, HashAlg, PublicKey};
use tokio::net::TcpStream;
use tokio::sync::{Notify, oneshot};
use zeroize::Zeroizing;

use crate::discovery::resolve_identity_agent_path;
use crate::error::{FlipError, FlipResult};
use crate::ssh::known_hosts::{
    LayeredHostKeyDecision, default_system_known_hosts_path, persist_accepted_host_key,
    verify_host_key_layered,
};
use crate::ssh::pool::{PooledSshLease, SshTransportPool};
use crate::ssh::proxy::{SshTransportStream, connect_transport};
use crate::ssh::types::{
    AuthPromptKind, AuthPromptRequest, AuthPromptResponse, ConnectionLogEntry, ConnectionStage,
    KbdIntPromptItem, SshConnectRequest, parse_quick_connect, redact_sensitive,
};
use crate::store::entities::{ProxyConfig, SshKeyRecord};
use crate::store::{Store, new_uuid_v7, now_iso_utc};

#[cfg(unix)]
async fn open_agent(path: &Path) -> std::io::Result<tokio::net::UnixStream> {
    tokio::net::UnixStream::connect(path).await
}

#[cfg(windows)]
async fn open_agent(
    path: &Path,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    // Never follow a remote UNC path or forward to an unrelated local pipe.
    if !is_agent_path(path) {
        return Err(std::io::Error::other(
            "Only the local Windows OpenSSH agent is supported",
        ));
    }
    tokio::net::windows::named_pipe::ClientOptions::new().open(path)
}

#[cfg(windows)]
const WINDOWS_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

#[cfg(windows)]
fn is_agent_path(path: &Path) -> bool {
    path.as_os_str() == std::ffi::OsStr::new(WINDOWS_AGENT_PIPE)
}

#[cfg(unix)]
fn is_agent_path(path: &Path) -> bool {
    path.exists()
}

/// Safe upper bound on blind `ssh-agent` public-key attempts when `identities_only=false`
/// so excessive agent keys do not prematurely trigger OpenSSH `MaxAuthTries` (default 6).
const MAX_BLIND_AGENT_ATTEMPTS: usize = 4;
const CONNECT_TIMEOUT_SECS: u64 = 15;

/// Terminal reset sequence emitted on SSH disconnect so mouse/alt-screen/bracketed-paste
/// never leave the local xterm pane in a corrupted mode (§6.4).
pub const DISCONNECT_RESET_SEQ: &[u8] = b"\x1b[?47l\x1b[?1000l\x1b[?25h\x1b[39m\x1b[49m\x1b[?2004l";

/// Sentinel error marker emitted when non-interactive background recovery encounters an
/// interactive prompt (password / 2FA / passphrase / host-key confirmation), preventing
/// concurrent authentication modal storms during sleep/wake recovery (v0.3 M1).
pub const RECOVERY_NEEDS_MANUAL_AUTH: &str = "RECOVERY_NEEDS_MANUAL_AUTH";

/// Result of actively probing an existing `russh` SSH client handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandleProbeOutcome {
    Alive,
    ZombieTimeout,
    Dead(String),
}

/// Strictly probe whether an existing `russh` handle is still alive over the wire.
///
/// Guards against the `russh 0.66.2` `Handle::send_ping()` pitfall where dropping the
/// internal response channel during disconnect returns `Ok(())`: we ALWAYS wrap `send_ping()`
/// in a bounded timeout AND re-verify `!handle.is_closed()` immediately afterward.
pub async fn probe_ssh_handle_alive(
    handle: &client::Handle<FlipSshHandler>,
    timeout: Duration,
) -> HandleProbeOutcome {
    if handle.is_closed() {
        return HandleProbeOutcome::Dead("ssh handle closed".into());
    }
    match tokio::time::timeout(timeout, handle.send_ping()).await {
        Err(_) => HandleProbeOutcome::ZombieTimeout,
        Ok(Err(e)) => HandleProbeOutcome::Dead(e.to_string()),
        Ok(Ok(())) => {
            if handle.is_closed() {
                HandleProbeOutcome::Dead("ssh handle closed during ping".into())
            } else {
                HandleProbeOutcome::Alive
            }
        }
    }
}

/// Create a non-interactive `PromptRequester` for automatic wake/network recovery.
/// Any password, keyboard-interactive 2FA, passphrase, or host-key prompt is rejected
/// immediately with `RECOVERY_NEEDS_MANUAL_AUTH` so the UI surfaces a single manual
/// "Authenticate & Reconnect" action instead of overlapping modals.
pub fn make_non_interactive_prompt_requester() -> PromptRequester {
    make_non_interactive_prompt_requester_inner(false)
}

/// Create a non-interactive `PromptRequester` with GUI-only Trust-On-First-Use (TOFU / `accept-new`)
/// enabled for **brand-new unseen** host keys (`AuthPromptKind::Fingerprint` ONLY).
///
/// Security invariants preserved:
/// - `@revoked` keys are hard-denied before `prompt()` is ever called.
/// - Changed host keys (`AuthPromptKind::FingerprintChanged`) are ALWAYS rejected (`RECOVERY_NEEDS_MANUAL_AUTH`).
/// - Passwords, 2FA, passphrases, and interactive auth are ALWAYS rejected (`RECOVERY_NEEDS_MANUAL_AUTH`).
/// - Accepted first-time keys are immediately persisted to `known_hosts` with `replace_existing: false`.
pub fn make_non_interactive_tofu_prompt_requester() -> PromptRequester {
    make_non_interactive_prompt_requester_inner(true)
}

fn make_non_interactive_prompt_requester_inner(accept_new_host_keys: bool) -> PromptRequester {
    Arc::new(
        move |req: AuthPromptRequest, responder: oneshot::Sender<AuthPromptResponse>| {
            if accept_new_host_keys && matches!(&req.kind, AuthPromptKind::Fingerprint { .. }) {
                let _ = responder.send(AuthPromptResponse::HostKeyDecision {
                    accept: true,
                    replace_existing: false,
                });
                return Ok(());
            }
            let kind_desc = match &req.kind {
                AuthPromptKind::Password { .. } => "password required",
                AuthPromptKind::KeyboardInteractive { .. } => "2FA / keyboard-interactive required",
                AuthPromptKind::RequestPassphrase { .. } => "SSH key passphrase required",
                AuthPromptKind::Fingerprint { .. } => "new host key verification required",
                AuthPromptKind::FingerprintChanged { .. } => {
                    "host key changed; manual verification required"
                }
                AuthPromptKind::Identity { .. } => "SSH username/identity selection required",
                AuthPromptKind::ChooseKey { .. } => "SSH key selection required",
                AuthPromptKind::AuthInteractive { .. } => "interactive SSH authentication required",
            };
            Err(FlipError::SshAuthFailed {
                stage: "recovery_non_interactive".into(),
                message: format!("{RECOVERY_NEEDS_MANUAL_AUTH}: {kind_desc}"),
            })
        },
    )
}

#[derive(Clone)]
pub struct ResolvedConnectTarget {
    pub host_id: Option<String>,
    pub label: String,
    pub address: String,
    pub port: u16,
    pub host_key_alias: Option<String>,
    pub username: Option<String>,
    pub stored_password: Option<Zeroizing<String>>,
    pub explicit_key_id: Option<String>,
    pub identities_only: bool,
    pub agent_forwarding: bool,
    pub strict_host_key_checking: bool,
    pub sync_system_known_hosts: bool,
    pub proxy: Option<ProxyConfig>,
    pub proxy_command: Option<String>,
    pub proxy_password: Option<Zeroizing<String>>,
    pub keepalive_interval_secs: u32,
    pub keepalive_count_max: u32,
    pub auto_reconnect: bool,
    pub env_variables: Vec<(String, String)>,
    pub startup_snippet_id: Option<String>,
    pub host_chain_id: Option<String>,
    /// Internal transport override for jump-host chaining (`127.0.0.1:ephemeral_port`).
    /// Host key verification ALWAYS uses logical `host_key_alias` / `address:port`, never this endpoint (§6.8).
    pub dial_endpoint: Option<(String, u16)>,
    pub enable_shell_integration: bool,
    pub system_known_hosts_path: Option<PathBuf>,
    pub agent_sock_path: Option<PathBuf>,
    pub private_mode: bool,
    pub multiplexing_enabled: bool,
    pub tmux_attach: Option<flip_primitives::tmux::TmuxAttachConfig>,
    pub host_tmux_config: Option<crate::store::entities::TmuxHostConfig>,
    /// Connect-time frozen `ConnectionIdentitySnapshot` hash for saved hosts (CR P1-03).
    pub connection_identity_hash: Option<String>,
}

/// Active jump-host hop runtime kept alive for the lifetime of the final-hop SSH connection.
/// Uses in-memory `direct-tcpip` channels rather than loopback TCP listeners so no local port is
/// ever exposed to other host processes.
struct JumpHopGuard {
    handle: Arc<client::Handle<FlipSshHandler>>,
}

/// Holds all intermediate jump-host hops and tears them down cleanly in reverse order on drop (§6.8).
pub struct JumpChainGuard {
    hops: Mutex<Vec<JumpHopGuard>>,
}

impl JumpChainGuard {
    pub fn hop_count(&self) -> usize {
        self.hops.lock().unwrap().len()
    }

    pub fn teardown_now(&self) {
        let mut hops = self.hops.lock().unwrap();
        while let Some(hop) = hops.pop() {
            let h = Arc::clone(&hop.handle);
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = h
                        .disconnect(russh::Disconnect::ByApplication, "jump chain closed", "en")
                        .await;
                });
            }
        }
    }
}

impl Drop for JumpChainGuard {
    fn drop(&mut self) {
        self.teardown_now();
    }
}

#[derive(Clone)]
pub struct RemoteForwardTarget {
    pub host: String,
    pub port: u16,
    pub active_conns: Arc<AtomicU64>,
    pub bytes_tx: Arc<AtomicU64>,
    pub bytes_rx: Arc<AtomicU64>,
}

/// Shared mapping for remote port forwarding (`tcpip_forward` -> local target host:port + counters).
pub type RemoteForwardTable = Arc<Mutex<HashMap<u32, RemoteForwardTarget>>>;

pub struct AuthenticatedSshHandle {
    pub handle: client::Handle<FlipSshHandler>,
    pub target: ResolvedConnectTarget,
    pub username: String,
    pub remote_forwards: RemoteForwardTable,
    pub chain_guard: Option<Arc<JumpChainGuard>>,
    pub negotiated_kex: Option<String>,
    pub negotiated_cipher: Option<String>,
    pub negotiated_host_key: Option<String>,
}

pub type PromptRequester = Arc<
    dyn Fn(AuthPromptRequest, oneshot::Sender<AuthPromptResponse>) -> FlipResult<()> + Send + Sync,
>;
pub type LogSink = Arc<dyn Fn(ConnectionLogEntry) + Send + Sync>;
pub type StageSink = Arc<dyn Fn(ConnectionStage) + Send + Sync>;

pub struct SshConnectContext {
    pub session_id: String,
    pub store: Arc<Store>,
    pub request_prompt: PromptRequester,
    pub emit_log: LogSink,
    pub emit_stage: StageSink,
    pub cancel: Arc<Notify>,
}

impl SshConnectContext {
    pub fn log(&self, stage: ConnectionStage, level: &str, message: impl AsRef<str>) {
        (self.emit_log)(ConnectionLogEntry {
            ts: now_iso_utc(),
            stage,
            level: level.to_string(),
            message: redact_sensitive(message.as_ref()),
        });
    }

    pub fn stage(&self, stage: ConnectionStage) {
        (self.emit_stage)(stage);
    }

    pub async fn prompt(&self, kind: AuthPromptKind) -> FlipResult<AuthPromptResponse> {
        let request_id = new_uuid_v7();
        let (tx, rx) = oneshot::channel();
        (self.request_prompt)(
            AuthPromptRequest {
                request_id,
                session_id: self.session_id.clone(),
                kind,
            },
            tx,
        )?;
        tokio::select! {
            res = rx => res.map_err(|_| FlipError::Cancelled("prompt cancelled".into())),
            _ = self.cancel.notified() => Err(FlipError::Cancelled("connection cancelled by user".into())),
        }
    }
}

pub struct ConnectedSshShell {
    pub handle: Arc<client::Handle<FlipSshHandler>>,
    pub channel: Channel<Msg>,
    pub target: ResolvedConnectTarget,
    pub chain_guard: Option<Arc<JumpChainGuard>>,
    pub pool_lease: Option<Arc<PooledSshLease>>,
    pub probed_remote_shell: Option<String>,
    pub negotiated_kex: Option<String>,
    pub negotiated_cipher: Option<String>,
    pub negotiated_host_key: Option<String>,
    pub tmux_binding: Option<flip_primitives::tmux::TmuxSessionBinding>,
    pub early_output: Vec<u8>,
}

/// Resolve an `SshConnectRequest` (saved `host_id` OR Quick Connect) into full runtime parameters.
pub fn resolve_connect_target(
    store: &Store,
    req: &SshConnectRequest,
) -> FlipResult<ResolvedConnectTarget> {
    let global = store.get_settings()?.ssh;
    let system_kh = req
        .system_known_hosts_override
        .as_deref()
        .map(PathBuf::from)
        .or_else(default_system_known_hosts_path);
    let agent_sock = req
        .agent_sock_override
        .as_deref()
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("SSH_AUTH_SOCK")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        });

    // Check saved host by ID or by quick_connect matching a Host label
    let matched_host_id = if let Some(ref hid) = req.host_id {
        Some(hid.clone())
    } else if let Some(ref qc) = req.quick_connect {
        let trimmed = qc.trim();
        store
            .list_hosts()?
            .into_iter()
            .find(|h| h.label.eq_ignore_ascii_case(trimmed))
            .map(|h| h.id)
    } else {
        None
    };

    if let Some(hid) = matched_host_id {
        let merged = store.resolve_merged_host_config(&hid)?;
        let mut username = req.username.clone().or(merged.username.clone());
        let mut stored_password = req.password.as_ref().map(|p| Zeroizing::new(p.clone()));
        let mut explicit_key_id = req.ssh_key_id.clone().or(merged.ssh_key_id.clone());

        if let Some(ref ident_id) = merged.identity_id
            && let Ok(ident) = store.get_identity(ident_id)
        {
            if username.is_none() {
                username = Some(ident.username.clone());
            }
            if explicit_key_id.is_none() {
                explicit_key_id = ident.ssh_key_id.clone();
            }
        }

        if stored_password.is_none()
            && let Some((ref tbl, ref rid)) = merged.password_source_table
        {
            stored_password = match tbl.as_str() {
                "hosts" | "groups" => store.decrypt_entity_password(tbl, rid)?,
                "identities" => store.decrypt_identity_password(rid)?,
                _ => None,
            };
        }

        let proxy_password = if let Some(ref pw) = req.proxy_password {
            Some(Zeroizing::new(pw.clone()))
        } else if let Some((ref tbl, ref rid)) = merged.proxy_password_source_table {
            store.decrypt_proxy_password(tbl, rid)?
        } else {
            None
        };

        let host_agent_sock = if req.agent_sock_override.is_some() {
            agent_sock
        } else if merged.identity_agent.is_some() {
            resolve_identity_agent_path(merged.identity_agent.as_deref())
        } else {
            agent_sock
        };

        let connection_identity_hash = if req.address.is_none()
            && req.port.is_none()
            && req.proxy.is_none()
            && req.proxy_command.is_none()
        {
            crate::store::identity::ConnectionIdentitySnapshot::for_host(store, &hid)
                .ok()
                .map(|s| s.identity_hash)
        } else {
            None
        };

        return Ok(ResolvedConnectTarget {
            host_id: Some(hid),
            label: merged.label,
            address: req.address.clone().unwrap_or(merged.address),
            port: req.port.unwrap_or(merged.port),
            host_key_alias: req.host_key_alias.clone().or(merged.host_key_alias),
            username,
            stored_password,
            explicit_key_id,
            identities_only: req.identities_only.unwrap_or(merged.identities_only),
            agent_forwarding: req.agent_forwarding.unwrap_or(merged.agent_forwarding),
            strict_host_key_checking: req
                .strict_host_key_checking
                .unwrap_or(merged.strict_host_key_checking),
            sync_system_known_hosts: global.sync_system_known_hosts,
            proxy: req.proxy.clone().or(merged.proxy),
            proxy_command: req
                .proxy_command
                .clone()
                .or(merged.proxy_command)
                .and_then(|s| {
                    let t = s.trim();
                    if t.is_empty() || t.eq_ignore_ascii_case("none") {
                        None
                    } else {
                        Some(t.to_string())
                    }
                }),
            proxy_password,
            keepalive_interval_secs: req
                .keepalive_interval_secs
                .unwrap_or(merged.keepalive_interval_secs),
            keepalive_count_max: req
                .keepalive_count_max
                .unwrap_or(merged.keepalive_count_max),
            auto_reconnect: req.auto_reconnect.unwrap_or(merged.auto_reconnect),
            env_variables: merged.env_variables,
            startup_snippet_id: merged.startup_snippet_id,
            host_chain_id: merged.host_chain_id,
            dial_endpoint: None,
            enable_shell_integration: req.enable_shell_integration
                && global.remote_shell_integration,
            system_known_hosts_path: system_kh,
            agent_sock_path: host_agent_sock,
            private_mode: req.private_mode,
            multiplexing_enabled: merged.multiplexing_enabled,
            tmux_attach: req.tmux_attach.clone(),
            host_tmux_config: merged.tmux,
            connection_identity_hash,
        });
    }

    // Ad-hoc quick connect
    let parsed_qc = req.quick_connect.as_deref().and_then(parse_quick_connect);

    let address = req
        .address
        .clone()
        .or_else(|| parsed_qc.as_ref().map(|q| q.host.clone()))
        .unwrap_or_default();
    let port = req
        .port
        .or_else(|| parsed_qc.as_ref().map(|q| q.port))
        .unwrap_or(22);
    let username = req
        .username
        .clone()
        .or_else(|| parsed_qc.as_ref().and_then(|q| q.username.clone()));

    let label = if let Some(ref u) = username {
        format!("{u}@{address}")
    } else if !address.is_empty() {
        address.clone()
    } else {
        "ssh".to_string()
    };

    let explicit_key_id = req.ssh_key_id.clone();
    let identities_only = req.identities_only.unwrap_or(explicit_key_id.is_some());

    Ok(ResolvedConnectTarget {
        host_id: None,
        label,
        address,
        port,
        host_key_alias: req.host_key_alias.clone(),
        username,
        stored_password: req.password.as_ref().map(|p| Zeroizing::new(p.clone())),
        explicit_key_id,
        identities_only,
        agent_forwarding: req.agent_forwarding.unwrap_or(false),
        strict_host_key_checking: req
            .strict_host_key_checking
            .unwrap_or(global.strict_host_key_checking),
        sync_system_known_hosts: global.sync_system_known_hosts,
        proxy: req.proxy.clone(),
        proxy_command: req.proxy_command.clone().and_then(|s| {
            let t = s.trim();
            if t.is_empty() || t.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(t.to_string())
            }
        }),
        proxy_password: req
            .proxy_password
            .as_ref()
            .map(|p| Zeroizing::new(p.clone())),
        keepalive_interval_secs: req
            .keepalive_interval_secs
            .unwrap_or(global.keepalive_interval_secs),
        keepalive_count_max: req
            .keepalive_count_max
            .unwrap_or(global.keepalive_count_max),
        auto_reconnect: req.auto_reconnect.unwrap_or(global.auto_reconnect),
        env_variables: Vec::new(),
        startup_snippet_id: None,
        host_chain_id: None,
        dial_endpoint: None,
        enable_shell_integration: req.enable_shell_integration && global.remote_shell_integration,
        system_known_hosts_path: system_kh,
        agent_sock_path: agent_sock,
        private_mode: req.private_mode,
        multiplexing_enabled: true,
        tmux_attach: req.tmux_attach.clone(),
        host_tmux_config: None,
        connection_identity_hash: None,
    })
}

pub struct FlipSshHandler {
    ctx: Arc<SshConnectContext>,
    logical_host: String,
    logical_port: u16,
    strict_host_key_checking: bool,
    sync_system_known_hosts: bool,
    system_known_hosts_path: Option<PathBuf>,
    agent_forwarding: bool,
    agent_sock_path: Option<PathBuf>,
    remote_forwards: RemoteForwardTable,
    host_key_error: Arc<Mutex<Option<FlipError>>>,
    negotiated_kex: Arc<Mutex<Option<String>>>,
    negotiated_cipher: Arc<Mutex<Option<String>>>,
    negotiated_host_key: Arc<Mutex<Option<String>>>,
}

impl client::Handler for FlipSshHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        self.ctx.stage(ConnectionStage::HostKeyVerify);
        let pk: PublicKey = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(cert) => cert.public_key().clone().into(),
        };
        let key_type = pk.algorithm().as_str().to_string();
        let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();

        let decision = match verify_host_key_layered(
            &self.ctx.store,
            self.system_known_hosts_path.as_deref(),
            &self.logical_host,
            self.logical_port,
            &pk,
        ) {
            Ok(d) => d,
            Err(e) => {
                self.ctx.log(
                    ConnectionStage::HostKeyVerify,
                    "error",
                    format!("Host key lookup error: {e}"),
                );
                *self.host_key_error.lock().unwrap() = Some(e);
                return Ok(false);
            }
        };

        match decision {
            LayeredHostKeyDecision::Revoked { source } => {
                let msg = format!(
                    "Host key for {}:{} ({fingerprint}) is marked @revoked in {source} known_hosts",
                    self.logical_host, self.logical_port
                );
                self.ctx.log(ConnectionStage::HostKeyVerify, "error", &msg);
                *self.host_key_error.lock().unwrap() = Some(FlipError::HostKeyRevoked(msg));
                Ok(false)
            }
            LayeredHostKeyDecision::Match {
                source,
                overrides_system,
            } => {
                if overrides_system {
                    self.ctx.log(
                        ConnectionStage::HostKeyVerify,
                        "warn",
                        format!(
                            "Host key matched app known_hosts ({fingerprint}); overrides differing system ~/.ssh/known_hosts entry"
                        ),
                    );
                } else {
                    self.ctx.log(
                        ConnectionStage::HostKeyVerify,
                        "info",
                        format!(
                            "Host key verified via {source} known_hosts ({key_type} {fingerprint})"
                        ),
                    );
                }
                Ok(true)
            }
            LayeredHostKeyDecision::CertAuthorityMatch { source } => {
                self.ctx.log(
                    ConnectionStage::HostKeyVerify,
                    "info",
                    format!("Host key matched @cert-authority in {source} ({fingerprint})"),
                );
                Ok(true)
            }
            LayeredHostKeyDecision::NotFound {
                imported_candidate_match,
            } => {
                if !self.strict_host_key_checking {
                    self.ctx.log(
                        ConnectionStage::HostKeyVerify,
                        "warn",
                        format!(
                            "StrictHostKeyChecking disabled — accepting unknown host key ({key_type} {fingerprint})"
                        ),
                    );
                    let _ = persist_accepted_host_key(
                        &self.ctx.store,
                        self.sync_system_known_hosts,
                        self.system_known_hosts_path.as_deref(),
                        &self.logical_host,
                        self.logical_port,
                        &pk,
                        false,
                    );
                    return Ok(true);
                }

                self.ctx.log(
                    ConnectionStage::HostKeyVerify,
                    "warn",
                    format!(
                        "Unknown host key for {}:{} ({key_type} {fingerprint}) — awaiting user confirmation",
                        self.logical_host, self.logical_port
                    ),
                );
                match self
                    .ctx
                    .prompt(AuthPromptKind::Fingerprint {
                        host: self.logical_host.clone(),
                        port: self.logical_port,
                        key_type,
                        fingerprint: fingerprint.clone(),
                        imported_candidate_match,
                    })
                    .await
                {
                    Ok(AuthPromptResponse::HostKeyDecision { accept: true, .. }) => {
                        if let Err(e) = persist_accepted_host_key(
                            &self.ctx.store,
                            self.sync_system_known_hosts,
                            self.system_known_hosts_path.as_deref(),
                            &self.logical_host,
                            self.logical_port,
                            &pk,
                            false,
                        ) {
                            *self.host_key_error.lock().unwrap() = Some(e);
                            return Ok(false);
                        }
                        self.ctx.log(
                            ConnectionStage::HostKeyVerify,
                            "info",
                            format!("User trusted host key {fingerprint} (saved to known_hosts)"),
                        );
                        Ok(true)
                    }
                    Ok(_) => {
                        *self.host_key_error.lock().unwrap() = Some(FlipError::HostKeyRejected(
                            format!("User rejected unknown host key {fingerprint}"),
                        ));
                        Ok(false)
                    }
                    Err(e) => {
                        *self.host_key_error.lock().unwrap() = Some(e);
                        Ok(false)
                    }
                }
            }
            LayeredHostKeyDecision::Changed {
                old_fingerprint,
                source,
            } => {
                self.ctx.log(
                    ConnectionStage::HostKeyVerify,
                    "error",
                    format!(
                        "HOST KEY CHANGED for {}:{}! old({source})={old_fingerprint} new={fingerprint}",
                        self.logical_host, self.logical_port
                    ),
                );
                match self
                    .ctx
                    .prompt(AuthPromptKind::FingerprintChanged {
                        host: self.logical_host.clone(),
                        port: self.logical_port,
                        key_type,
                        old_fingerprint: old_fingerprint.clone(),
                        new_fingerprint: fingerprint.clone(),
                        source,
                    })
                    .await
                {
                    Ok(AuthPromptResponse::HostKeyDecision {
                        accept: true,
                        replace_existing: true,
                    }) => {
                        if let Err(e) = persist_accepted_host_key(
                            &self.ctx.store,
                            self.sync_system_known_hosts,
                            self.system_known_hosts_path.as_deref(),
                            &self.logical_host,
                            self.logical_port,
                            &pk,
                            true,
                        ) {
                            *self.host_key_error.lock().unwrap() = Some(e);
                            return Ok(false);
                        }
                        self.ctx.log(
                            ConnectionStage::HostKeyVerify,
                            "warn",
                            format!("User explicitly replaced changed host key with {fingerprint}"),
                        );
                        Ok(true)
                    }
                    Ok(_) => {
                        *self.host_key_error.lock().unwrap() = Some(FlipError::HostKeyMismatch(
                            format!(
                                "Host key changed for {}:{} (old={old_fingerprint}, new={fingerprint})",
                                self.logical_host, self.logical_port
                            ),
                        ));
                        Ok(false)
                    }
                    Err(e) => {
                        *self.host_key_error.lock().unwrap() = Some(e);
                        Ok(false)
                    }
                }
            }
        }
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let kex = names.kex.as_ref().to_string();
        let cipher = names.client_cipher.as_ref().to_string();
        let key = names.key.as_str().to_string();
        *self.negotiated_kex.lock().unwrap() = Some(kex.clone());
        *self.negotiated_cipher.lock().unwrap() = Some(cipher.clone());
        *self.negotiated_host_key.lock().unwrap() = Some(key.clone());
        self.ctx.log(
            ConnectionStage::Handshaking,
            "info",
            format!("SSH handshake complete (kex={kex}, hostkey={key}, cipher={cipher})"),
        );
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if !self.agent_forwarding {
            self.ctx.log(
                ConnectionStage::Connected,
                "warn",
                "Rejected unexpected agent-forward channel (agent forwarding is disabled)",
            );
            return Ok(());
        }
        if let Some(ref sock_path) = self.agent_sock_path {
            let sock = sock_path.clone();
            reply.accept().await;
            tokio::spawn(async move {
                if let Ok(mut uds) = open_agent(&sock).await {
                    let mut ch = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut ch, &mut uds).await;
                }
            });
        }
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let target = self
            .remote_forwards
            .lock()
            .unwrap()
            .get(&connected_port)
            .cloned();
        if let Some(t) = target {
            reply.accept().await;
            tokio::spawn(async move {
                t.active_conns.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut tcp) = TcpStream::connect((t.host.as_str(), t.port)).await {
                    let _ = tcp.set_nodelay(true);
                    let mut ch = channel.into_stream();
                    if let Ok((from_remote, to_remote)) =
                        tokio::io::copy_bidirectional(&mut ch, &mut tcp).await
                    {
                        t.bytes_rx.fetch_add(from_remote, Ordering::Relaxed);
                        t.bytes_tx.fetch_add(to_remote, Ordering::Relaxed);
                    }
                }
                t.active_conns.fetch_sub(1, Ordering::Relaxed);
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
struct AuthStepOutcome {
    succeeded: bool,
    partial_success: bool,
    remaining_methods: Vec<String>,
}

fn format_method_set(methods: &MethodSet) -> Vec<String> {
    let mut out = Vec::new();
    for m in methods.iter() {
        let s = match m {
            MethodKind::PublicKey => "publickey",
            MethodKind::Password => "password",
            MethodKind::KeyboardInteractive => "keyboard-interactive",
            MethodKind::HostBased => "hostbased",
            MethodKind::None => "none",
            MethodKind::GssapiWithMic => "gssapi-with-mic",
        };
        if !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    out
}

fn format_remaining_methods(res: &AuthResult) -> Vec<String> {
    if let AuthResult::Failure {
        remaining_methods, ..
    } = res
    {
        format_method_set(remaining_methods)
    } else {
        Vec::new()
    }
}

fn outcome_from_auth_result(res: &AuthResult) -> AuthStepOutcome {
    match res {
        AuthResult::Success => AuthStepOutcome {
            succeeded: true,
            partial_success: false,
            remaining_methods: Vec::new(),
        },
        AuthResult::Failure {
            remaining_methods,
            partial_success,
        } => AuthStepOutcome {
            succeeded: false,
            partial_success: *partial_success,
            remaining_methods: format_method_set(remaining_methods),
        },
    }
}

fn tag_hop_error(err: FlipError, prefix: &str) -> FlipError {
    match err {
        FlipError::SshNetwork { stage, message } => FlipError::SshNetwork {
            stage,
            message: format!("{prefix}: {message}"),
        },
        FlipError::SshAuthFailed { stage, message } => FlipError::SshAuthFailed {
            stage,
            message: format!("{prefix}: {message}"),
        },
        FlipError::SshAuthMethodsExhausted(m) => {
            FlipError::SshAuthMethodsExhausted(format!("{prefix}: {m}"))
        }
        FlipError::SshProtocol { stage, message } => FlipError::SshProtocol {
            stage,
            message: format!("{prefix}: {message}"),
        },
        FlipError::HostKeyMismatch(m) => FlipError::HostKeyMismatch(format!("{prefix}: {m}")),
        FlipError::HostKeyRevoked(m) => FlipError::HostKeyRevoked(format!("{prefix}: {m}")),
        FlipError::HostKeyQueryError(m) => FlipError::HostKeyQueryError(format!("{prefix}: {m}")),
        FlipError::Cancelled(m) => FlipError::Cancelled(format!("{prefix}: {m}")),
        other => FlipError::SshNetwork {
            stage: "chain_connecting".into(),
            message: format!("{prefix}: {other}"),
        },
    }
}

/// Establish an authenticated SSH transport handle, transparently traversing any configured
/// jump-host chain (`host_chains` + `host_chain_hops`, up to 8 hops, no nesting, logical known_hosts, §6.8).
pub async fn open_ssh_authenticated_handle(
    ctx: Arc<SshConnectContext>,
    mut target: ResolvedConnectTarget,
) -> FlipResult<AuthenticatedSshHandle> {
    if let Some(chain_id) = target.host_chain_id.clone() {
        let chain = ctx.store.get_host_chain(&chain_id)?;
        if chain.hop_host_ids.is_empty() {
            return Err(FlipError::Constraint("jump chain has no hops".into()));
        }
        if chain.hop_host_ids.len() > crate::store::entities::MAX_CHAIN_HOPS {
            return Err(FlipError::Constraint(format!(
                "jump chain '{}' exceeds maximum of {} hops",
                chain.label,
                crate::store::entities::MAX_CHAIN_HOPS
            )));
        }
        let mut seen = std::collections::HashSet::new();
        for hid in &chain.hop_host_ids {
            if !seen.insert(hid.as_str()) {
                return Err(FlipError::Constraint(format!(
                    "jump chain '{}' contains duplicate hop host",
                    chain.label
                )));
            }
            if target.host_id.as_deref() == Some(hid.as_str()) {
                return Err(FlipError::Constraint(format!(
                    "jump chain '{}' contains target host itself (cycle detected)",
                    chain.label
                )));
            }
        }

        // Resolve all hop targets up front so we know every hop's logical (address, port)
        let mut hop_targets: Vec<ResolvedConnectTarget> =
            Vec::with_capacity(chain.hop_host_ids.len());
        for hid in &chain.hop_host_ids {
            let mut ht = resolve_connect_target(
                &ctx.store,
                &SshConnectRequest {
                    host_id: Some(hid.clone()),
                    enable_shell_integration: false,
                    system_known_hosts_override: target
                        .system_known_hosts_path
                        .as_ref()
                        .map(|p| p.display().to_string()),
                    agent_sock_override: target
                        .agent_sock_path
                        .as_ref()
                        .map(|p| p.display().to_string()),
                    ..Default::default()
                },
            )?;
            // §6.8: nested jump chains are forbidden — intermediate hops do not expand their own host_chain_id
            ht.host_chain_id = None;
            hop_targets.push(ht);
        }

        let total_hops = hop_targets.len() + 1;
        let guard = Arc::new(JumpChainGuard {
            hops: Mutex::new(Vec::new()),
        });
        let mut prev_stream: Option<SshTransportStream> = None;

        for idx in 0..hop_targets.len() {
            let mut hop_target = hop_targets[idx].clone();
            if prev_stream.is_some() {
                // Once chained through previous hop's direct-tcpip stream, intermediate proxy is superseded.
                hop_target.proxy = None;
                hop_target.proxy_password = None;
                hop_target.proxy_command = None;
            }

            let hop_num = idx + 1;
            let hop_user = hop_target.username.as_deref().unwrap_or("?");
            let hop_desc = format!(
                "Jump hop {hop_num}/{total_hops} ({} {hop_user}@{}:{})",
                hop_target.label, hop_target.address, hop_target.port
            );
            ctx.log(
                ConnectionStage::TcpConnecting,
                "info",
                format!("ChainConnecting {hop_desc}…"),
            );

            let hop_auth = match open_single_hop_authenticated_handle(
                Arc::clone(&ctx),
                hop_target,
                prev_stream.take(),
            )
            .await
            {
                Ok(a) => a,
                Err(e) => {
                    guard.teardown_now();
                    return Err(tag_hop_error(e, &hop_desc));
                }
            };

            let (next_host, next_port) = if idx + 1 < hop_targets.len() {
                (
                    hop_targets[idx + 1].address.clone(),
                    hop_targets[idx + 1].port,
                )
            } else {
                (target.address.clone(), target.port)
            };

            let hop_handle = Arc::new(hop_auth.handle);
            let direct_ch = match tokio::select! {
                res = tokio::time::timeout(
                    Duration::from_secs(CONNECT_TIMEOUT_SECS),
                    hop_handle.channel_open_direct_tcpip(
                        next_host.clone(),
                        next_port as u32,
                        "127.0.0.1",
                        0,
                    ),
                ) => res,
                _ = ctx.cancel.notified() => {
                    guard.teardown_now();
                    let _ = hop_handle
                        .disconnect(russh::Disconnect::ByApplication, "cancelled", "en")
                        .await;
                    return Err(FlipError::Cancelled("jump chain cancelled during direct-tcpip open".into()));
                }
            } {
                Ok(Ok(ch)) => ch,
                Ok(Err(e)) => {
                    guard.teardown_now();
                    let _ = hop_handle
                        .disconnect(
                            russh::Disconnect::ByApplication,
                            "direct-tcpip failed",
                            "en",
                        )
                        .await;
                    return Err(tag_hop_error(
                        FlipError::SshNetwork {
                            stage: "chain_connecting".into(),
                            message: format!(
                                "failed to open direct-tcpip channel to {next_host}:{next_port}: {e}"
                            ),
                        },
                        &hop_desc,
                    ));
                }
                Err(_) => {
                    guard.teardown_now();
                    let _ = hop_handle
                        .disconnect(
                            russh::Disconnect::ByApplication,
                            "direct-tcpip timeout",
                            "en",
                        )
                        .await;
                    return Err(tag_hop_error(
                        FlipError::SshNetwork {
                            stage: "chain_connecting".into(),
                            message: format!(
                                "timed out opening direct-tcpip channel to {next_host}:{next_port}"
                            ),
                        },
                        &hop_desc,
                    ));
                }
            };

            guard
                .hops
                .lock()
                .unwrap()
                .push(JumpHopGuard { handle: hop_handle });
            prev_stream = Some(SshTransportStream::DirectChannel(direct_ch.into_stream()));
        }

        // Dial final target over last hop's in-memory direct-tcpip channel while preserving logical address/port for known_hosts!
        target.host_chain_id = None;
        target.dial_endpoint = None;
        target.proxy = None;
        target.proxy_password = None;
        target.proxy_command = None;

        let final_user = target.username.as_deref().unwrap_or("?");
        let final_desc = format!(
            "Jump hop {total_hops}/{total_hops} (target {} {final_user}@{}:{})",
            target.label, target.address, target.port
        );
        ctx.log(
            ConnectionStage::TcpConnecting,
            "info",
            format!("ChainConnecting {final_desc}…"),
        );

        let mut final_auth =
            match open_single_hop_authenticated_handle(Arc::clone(&ctx), target, prev_stream).await
            {
                Ok(a) => a,
                Err(e) => {
                    guard.teardown_now();
                    return Err(tag_hop_error(e, &final_desc));
                }
            };
        ctx.log(
            ConnectionStage::Connected,
            "info",
            format!("ChainReady ({total_hops} hops via '{}')", chain.label),
        );
        final_auth.chain_guard = Some(guard);
        return Ok(final_auth);
    }

    open_single_hop_authenticated_handle(ctx, target, None).await
}

async fn open_single_hop_authenticated_handle(
    ctx: Arc<SshConnectContext>,
    mut target: ResolvedConnectTarget,
    prebuilt_stream: Option<SshTransportStream>,
) -> FlipResult<AuthenticatedSshHandle> {
    // 0. Ensure address & username are present (interactive `identity` step if missing)
    if target.address.trim().is_empty()
        || target.username.as_deref().unwrap_or("").trim().is_empty()
    {
        ctx.stage(ConnectionStage::Idle);
        let resp = ctx
            .prompt(AuthPromptKind::Identity {
                current_host: target.address.clone(),
                current_port: target.port,
                current_user: target.username.clone().unwrap_or_default(),
            })
            .await?;
        match resp {
            AuthPromptResponse::Identity {
                host,
                port,
                username,
            } => {
                target.address = host.trim().to_string();
                target.port = if port == 0 { 22 } else { port };
                target.username = Some(username.trim().to_string());
                if target.label == "ssh" || target.label.is_empty() {
                    target.label = format!("{}@{}", username.trim(), target.address);
                }
            }
            _ => return Err(FlipError::Cancelled("identity input cancelled".into())),
        }
    }

    let username = target
        .username
        .clone()
        .filter(|u| !u.is_empty())
        .ok_or_else(|| FlipError::InvalidArgument("SSH username is required".into()))?;

    // 1. TCP / ProxyCommand / Pre-tunnel Proxy (or in-memory direct-tcpip jump stream if chained)
    let stream = if let Some(ch_stream) = prebuilt_stream {
        ctx.stage(ConnectionStage::TcpConnecting);
        ctx.log(
            ConnectionStage::TcpConnecting,
            "info",
            format!(
                "Connecting to logical {}:{} over in-memory jump channel…",
                target.address, target.port
            ),
        );
        ch_stream
    } else {
        let (dial_host, dial_port) = target
            .dial_endpoint
            .clone()
            .unwrap_or_else(|| (target.address.clone(), target.port));

        let active_proxy_command = if target.dial_endpoint.is_some() {
            None
        } else {
            target.proxy_command.as_deref()
        };

        if let Some(pc) = active_proxy_command {
            ctx.stage(ConnectionStage::ProxyTunnel);
            ctx.log(
                ConnectionStage::ProxyTunnel,
                "info",
                format!(
                    "Launching ProxyCommand for {}:{} ({})",
                    target.address,
                    target.port,
                    redact_sensitive(pc)
                ),
            );
        } else if let Some(ref px) = target.proxy {
            ctx.stage(ConnectionStage::ProxyTunnel);
            ctx.log(
                ConnectionStage::ProxyTunnel,
                "info",
                format!(
                    "Opening {:?} proxy tunnel via {}:{} to {}:{}",
                    px.proxy_type, px.host, px.port, target.address, target.port
                ),
            );
        } else {
            ctx.stage(ConnectionStage::TcpConnecting);
            let msg = if target.dial_endpoint.is_some() {
                format!(
                    "Connecting to logical {}:{} via jump tunnel {}:{}…",
                    target.address, target.port, dial_host, dial_port
                )
            } else {
                format!("Connecting to {}:{}…", target.address, target.port)
            };
            ctx.log(ConnectionStage::TcpConnecting, "info", msg);
        }

        tokio::select! {
            res = connect_transport(
                &dial_host,
                dial_port,
                Some(&username),
                active_proxy_command,
                target.proxy.as_ref(),
                target.proxy_password.as_deref().map(|z| z.as_str()),
                Duration::from_secs(CONNECT_TIMEOUT_SECS),
            ) => res?,
            _ = ctx.cancel.notified() => {
                return Err(FlipError::Cancelled("connection cancelled during TCP connect".into()));
            }
        }
    };
    let proxy_stderr_tail = stream.stderr_tail_handle();

    // 2. SSH Handshake + Host Key Verify
    ctx.stage(ConnectionStage::Handshaking);
    let mut cfg = client::Config {
        window_size: 8 * 1024 * 1024,
        channel_buffer_size: 256,
        nodelay: true,
        ..Default::default()
    };
    if target.keepalive_interval_secs > 0 {
        cfg.keepalive_interval = Some(Duration::from_secs(target.keepalive_interval_secs as u64));
        cfg.keepalive_max = target.keepalive_count_max.max(1) as usize;
    }

    let logical_host = target
        .host_key_alias
        .clone()
        .unwrap_or_else(|| target.address.clone());
    let host_key_error = Arc::new(Mutex::new(None));
    let negotiated_kex = Arc::new(Mutex::new(None));
    let negotiated_cipher = Arc::new(Mutex::new(None));
    let negotiated_host_key = Arc::new(Mutex::new(None));
    let remote_forwards: RemoteForwardTable = Arc::new(Mutex::new(HashMap::new()));

    let handler = FlipSshHandler {
        ctx: Arc::clone(&ctx),
        logical_host,
        logical_port: target.port,
        strict_host_key_checking: target.strict_host_key_checking,
        sync_system_known_hosts: target.sync_system_known_hosts,
        system_known_hosts_path: target.system_known_hosts_path.clone(),
        agent_forwarding: target.agent_forwarding,
        agent_sock_path: target.agent_sock_path.clone(),
        remote_forwards: Arc::clone(&remote_forwards),
        host_key_error: Arc::clone(&host_key_error),
        negotiated_kex: Arc::clone(&negotiated_kex),
        negotiated_cipher: Arc::clone(&negotiated_cipher),
        negotiated_host_key: Arc::clone(&negotiated_host_key),
    };

    let mut handle = match tokio::select! {
        res = client::connect_stream(Arc::new(cfg), stream, handler) => res,
        _ = ctx.cancel.notified() => {
            return Err(FlipError::Cancelled("connection cancelled during handshake".into()));
        }
    } {
        Ok(h) => h,
        Err(e) => {
            if let Some(hk_err) = host_key_error.lock().unwrap().take() {
                return Err(hk_err);
            }
            let pc_stderr = if let Some((ref tail, ref done)) = proxy_stderr_tail {
                let _ = tokio::time::timeout(Duration::from_millis(80), done.notified()).await;
                let s = tail.lock().unwrap().trim().to_string();
                if s.is_empty() { None } else { Some(s) }
            } else {
                None
            };
            let detail = match pc_stderr {
                Some(se) => format!("SSH handshake failed: {e} (ProxyCommand stderr: {se})"),
                None => format!("SSH handshake failed: {e}"),
            };
            return Err(FlipError::SshNetwork {
                stage: "handshaking".into(),
                message: detail,
            });
        }
    };

    // 3. Authentication Orchestration (§6.3)
    ctx.stage(ConnectionStage::Authenticating);
    authenticate_session(&ctx, &mut handle, &username, &target).await?;

    Ok(AuthenticatedSshHandle {
        handle,
        target,
        username,
        remote_forwards,
        chain_guard: None,
        negotiated_kex: negotiated_kex.lock().unwrap().clone(),
        negotiated_cipher: negotiated_cipher.lock().unwrap().clone(),
        negotiated_host_key: negotiated_host_key.lock().unwrap().clone(),
    })
}

/// Probe remote default shell via an independent short-lived exec channel and close it BEFORE
/// opening the interactive shell (works even on `MaxSessions=1`; never injects blindly on
/// bastions/disabled-exec servers, §6.5 / E5.6–E5.7).
async fn probe_remote_shell(
    ctx: &SshConnectContext,
    handle: &client::Handle<FlipSshHandler>,
) -> Option<String> {
    let mut exec_ch = handle.channel_open_session().await.ok()?;
    let exec_ok = exec_ch
        .exec(
            true,
            "s=\"${SHELL:-/bin/sh}\"; basename \"$(readlink -f \"$s\" 2>/dev/null || echo \"$s\")\"",
        )
        .await
        .is_ok();
    let mut out = Vec::new();
    let mut failed = !exec_ok;
    let mut got_success = false;

    if exec_ok {
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            match tokio::time::timeout(Duration::from_millis(250), exec_ch.wait()).await {
                Ok(Some(ChannelMsg::Success)) => got_success = true,
                Ok(Some(ChannelMsg::Failure)) => {
                    failed = true;
                    break;
                }
                Ok(Some(ChannelMsg::Data { data })) => out.extend_from_slice(&data),
                Ok(Some(ChannelMsg::Close)) | Ok(None) => break,
                _ => {}
            }
        }
    }
    let _ = exec_ch.close().await;
    drop(exec_ch);
    // Brief yield so MaxSessions=1 sshd reclaims the exec slot cleanly (E5.6)
    tokio::time::sleep(Duration::from_millis(80)).await;

    if failed || (!got_success && out.is_empty()) {
        ctx.log(
            ConnectionStage::OpeningShell,
            "info",
            "Remote shell exec probe unavailable/denied — skipping automatic shell integration (no blind injection)",
        );
        return None;
    }
    let shell_name = String::from_utf8_lossy(&out)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    match shell_name.as_str() {
        "zsh" | "bash" | "fish" => {
            ctx.log(
                ConnectionStage::OpeningShell,
                "info",
                format!("Detected supported remote shell via exec probe: {shell_name}"),
            );
            Some(shell_name)
        }
        other => {
            ctx.log(
                ConnectionStage::OpeningShell,
                "info",
                format!(
                    "Remote shell '{other}' not supported for auto-injection — marked unsupported"
                ),
            );
            None
        }
    }
}

/// Consume one `want_reply = true` SSH channel request reply (`Success` / `Failure`) strictly
/// before sending any subsequent request on the same channel (v0.6.0 Rev.2 P1-3).
/// Buffers any early stdout/stderr bytes so no remote diagnostic output is lost.
async fn wait_channel_request_reply(
    channel: &mut Channel<Msg>,
    stage: &str,
    timeout: Duration,
    early_output: &mut Vec<u8>,
) -> FlipResult<bool> {
    const MAX_EARLY_OUTPUT: usize = 16 * 1024;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            return Err(FlipError::SshNetwork {
                stage: stage.to_string(),
                message: format!("timed out waiting for SSH channel reply ({stage})"),
            });
        }
        match tokio::time::timeout(remain, channel.wait()).await {
            Ok(Some(ChannelMsg::Success)) => return Ok(true),
            Ok(Some(ChannelMsg::Failure)) => return Ok(false),
            Ok(Some(ChannelMsg::Data { data }))
            | Ok(Some(ChannelMsg::ExtendedData { data, .. })) => {
                let space = MAX_EARLY_OUTPUT.saturating_sub(early_output.len());
                if space > 0 {
                    let take = space.min(data.len());
                    early_output.extend_from_slice(&data[..take]);
                }
            }
            Ok(Some(ChannelMsg::ExitStatus { exit_status })) => {
                let diag = String::from_utf8_lossy(early_output).trim().to_string();
                return Err(FlipError::SshProtocol {
                    stage: stage.to_string(),
                    message: if diag.is_empty() {
                        format!(
                            "remote channel exited early with code {exit_status} during {stage}"
                        )
                    } else {
                        format!("remote channel exited with code {exit_status}: {diag}")
                    },
                });
            }
            Ok(Some(ChannelMsg::Eof | ChannelMsg::Close)) => {
                let diag = String::from_utf8_lossy(early_output).trim().to_string();
                return Err(FlipError::SshProtocol {
                    stage: stage.to_string(),
                    message: if diag.is_empty() {
                        format!("SSH channel closed before {stage} reply")
                    } else {
                        format!("SSH channel closed before {stage} reply: {diag}")
                    },
                });
            }
            Ok(None) => {
                let diag = String::from_utf8_lossy(early_output).trim().to_string();
                return Err(FlipError::SshNetwork {
                    stage: stage.to_string(),
                    message: if diag.is_empty() {
                        format!("SSH transport dropped before {stage} reply")
                    } else {
                        format!("SSH transport dropped before {stage} reply: {diag}")
                    },
                });
            }
            Ok(Some(_)) => {}
            Err(_) => {
                return Err(FlipError::SshNetwork {
                    stage: stage.to_string(),
                    message: format!("timed out waiting for SSH channel reply ({stage})"),
                });
            }
        }
    }
}

/// Observe a freshly-accepted `tmux` PTY+exec channel for a bounded startup window BEFORE
/// emitting `Connected` / `Running` (v0.6.0 CR P2-01).
/// Catches immediate `tmux` launch failures (missing session, bad terminal env, non-zero exit)
/// even when PTY merges stderr into `ChannelMsg::Data` right before `ExitStatus` / `Close`.
async fn observe_tmux_attach_startup(
    channel: &mut Channel<Msg>,
    window: Duration,
    early_output: &mut Vec<u8>,
) -> FlipResult<()> {
    const MAX_STARTUP_OUTPUT: usize = 64 * 1024;
    let deadline = tokio::time::Instant::now() + window;
    let mut saw_exit_code: Option<u32> = None;
    let mut saw_exit_signal: Option<String> = None;
    let mut saw_eof = false;

    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            break;
        }
        match tokio::time::timeout(remain, channel.wait()).await {
            Ok(Some(ChannelMsg::Data { data }))
            | Ok(Some(ChannelMsg::ExtendedData { data, .. })) => {
                let space = MAX_STARTUP_OUTPUT.saturating_sub(early_output.len());
                if space > 0 {
                    let take = space.min(data.len());
                    early_output.extend_from_slice(&data[..take]);
                }
                if early_output.len() >= MAX_STARTUP_OUTPUT && saw_exit_code.is_none() && !saw_eof {
                    // Clearly streaming live full-screen terminal redraw; healthy attach.
                    break;
                }
            }
            Ok(Some(ChannelMsg::ExitStatus { exit_status })) => {
                saw_exit_code = Some(exit_status);
                // Drain briefly for any trailing PTY error bytes before returning failure.
                let grace_end = tokio::time::Instant::now() + Duration::from_millis(40);
                while let Ok(Some(msg)) = tokio::time::timeout(
                    grace_end.saturating_duration_since(tokio::time::Instant::now()),
                    channel.wait(),
                )
                .await
                {
                    match msg {
                        ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                            let space = MAX_STARTUP_OUTPUT.saturating_sub(early_output.len());
                            if space > 0 {
                                early_output.extend_from_slice(&data[..space.min(data.len())]);
                            }
                        }
                        ChannelMsg::Close => break,
                        _ => {}
                    }
                }
                break;
            }
            Ok(Some(ChannelMsg::ExitSignal { signal_name, .. })) => {
                saw_exit_signal = Some(format!("{signal_name:?}"));
                break;
            }
            Ok(Some(ChannelMsg::Eof)) => {
                saw_eof = true;
            }
            Ok(Some(ChannelMsg::Close)) => {
                saw_eof = true;
                break;
            }
            Ok(None) => {
                let diag = String::from_utf8_lossy(early_output).trim().to_string();
                return Err(FlipError::SshNetwork {
                    stage: "tmux_start".into(),
                    message: if diag.is_empty() {
                        "SSH transport dropped immediately after starting remote tmux".into()
                    } else {
                        format!("SSH transport dropped during tmux startup: {diag}")
                    },
                });
            }
            Ok(Some(_)) => {}
            Err(_) => break,
        }
    }

    if let Some(code) = saw_exit_code {
        let diag = String::from_utf8_lossy(early_output).trim().to_string();
        return Err(FlipError::SshProtocol {
            stage: "tmux_start".into(),
            message: if diag.is_empty() {
                format!("remote tmux exited immediately during startup (code {code})")
            } else {
                format!("remote tmux exited during startup (code {code}): {diag}")
            },
        });
    }
    if let Some(sig) = saw_exit_signal {
        let diag = String::from_utf8_lossy(early_output).trim().to_string();
        return Err(FlipError::SshProtocol {
            stage: "tmux_start".into(),
            message: if diag.is_empty() {
                format!("remote tmux terminated by signal {sig} during startup")
            } else {
                format!("remote tmux terminated by signal {sig} during startup: {diag}")
            },
        });
    }
    if saw_eof {
        let diag = String::from_utf8_lossy(early_output).trim().to_string();
        return Err(FlipError::SshProtocol {
            stage: "tmux_start".into(),
            message: if diag.is_empty() {
                "remote tmux channel closed immediately during startup".into()
            } else {
                format!("remote tmux channel closed during startup: {diag}")
            },
        });
    }
    Ok(())
}

/// Complete §6.3 + §6.5 SSH connection, authentication, exec-probe-first, and interactive shell
/// (or v0.6.0 identity-verified `tmux` PTY+exec) open.
pub async fn open_ssh_shell_connection(
    ctx: Arc<SshConnectContext>,
    target: ResolvedConnectTarget,
    cols: u16,
    rows: u16,
) -> FlipResult<ConnectedSshShell> {
    open_ssh_shell_connection_with_pool(ctx, target, cols, rows, None).await
}

/// Pooled variant of `open_ssh_shell_connection`: reuses an existing authenticated transport from
/// `pool` when eligible (non-private, matching identity/config/agent_forwarding/username), with
/// automatic `MaxSessions` / stale-handle spillover onto a fresh transport.
pub async fn open_ssh_shell_connection_with_pool(
    ctx: Arc<SshConnectContext>,
    target: ResolvedConnectTarget,
    cols: u16,
    rows: u16,
    pool: Option<&Arc<SshTransportPool>>,
) -> FlipResult<ConnectedSshShell> {
    // Enforce D1=B BEFORE dialing if attaching to a saved `StrictReadonly` host.
    if target.tmux_attach.is_some()
        && let Some(ref hid) = target.host_id
    {
        crate::store::identity::ensure_host_allows_tmux_attach(&ctx.store, hid)?;
    }

    // Pre-dial identity & intent checks for remote tmux (P1-1 + CR P1-02 + CR P1-05):
    // - AutoReconnect & WorkspaceRestore STRICTLY require a frozen Strong expected_identity.
    // - ManualInitial allows WeakLegacyTmux (verified live after dialing) or AttachOrCreate.
    // - Connection identity hash and configured tmux socket drift fail closed BEFORE dialing.
    let live_conn_hash: Option<String> = if let Some(ref tmux_cfg) = target.tmux_attach {
        let configured_sock = target
            .host_tmux_config
            .as_ref()
            .and_then(|c| c.socket_name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(flip_primitives::tmux::validate_tmux_socket_name)
            .transpose()?;

        let conn_hash = if let Some(ref hid) = target.host_id {
            let snap =
                crate::store::identity::ConnectionIdentitySnapshot::for_host(&ctx.store, hid)?;
            Some(snap.identity_hash)
        } else {
            None
        };

        match (&tmux_cfg.expected_identity, tmux_cfg.intent) {
            (None, flip_primitives::tmux::TmuxAttachIntent::AutoReconnect) => {
                return Err(FlipError::PolicyDenied {
                    code: "TMUX_AUTO_RECONNECT_REQUIRES_STRONG_IDENTITY".into(),
                    stage: "tmux_reconnect".into(),
                    message: "Automatic reconnect requires a frozen strong tmux session identity. Open the tmux drawer to re-select the target session.".into(),
                });
            }
            (None, flip_primitives::tmux::TmuxAttachIntent::WorkspaceRestore) => {
                return Err(FlipError::PolicyDenied {
                    code: "TMUX_RESTORE_REQUIRES_STRONG_IDENTITY".into(),
                    stage: "tmux_reconnect".into(),
                    message: "Restoring a tmux tab requires a frozen strong session identity. Open the tmux drawer to re-select the target session.".into(),
                });
            }
            (Some(exp), intent) => {
                if let Some(ref live_hash) = conn_hash
                    && exp.connection_identity_hash != *live_hash
                {
                    return Err(FlipError::PolicyDenied {
                        code: "TMUX_CONNECTION_IDENTITY_DRIFT".into(),
                        stage: "tmux_reconnect".into(),
                        message: "Host SSH connection identity changed since this tmux tab was opened. Refresh and re-select the remote tmux session manually.".into(),
                    });
                }
                let frozen_sock = exp
                    .socket_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(flip_primitives::tmux::validate_tmux_socket_name)
                    .transpose()?;
                if frozen_sock != configured_sock {
                    return Err(FlipError::PolicyDenied {
                        code: "TMUX_SOCKET_CONFIG_DRIFT".into(),
                        stage: "tmux_reconnect".into(),
                        message: "Host tmux socket configuration changed since this session was selected. Refresh and re-select from the tmux drawer.".into(),
                    });
                }
                if exp.identity_strength != flip_primitives::tmux::TmuxIdentityStrength::Strong
                    && intent != flip_primitives::tmux::TmuxAttachIntent::ManualInitial
                {
                    return Err(FlipError::PolicyDenied {
                        code: "TMUX_LEGACY_MANUAL_REATTACH_REQUIRED".into(),
                        stage: "tmux_reconnect".into(),
                        message: "Legacy remote tmux (< 2.1) lacks server PID/start_time identity; automatic reattach and workspace restore are disabled to prevent attaching to the wrong session. Please pick the session manually from the tmux drawer.".into(),
                    });
                }
            }
            (None, flip_primitives::tmux::TmuxAttachIntent::ManualInitial) => {}
        }
        conn_hash
    } else {
        None
    };

    let (
        mut handle,
        mut target,
        username,
        mut chain_guard,
        mut negotiated_kex,
        mut negotiated_cipher,
        mut negotiated_host_key,
        mut pool_lease,
    ) = if let Some(pool_ref) = pool {
        let lease = Arc::new(
            pool_ref
                .acquire_or_connect(Arc::clone(&ctx), target.clone())
                .await?,
        );
        let h = Arc::clone(lease.handle());
        let cg = lease.chain_guard().cloned();
        let kex = lease.negotiated_kex();
        let ciph = lease.negotiated_cipher();
        let hk = lease.negotiated_host_key();
        let uname = target.username.clone().unwrap_or_default();
        if lease.was_reused() {
            ctx.log(
                ConnectionStage::OpeningShell,
                "info",
                format!(
                    "Reusing pooled SSH transport #{} (active leases={})",
                    lease.entry_id(),
                    lease.active_leases()
                ),
            );
        }
        (h, target, uname, cg, kex, ciph, hk, Some(lease))
    } else {
        let auth = open_ssh_authenticated_handle(Arc::clone(&ctx), target).await?;
        (
            Arc::new(auth.handle),
            auth.target,
            auth.username,
            auth.chain_guard,
            auth.negotiated_kex,
            auth.negotiated_cipher,
            auth.negotiated_host_key,
            None,
        )
    };

    async fn disconnect_if_unshared(
        h: &client::Handle<FlipSshHandler>,
        lease_opt: &Option<Arc<PooledSshLease>>,
        reason: &'static str,
    ) {
        if let Some(l) = lease_opt {
            if !l.is_shared() {
                l.invalidate_transport();
                l.release_now();
            } else {
                l.release_now();
            }
        } else {
            let _ = h
                .disconnect(russh::Disconnect::ByApplication, reason, "en")
                .await;
        }
    }

    // Helper: open a session channel on `handle`, automatically spilling over to a fresh
    // transport if a reused pooled transport hits `MaxSessions` or went stale.
    macro_rules! open_session_channel_with_spillover {
        () => {{
            match handle.channel_open_session().await {
                Ok(ch) => Ok(ch),
                Err(first_err) => {
                    if let (Some(pool_ref), Some(old_lease)) = (pool, pool_lease.as_ref())
                        && old_lease.was_reused()
                    {
                        let err_str = first_err.to_string();
                        if err_str.to_ascii_lowercase().contains("administratively")
                            || err_str.to_ascii_lowercase().contains("resource")
                            || err_str.to_ascii_lowercase().contains("max")
                        {
                            old_lease.mark_capacity_saturated();
                        } else {
                            old_lease.invalidate_transport();
                        }
                        old_lease.release_now();
                        ctx.log(
                            ConnectionStage::OpeningShell,
                            "warn",
                            format!(
                                "Pooled SSH channel open failed ({err_str}); spilling over to a fresh SSH connection"
                            ),
                        );
                        let fresh_auth =
                            open_ssh_authenticated_handle(Arc::clone(&ctx), target.clone()).await?;
                        let fresh_key =
                            crate::ssh::pool::TransportPoolKey::from_target(&fresh_auth.target);
                        target = fresh_auth.target.clone();
                        let fresh_lease = Arc::new(pool_ref.register_authenticated(fresh_key, fresh_auth));
                        handle = Arc::clone(fresh_lease.handle());
                        chain_guard = fresh_lease.chain_guard().cloned();
                        negotiated_kex = fresh_lease.negotiated_kex();
                        negotiated_cipher = fresh_lease.negotiated_cipher();
                        negotiated_host_key = fresh_lease.negotiated_host_key();
                        pool_lease = Some(fresh_lease);
                        handle
                            .channel_open_session()
                            .await
                            .map_err(|e| FlipError::SshProtocol {
                                stage: "opening_shell".into(),
                                message: format!("channel_open_session failed after spillover: {e}"),
                            })
                    } else {
                        Err(FlipError::SshProtocol {
                            stage: "opening_shell".into(),
                            message: format!("channel_open_session failed: {first_err}"),
                        })
                    }
                }
            }
        }};
    }

    if let Some(mut tmux_cfg) = target.tmux_attach.clone() {
        ctx.stage(ConnectionStage::OpeningShell);

        // Enforce host-configured binary_path ONLY (never unvalidated external override, P1-4).
        let effective_bin = target
            .host_tmux_config
            .as_ref()
            .and_then(|c| c.binary_path.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(flip_primitives::tmux::validate_tmux_binary_path)
            .transpose()?;
        // When `expected_identity` is present, its socket_name (including `None` for default socket)
        // is frozen and NEVER re-inherited from host config (CR P1-02).
        let effective_sock = if let Some(ref exp) = tmux_cfg.expected_identity {
            exp.socket_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(flip_primitives::tmux::validate_tmux_socket_name)
                .transpose()?
        } else {
            tmux_cfg
                .socket_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    target
                        .host_tmux_config
                        .as_ref()
                        .and_then(|c| c.socket_name.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .map(flip_primitives::tmux::validate_tmux_socket_name)
                .transpose()?
        };

        tmux_cfg.binary_path = effective_bin.clone();
        tmux_cfg.socket_name = effective_sock.clone();

        let conn_hash = live_conn_hash
            .clone()
            .or_else(|| target.connection_identity_hash.clone())
            .unwrap_or_default();
        let mut resolved_identity: Option<flip_primitives::tmux::TmuxSessionIdentity> = None;
        let mut resolved_version_raw: Option<String> = None;

        // Pre-attach identity probe BEFORE opening PTY (supports MaxSessions=1, P1-1 + CR P1-05).
        if let Some(ref exp) = tmux_cfg.expected_identity {
            ctx.log(
                ConnectionStage::OpeningShell,
                "info",
                format!(
                    "Verifying remote tmux session identity '{}' ({})…",
                    exp.session_name, exp.session_id
                ),
            );
            match crate::ssh::tmux_probe::probe_tmux_identity_on_handle(
                &handle,
                effective_bin.as_deref(),
                effective_sock.as_deref(),
                &exp.session_id,
                &conn_hash,
                flip_primitives::tmux::DEFAULT_TMUX_IDENTITY_PROBE_TIMEOUT,
            )
            .await
            {
                flip_primitives::tmux::TmuxIdentityProbeResult::Found {
                    identity: live,
                    version,
                    version_raw,
                    ..
                } => {
                    let matched = if tmux_cfg.intent
                        == flip_primitives::tmux::TmuxAttachIntent::ManualInitial
                    {
                        exp.matches_live_manual(&live)
                    } else {
                        exp.matches_live(&live)
                    };
                    if !matched {
                        disconnect_if_unshared(&handle, &pool_lease, "tmux identity mismatch")
                            .await;
                        return Err(FlipError::PolicyDenied {
                            code: "TMUX_SESSION_IDENTITY_MISMATCH".into(),
                            stage: "tmux_reconnect".into(),
                            message: format!(
                                "Remote tmux session '{}' ({}) no longer matches original server/session identity (server restarted or session recreated). Re-select from the tmux drawer.",
                                exp.session_name, exp.session_id
                            ),
                        });
                    }
                    if live.session_name != exp.session_name {
                        ctx.log(
                            ConnectionStage::OpeningShell,
                            "info",
                            format!(
                                "Verified same tmux session {} (renamed '{}' -> '{}')",
                                live.session_id, exp.session_name, live.session_name
                            ),
                        );
                    }
                    tmux_cfg.session_id = Some(live.session_id.clone());
                    tmux_cfg.session_name = live.session_name.clone();
                    tmux_cfg.tmux_version = version;
                    tmux_cfg.create_if_missing = false;
                    resolved_identity = Some(live);
                    resolved_version_raw = version_raw;
                }
                flip_primitives::tmux::TmuxIdentityProbeResult::NotFound => {
                    disconnect_if_unshared(&handle, &pool_lease, "tmux session gone").await;
                    return Err(FlipError::NotFound(format!(
                        "TMUX_SESSION_GONE: Remote tmux session '{}' ({}) no longer exists.",
                        exp.session_name, exp.session_id
                    )));
                }
                flip_primitives::tmux::TmuxIdentityProbeResult::NotInstalled => {
                    disconnect_if_unshared(&handle, &pool_lease, "tmux not installed").await;
                    return Err(FlipError::NotFound(
                        "TMUX_NOT_INSTALLED: tmux is not installed on the remote host.".into(),
                    ));
                }
                flip_primitives::tmux::TmuxIdentityProbeResult::Unknown(reason) => {
                    disconnect_if_unshared(&handle, &pool_lease, "tmux verify failed").await;
                    return Err(FlipError::SshProtocol {
                        stage: "tmux_verify".into(),
                        message: format!("Could not verify remote tmux session identity: {reason}"),
                    });
                }
            }
        } else {
            // Initial attach without a frozen identity yet: probe target to freeze identity & version.
            let probe = if let Some(ref sid) = tmux_cfg.session_id {
                crate::ssh::tmux_probe::probe_tmux_identity_on_handle(
                    &handle,
                    effective_bin.as_deref(),
                    effective_sock.as_deref(),
                    sid,
                    &conn_hash,
                    flip_primitives::tmux::DEFAULT_TMUX_IDENTITY_PROBE_TIMEOUT,
                )
                .await
            } else {
                crate::ssh::tmux_probe::probe_tmux_by_name_on_handle(
                    &handle,
                    effective_bin.as_deref(),
                    effective_sock.as_deref(),
                    &tmux_cfg.session_name,
                    &conn_hash,
                    flip_primitives::tmux::DEFAULT_TMUX_IDENTITY_PROBE_TIMEOUT,
                )
                .await
            };
            match probe {
                flip_primitives::tmux::TmuxIdentityProbeResult::Found {
                    identity: live,
                    version,
                    version_raw,
                    ..
                } => {
                    tmux_cfg.session_id = Some(live.session_id.clone());
                    tmux_cfg.session_name = live.session_name.clone();
                    tmux_cfg.tmux_version = version;
                    resolved_identity = Some(live);
                    resolved_version_raw = version_raw;
                }
                flip_primitives::tmux::TmuxIdentityProbeResult::NotInstalled => {
                    disconnect_if_unshared(&handle, &pool_lease, "tmux not installed").await;
                    return Err(FlipError::NotFound(
                        "TMUX_NOT_INSTALLED: tmux is not installed on the remote host.".into(),
                    ));
                }
                flip_primitives::tmux::TmuxIdentityProbeResult::NotFound
                    if !tmux_cfg.create_if_missing =>
                {
                    disconnect_if_unshared(&handle, &pool_lease, "tmux session not found").await;
                    return Err(FlipError::NotFound(format!(
                        "TMUX_SESSION_GONE: Remote tmux session '{}' was not found.",
                        tmux_cfg.session_name
                    )));
                }
                _ => {
                    // For `create_if_missing = true` on missing session, proceed to `new-session -A`.
                }
            }
        }

        let attach_cmd = flip_primitives::tmux::build_attach_exec_command(&tmux_cfg)?;
        ctx.log(
            ConnectionStage::OpeningShell,
            "info",
            format!(
                "Opening PTY + exec for remote tmux session '{}' ({cols}x{rows}, read_only={})…",
                tmux_cfg.session_name, tmux_cfg.read_only
            ),
        );

        let mut channel = open_session_channel_with_spillover!()?;
        let mut early_output: Vec<u8> = Vec::new();

        // 1. request_pty(true) + explicitly consume reply before sending next request (P1-3)
        channel
            .request_pty(true, "xterm-256color", cols as u32, rows as u32, 0, 0, &[])
            .await
            .map_err(|e| FlipError::SshProtocol {
                stage: "tmux_pty".into(),
                message: format!("request_pty failed: {e}"),
            })?;
        if !wait_channel_request_reply(
            &mut channel,
            "tmux_pty",
            Duration::from_secs(5),
            &mut early_output,
        )
        .await?
        {
            return Err(FlipError::SshProtocol {
                stage: "tmux_pty".into(),
                message: "TMUX_PTY_REJECTED: SSH server declined PTY allocation for tmux attach."
                    .into(),
            });
        }

        // 2. agent_forward(true) + explicitly consume reply so a late reply NEVER leaks into exec (CR P2-01)
        if target.agent_forwarding {
            ctx.log(
                ConnectionStage::OpeningShell,
                "warn",
                "Requesting SSH agent forwarding (enabled explicitly on host)",
            );
            channel
                .agent_forward(true)
                .await
                .map_err(|e| FlipError::SshProtocol {
                    stage: "agent_forward".into(),
                    message: format!("agent_forward request failed: {e}"),
                })?;
            match wait_channel_request_reply(
                &mut channel,
                "agent_forward",
                Duration::from_secs(5),
                &mut early_output,
            )
            .await
            {
                Ok(true) => {}
                Ok(false) => {
                    ctx.log(
                        ConnectionStage::OpeningShell,
                        "warn",
                        "Agent forwarding request declined by server; continuing tmux attach",
                    );
                }
                Err(e) => {
                    // Reply was NOT cleanly consumed (timeout/close/drop): discard channel immediately
                    // so a delayed agent_forward reply can never be misread as exec's reply.
                    let _ = channel.close().await;
                    disconnect_if_unshared(&handle, &pool_lease, "agent_forward reply failed")
                        .await;
                    return Err(e);
                }
            }
        }

        // 3. set_env(false, ...) has want_reply = false
        for (k, v) in &target.env_variables {
            let _ = channel.set_env(false, k, v).await;
        }

        // 4. exec(true, attach_cmd) + explicitly consume reply (zero bastion PTY fallback!)
        channel
            .exec(true, attach_cmd)
            .await
            .map_err(|e| FlipError::SshProtocol {
                stage: "tmux_exec".into(),
                message: format!("channel.exec failed: {e}"),
            })?;
        if !wait_channel_request_reply(
            &mut channel,
            "tmux_exec",
            Duration::from_secs(5),
            &mut early_output,
        )
        .await?
        {
            let _ = channel.close().await;
            disconnect_if_unshared(&handle, &pool_lease, "tmux exec rejected").await;
            return Err(FlipError::PolicyDenied {
                code: "TMUX_EXEC_REJECTED_BY_SERVER".into(),
                stage: "opening_shell".into(),
                message: "Remote SSH server rejected the exec channel (for example a menu-based bastion host). Flip will NOT blindly inject tmux commands into an interactive PTY.".into(),
            });
        }

        // 5. Bounded startup observation window (CR P2-01): catch immediate tmux launch exit/error
        //    before declaring `Connected` / `Running`.
        if let Err(e) =
            observe_tmux_attach_startup(&mut channel, Duration::from_millis(150), &mut early_output)
                .await
        {
            let _ = channel.close().await;
            disconnect_if_unshared(&handle, &pool_lease, "tmux startup failed").await;
            return Err(e);
        }

        if !target.private_mode
            && let Some(ref hid) = target.host_id
        {
            let _ = ctx.store.touch_host_last_used(hid);
        }

        let binding = flip_primitives::tmux::TmuxSessionBinding {
            session_name: tmux_cfg.session_name.clone(),
            session_id: tmux_cfg.session_id.clone(),
            socket_name: effective_sock,
            read_only: tmux_cfg.read_only,
            identity: resolved_identity,
            post_exit_state: flip_primitives::tmux::TmuxPostExitState::Active,
            post_exit_detail: None,
            tmux_version: resolved_version_raw,
            control_mode: false,
            control_client_id: None,
            control_pane_id: None,
            control_window_id: None,
        };

        ctx.stage(ConnectionStage::Connected);
        ctx.log(
            ConnectionStage::Connected,
            "info",
            format!(
                "Attached to remote tmux session '{}' on {}@{}:{}",
                binding.session_name, username, target.address, target.port
            ),
        );

        return Ok(ConnectedSshShell {
            handle,
            channel,
            target,
            chain_guard,
            pool_lease,
            probed_remote_shell: None,
            negotiated_kex,
            negotiated_cipher,
            negotiated_host_key,
            tmux_binding: Some(binding),
            early_output,
        });
    }

    // 4a. Exec-probe-first BEFORE opening interactive shell (supports MaxSessions=1, §6.5)
    ctx.stage(ConnectionStage::OpeningShell);
    let probed_remote_shell = if target.enable_shell_integration {
        probe_remote_shell(&ctx, &handle).await
    } else {
        None
    };

    // 4b. Open interactive PTY shell
    ctx.log(
        ConnectionStage::OpeningShell,
        "info",
        format!("Opening interactive shell ({cols}x{rows})…"),
    );

    let channel = open_session_channel_with_spillover!()?;

    channel
        .request_pty(true, "xterm-256color", cols as u32, rows as u32, 0, 0, &[])
        .await
        .map_err(|e| FlipError::SshProtocol {
            stage: "opening_shell".into(),
            message: format!("request_pty failed: {e}"),
        })?;

    if target.agent_forwarding {
        ctx.log(
            ConnectionStage::OpeningShell,
            "warn",
            "Requesting SSH agent forwarding (enabled explicitly on host)",
        );
        if let Err(e) = channel.agent_forward(true).await {
            ctx.log(
                ConnectionStage::OpeningShell,
                "warn",
                format!("Agent forwarding request declined by server: {e}"),
            );
        }
    }

    for (k, v) in &target.env_variables {
        let _ = channel.set_env(false, k, v).await;
    }

    channel
        .request_shell(true)
        .await
        .map_err(|e| FlipError::SshProtocol {
            stage: "opening_shell".into(),
            message: format!("request_shell failed: {e}"),
        })?;

    if !target.private_mode
        && let Some(ref hid) = target.host_id
    {
        let _ = ctx.store.touch_host_last_used(hid);
    }

    ctx.stage(ConnectionStage::Connected);
    ctx.log(
        ConnectionStage::Connected,
        "info",
        format!(
            "Connected to {}@{}:{}",
            username, target.address, target.port
        ),
    );

    Ok(ConnectedSshShell {
        handle,
        channel,
        target,
        chain_guard,
        pool_lease,
        probed_remote_shell,
        negotiated_kex,
        negotiated_cipher,
        negotiated_host_key,
        tmux_binding: None,
        early_output: Vec::new(),
    })
}

async fn authenticate_session(
    ctx: &SshConnectContext,
    handle: &mut client::Handle<FlipSshHandler>,
    username: &str,
    target: &ResolvedConnectTarget,
) -> FlipResult<()> {
    // Probe server-allowed methods via `none`
    let none_res = handle
        .authenticate_none(username)
        .await
        .map_err(|e| FlipError::SshNetwork {
            stage: "authenticating".into(),
            message: format!("SSH auth probe disconnected: {e}"),
        })?;
    if none_res.success() {
        ctx.log(
            ConnectionStage::Authenticating,
            "info",
            "Authenticated via `none`",
        );
        return Ok(());
    }

    let mut allowed = format_remaining_methods(&none_res);
    if allowed.is_empty() {
        allowed = vec![
            "publickey".into(),
            "keyboard-interactive".into(),
            "password".into(),
        ];
    }
    ctx.log(
        ConnectionStage::Authenticating,
        "info",
        format!(
            "Server accepts authentication methods: {}",
            allowed.join(", ")
        ),
    );

    let mut last_error: Option<String> = None;
    let mut tried_key_ids: Vec<String> = Vec::new();
    let mut auto_password_tried = false;

    let apply_outcome = |outcome: &AuthStepOutcome,
                         allowed: &mut Vec<String>,
                         last_error: &mut Option<String>,
                         rejection_msg: &str| {
        if !outcome.remaining_methods.is_empty() {
            *allowed = outcome.remaining_methods.clone();
        }
        if outcome.partial_success {
            *last_error = None;
            ctx.log(
                ConnectionStage::Authenticating,
                "info",
                format!(
                    "Partial authentication succeeded; remaining method(s): {}",
                    allowed.join(", ")
                ),
            );
        } else {
            *last_error = Some(rejection_msg.to_string());
        }
    };

    // Step 1: Public Key (explicit configured key first, then ssh-agent honoring `identities_only`)
    if allowed.iter().any(|m| m == "publickey") {
        let mut explicit_pub_key: Option<PublicKey> = None;
        let mut pubkey_partial_success = false;

        if let Some(ref key_id) = target.explicit_key_id {
            tried_key_ids.push(key_id.clone());
            match try_auth_with_stored_key(ctx, handle, username, key_id).await {
                Ok((outcome, pk)) => {
                    if outcome.succeeded {
                        return Ok(());
                    }
                    explicit_pub_key = pk;
                    pubkey_partial_success = outcome.partial_success;
                    apply_outcome(
                        &outcome,
                        &mut allowed,
                        &mut last_error,
                        "Configured SSH key was rejected by server",
                    );
                }
                Err(FlipError::Cancelled(m)) => return Err(FlipError::Cancelled(m)),
                Err(e) => {
                    last_error = Some(e.to_string());
                }
            }
        }

        // Try ssh-agent if socket exists and first factor hasn't already partially succeeded:
        // - If `identities_only` AND explicit key configured -> ONLY match that explicit public key in agent!
        // - If `!identities_only` -> try agent keys up to `MAX_BLIND_AGENT_ATTEMPTS` to avoid MaxAuthTries!
        if !pubkey_partial_success
            && allowed.iter().any(|m| m == "publickey")
            && let Some(ref sock_path) = target.agent_sock_path
            && is_agent_path(sock_path)
            && (!target.identities_only || explicit_pub_key.is_some())
        {
            match try_auth_with_agent(
                ctx,
                handle,
                username,
                sock_path,
                if target.identities_only {
                    explicit_pub_key.as_ref()
                } else {
                    None
                },
            )
            .await
            {
                Ok(outcome) => {
                    if outcome.succeeded {
                        return Ok(());
                    }
                    if outcome.partial_success || !outcome.remaining_methods.is_empty() {
                        apply_outcome(
                            &outcome,
                            &mut allowed,
                            &mut last_error,
                            "ssh-agent keys were not accepted",
                        );
                    } else if last_error.is_none() {
                        last_error = Some("ssh-agent keys were not accepted".into());
                    }
                }
                Err(e) => {
                    ctx.log(
                        ConnectionStage::Authenticating,
                        "warn",
                        format!("ssh-agent auth skipped/failed: {e}"),
                    );
                }
            }
        }
    }

    // Step 2: Keyboard-Interactive (auto-answers single password prompt ONCE if stored password exists)
    if allowed.iter().any(|m| m == "keyboard-interactive") {
        let auto_pw = if !auto_password_tried {
            target.stored_password.as_deref().map(|z| z.as_str())
        } else {
            None
        };
        match try_auth_kbd_int(ctx, handle, username, auto_pw, &mut auto_password_tried).await {
            Ok(outcome) => {
                if outcome.succeeded {
                    return Ok(());
                }
                apply_outcome(
                    &outcome,
                    &mut allowed,
                    &mut last_error,
                    "keyboard-interactive authentication failed",
                );
            }
            Err(FlipError::Cancelled(m)) => return Err(FlipError::Cancelled(m)),
            Err(e) => {
                last_error = Some(e.to_string());
            }
        }
    }

    // Step 3: Password (auto-try stored password ONCE if available)
    if allowed.iter().any(|m| m == "password")
        && !auto_password_tried
        && let Some(ref pw) = target.stored_password
    {
        ctx.log(
            ConnectionStage::Authenticating,
            "info",
            "Trying stored password authentication…",
        );
        match handle.authenticate_password(username, pw.as_str()).await {
            Ok(res) if res.success() => {
                ctx.log(
                    ConnectionStage::Authenticating,
                    "info",
                    "Authenticated via stored password",
                );
                return Ok(());
            }
            Ok(res) => {
                let outcome = outcome_from_auth_result(&res);
                if !outcome.partial_success {
                    ctx.log(
                        ConnectionStage::Authenticating,
                        "warn",
                        "Stored password rejected",
                    );
                }
                apply_outcome(
                    &outcome,
                    &mut allowed,
                    &mut last_error,
                    "Stored password was rejected by server",
                );
            }
            Err(e) => {
                return Err(FlipError::SshAuthFailed {
                    stage: "authenticating".into(),
                    message: format!("Password authentication disconnected: {e}"),
                });
            }
        }
    }

    // Step 4: Interactive MFA-aware authentication loop (up to 6 rounds so multi-factor chains
    // like publickey -> keyboard-interactive or password -> 2FA can advance cleanly).
    let stored_keys: Vec<SshKeyRecord> = ctx.store.list_ssh_keys().unwrap_or_default();
    let compute_interactive_methods = |allowed_now: &[String]| -> Vec<String> {
        let mut list: Vec<String> = allowed_now
            .iter()
            .filter(|m| {
                *m == "password"
                    || *m == "keyboard-interactive"
                    || (*m == "publickey" && !stored_keys.is_empty())
            })
            .cloned()
            .collect();
        if list.is_empty() {
            list = allowed_now.to_vec();
        }
        list
    };

    let mut failed_rounds = 0usize;
    let mut total_rounds = 0usize;
    while failed_rounds < 3 && total_rounds < 6 {
        total_rounds += 1;
        let interactive_methods = compute_interactive_methods(&allowed);
        let chosen_method = if interactive_methods.len() == 1 {
            interactive_methods[0].clone()
        } else {
            match ctx
                .prompt(AuthPromptKind::AuthInteractive {
                    host: target.address.clone(),
                    username: username.to_string(),
                    methods: interactive_methods.clone(),
                    last_error: last_error.clone(),
                })
                .await?
            {
                AuthPromptResponse::AuthMethodSelected { method } => method,
                AuthPromptResponse::Cancel => {
                    return Err(FlipError::Cancelled(
                        "authentication cancelled by user".into(),
                    ));
                }
                _ => {
                    return Err(FlipError::SshAuthMethodsExhausted(
                        last_error.unwrap_or_else(|| "authentication failed".into()),
                    ));
                }
            }
        };

        match chosen_method.as_str() {
            "password" => {
                let resp = ctx
                    .prompt(AuthPromptKind::Password {
                        host: target.address.clone(),
                        username: username.to_string(),
                        retry_reason: last_error.clone(),
                    })
                    .await?;
                match resp {
                    AuthPromptResponse::Password { password } => {
                        let pw = Zeroizing::new(password);
                        match handle.authenticate_password(username, pw.as_str()).await {
                            Ok(r) if r.success() => {
                                ctx.log(
                                    ConnectionStage::Authenticating,
                                    "info",
                                    "Authenticated via interactive password",
                                );
                                return Ok(());
                            }
                            Ok(r) => {
                                let outcome = outcome_from_auth_result(&r);
                                if !outcome.partial_success {
                                    failed_rounds += 1;
                                    ctx.log(
                                        ConnectionStage::Authenticating,
                                        "warn",
                                        "Interactive password rejected",
                                    );
                                }
                                apply_outcome(
                                    &outcome,
                                    &mut allowed,
                                    &mut last_error,
                                    "Invalid password",
                                );
                            }
                            Err(e) => {
                                return Err(FlipError::SshAuthFailed {
                                    stage: "authenticating".into(),
                                    message: format!(
                                        "Server closed connection after auth failure: {e}"
                                    ),
                                });
                            }
                        }
                    }
                    _ => return Err(FlipError::Cancelled("password prompt cancelled".into())),
                }
            }
            "keyboard-interactive" => {
                let mut dummy = true;
                match try_auth_kbd_int(ctx, handle, username, None, &mut dummy).await {
                    Ok(outcome) => {
                        if outcome.succeeded {
                            return Ok(());
                        }
                        if !outcome.partial_success {
                            failed_rounds += 1;
                        }
                        apply_outcome(
                            &outcome,
                            &mut allowed,
                            &mut last_error,
                            "keyboard-interactive rejected",
                        );
                    }
                    Err(FlipError::Cancelled(m)) => return Err(FlipError::Cancelled(m)),
                    Err(e) => {
                        return Err(FlipError::SshAuthFailed {
                            stage: "authenticating".into(),
                            message: e.to_string(),
                        });
                    }
                }
            }
            "publickey" => {
                let remaining_keys: Vec<SshKeyRecord> = stored_keys
                    .iter()
                    .filter(|k| !tried_key_ids.contains(&k.id))
                    .cloned()
                    .collect();
                let candidates = if remaining_keys.is_empty() {
                    stored_keys.clone()
                } else {
                    remaining_keys
                };
                if candidates.is_empty() {
                    last_error = Some("No SSH keys available in keychain".into());
                    failed_rounds += 1;
                    continue;
                }
                let resp = ctx
                    .prompt(AuthPromptKind::ChooseKey {
                        keys: candidates,
                        last_error: last_error.clone(),
                    })
                    .await?;
                match resp {
                    AuthPromptResponse::KeySelected { key_id } => {
                        tried_key_ids.push(key_id.clone());
                        match try_auth_with_stored_key(ctx, handle, username, &key_id).await {
                            Ok((outcome, _)) => {
                                if outcome.succeeded {
                                    return Ok(());
                                }
                                if !outcome.partial_success {
                                    failed_rounds += 1;
                                }
                                apply_outcome(
                                    &outcome,
                                    &mut allowed,
                                    &mut last_error,
                                    "Selected SSH key was rejected by server",
                                );
                            }
                            Err(FlipError::Cancelled(m)) => return Err(FlipError::Cancelled(m)),
                            Err(e) => {
                                failed_rounds += 1;
                                last_error = Some(e.to_string());
                            }
                        }
                    }
                    _ => return Err(FlipError::Cancelled("key selection cancelled".into())),
                }
            }
            _ => {
                break;
            }
        }
    }

    Err(FlipError::SshAuthMethodsExhausted(
        last_error.unwrap_or_else(|| "All SSH authentication methods failed".into()),
    ))
}

async fn try_auth_with_stored_key(
    ctx: &SshConnectContext,
    handle: &mut client::Handle<FlipSshHandler>,
    username: &str,
    key_id: &str,
) -> FlipResult<(AuthStepOutcome, Option<PublicKey>)> {
    use crate::store::entities::{decode_any_private_key, is_private_key_encrypted};

    let (rec, pem, stored_passphrase) = ctx.store.load_ssh_key_material(key_id)?;
    let encrypted = is_private_key_encrypted(pem.as_str());

    let unlocked_key = if encrypted {
        let mut maybe_pw = stored_passphrase;
        let mut retry_reason: Option<String> = None;
        let mut decrypted: Option<PrivateKey> = None;

        for _attempt in 0..3 {
            if let Some(ref pw) = maybe_pw {
                match decode_any_private_key(pem.as_str(), Some(pw.as_str())) {
                    Ok(k) => {
                        decrypted = Some(k);
                        break;
                    }
                    Err(_) => {
                        retry_reason = Some("Passphrase did not unlock key".into());
                        maybe_pw = None;
                    }
                }
            }
            let resp = ctx
                .prompt(AuthPromptKind::RequestPassphrase {
                    key_id: Some(rec.id.clone()),
                    key_label: rec.label.clone(),
                    key_path: rec.private_key_path.clone(),
                    retry_reason: retry_reason.clone(),
                })
                .await?;
            match resp {
                AuthPromptResponse::Passphrase { passphrase, save } => {
                    let pw = Zeroizing::new(passphrase);
                    match decode_any_private_key(pem.as_str(), Some(pw.as_str())) {
                        Ok(k) => {
                            if save {
                                let _ = ctx.store.save_ssh_key_passphrase(&rec.id, pw.as_str());
                            }
                            decrypted = Some(k);
                            break;
                        }
                        Err(_) => {
                            retry_reason = Some("Wrong passphrase, try again".into());
                        }
                    }
                }
                _ => return Err(FlipError::Cancelled("passphrase prompt cancelled".into())),
            }
        }

        match decrypted {
            Some(k) => k,
            None => {
                return Err(FlipError::SshAuthFailed {
                    stage: "authenticating".into(),
                    message: format!("Failed to decrypt SSH key '{}'", rec.label),
                });
            }
        }
    } else {
        decode_any_private_key(pem.as_str(), None).map_err(|e| {
            FlipError::Crypto(format!("failed to parse SSH key '{}': {e}", rec.label))
        })?
    };

    let pub_key = unlocked_key.public_key().clone();

    let rsa_hash = if unlocked_key.algorithm().is_rsa() {
        handle
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten()
    } else {
        None
    };
    let key_arc = Arc::new(unlocked_key);

    // Try attached OpenSSH user certificates first if present
    if let Ok(certs) = ctx.store.list_certificates_for_key(key_id) {
        for c in certs {
            if let Ok(cert) = c.certificate.parse::<Certificate>() {
                ctx.log(
                    ConnectionStage::Authenticating,
                    "info",
                    format!("Trying OpenSSH certificate '{}'…", c.label),
                );
                if let Ok(res) = handle
                    .authenticate_openssh_cert(
                        username,
                        PrivateKeyWithHashAlg::new(Arc::clone(&key_arc), rsa_hash),
                        cert,
                    )
                    .await
                {
                    let outcome = outcome_from_auth_result(&res);
                    if outcome.succeeded {
                        ctx.log(
                            ConnectionStage::Authenticating,
                            "info",
                            format!("Authenticated via OpenSSH certificate '{}'", c.label),
                        );
                        return Ok((outcome, Some(pub_key)));
                    }
                    if outcome.partial_success {
                        ctx.log(
                            ConnectionStage::Authenticating,
                            "info",
                            format!(
                                "OpenSSH certificate '{}' partially authenticated; proceeding to next factor",
                                c.label
                            ),
                        );
                        return Ok((outcome, Some(pub_key)));
                    }
                }
            }
        }
    }

    ctx.log(
        ConnectionStage::Authenticating,
        "info",
        format!("Trying SSH key '{}' ({})…", rec.label, rec.key_type),
    );
    let res = handle
        .authenticate_publickey(username, PrivateKeyWithHashAlg::new(key_arc, rsa_hash))
        .await
        .map_err(|e| FlipError::SshAuthFailed {
            stage: "authenticating".into(),
            message: format!("Public key authentication failed: {e}"),
        })?;
    let outcome = outcome_from_auth_result(&res);
    if outcome.succeeded {
        ctx.log(
            ConnectionStage::Authenticating,
            "info",
            format!("Authenticated via SSH key '{}'", rec.label),
        );
    } else if !outcome.partial_success {
        ctx.log(
            ConnectionStage::Authenticating,
            "warn",
            format!("SSH key '{}' rejected by server", rec.label),
        );
    }
    Ok((outcome, Some(pub_key)))
}

async fn try_auth_with_agent(
    ctx: &SshConnectContext,
    handle: &mut client::Handle<FlipSshHandler>,
    username: &str,
    sock_path: &Path,
    filter_pubkey: Option<&PublicKey>,
) -> FlipResult<AuthStepOutcome> {
    let stream = open_agent(sock_path)
        .await
        .map_err(|e| FlipError::SshAuthFailed {
            stage: "authenticating".into(),
            message: format!("failed to connect to ssh-agent: {e}"),
        })?;
    let mut agent = AgentClient::connect(stream);
    let identities = agent
        .request_identities()
        .await
        .map_err(|e| FlipError::SshAuthFailed {
            stage: "authenticating".into(),
            message: format!("ssh-agent request_identities failed: {e}"),
        })?;

    if identities.is_empty() {
        return Ok(AuthStepOutcome::default());
    }

    let mut attempts = 0usize;
    let mut last_outcome = AuthStepOutcome::default();
    for id in identities {
        let (pk, maybe_cert): (PublicKey, Option<Certificate>) = match id {
            russh::keys::agent::AgentIdentity::PublicKey { key, .. } => (key, None),
            russh::keys::agent::AgentIdentity::Certificate { certificate, .. } => {
                let pub_key: PublicKey = certificate.public_key().clone().into();
                (pub_key, Some(certificate))
            }
        };

        if let Some(expected) = filter_pubkey
            && pk.key_data() != expected.key_data()
        {
            continue;
        }

        if filter_pubkey.is_none() && attempts >= MAX_BLIND_AGENT_ATTEMPTS {
            ctx.log(
                ConnectionStage::Authenticating,
                "warn",
                format!(
                    "Stopped blind ssh-agent attempts at {MAX_BLIND_AGENT_ATTEMPTS} keys to avoid server MaxAuthTries disconnect"
                ),
            );
            break;
        }
        attempts += 1;

        let rsa_hash = if pk.algorithm().is_rsa() {
            handle
                .best_supported_rsa_hash()
                .await
                .ok()
                .flatten()
                .flatten()
        } else {
            None
        };

        let fp = pk.fingerprint(HashAlg::Sha256).to_string();
        let algo_obj = pk.algorithm();
        let algo = algo_obj.as_str();
        let is_sk = algo.starts_with("sk-");

        if let Some(cert) = maybe_cert {
            ctx.log(
                ConnectionStage::Authenticating,
                "info",
                format!("Trying ssh-agent OpenSSH certificate ({algo}, {fp})…"),
            );
            match handle
                .authenticate_certificate_with(username, cert, rsa_hash, &mut agent)
                .await
            {
                Ok(res) => {
                    let outcome = outcome_from_auth_result(&res);
                    if outcome.succeeded {
                        ctx.log(
                            ConnectionStage::Authenticating,
                            "info",
                            format!("Authenticated via ssh-agent OpenSSH certificate ({fp})"),
                        );
                        return Ok(outcome);
                    }
                    if outcome.partial_success {
                        return Ok(outcome);
                    }
                    last_outcome = outcome;
                }
                Err(e) => {
                    return Err(FlipError::SshAuthFailed {
                        stage: "authenticating".into(),
                        message: format!("ssh-agent certificate authentication interrupted: {e}"),
                    });
                }
            }
            continue;
        }

        ctx.log(
            ConnectionStage::Authenticating,
            "info",
            if is_sk {
                format!("Trying FIDO2/Security Key ({algo}, {fp}) — touch your security key if blinking…")
            } else {
                format!("Trying ssh-agent key ({algo}, {fp})…")
            },
        );
        match handle
            .authenticate_publickey_with(username, pk, rsa_hash, &mut agent)
            .await
        {
            Ok(res) => {
                let outcome = outcome_from_auth_result(&res);
                if outcome.succeeded {
                    ctx.log(
                        ConnectionStage::Authenticating,
                        "info",
                        format!("Authenticated via ssh-agent key ({fp})"),
                    );
                    return Ok(outcome);
                }
                if outcome.partial_success {
                    return Ok(outcome);
                }
                last_outcome = outcome;
            }
            Err(e) => {
                return Err(FlipError::SshAuthFailed {
                    stage: "authenticating".into(),
                    message: format!("ssh-agent authentication interrupted: {e}"),
                });
            }
        }
    }
    Ok(last_outcome)
}

async fn try_auth_kbd_int(
    ctx: &SshConnectContext,
    handle: &mut client::Handle<FlipSshHandler>,
    username: &str,
    auto_password: Option<&str>,
    auto_password_used: &mut bool,
) -> FlipResult<AuthStepOutcome> {
    ctx.log(
        ConnectionStage::Authenticating,
        "info",
        "Trying keyboard-interactive authentication…",
    );
    let mut state = handle
        .authenticate_keyboard_interactive_start(username, None)
        .await
        .map_err(|e| FlipError::SshAuthFailed {
            stage: "authenticating".into(),
            message: format!("keyboard-interactive start failed: {e}"),
        })?;

    for _step in 0..6 {
        match state {
            KeyboardInteractiveAuthResponse::Success => {
                ctx.log(
                    ConnectionStage::Authenticating,
                    "info",
                    "Authenticated via keyboard-interactive",
                );
                return Ok(AuthStepOutcome {
                    succeeded: true,
                    partial_success: false,
                    remaining_methods: Vec::new(),
                });
            }
            KeyboardInteractiveAuthResponse::Failure {
                remaining_methods,
                partial_success,
            } => {
                return Ok(AuthStepOutcome {
                    succeeded: false,
                    partial_success,
                    remaining_methods: format_method_set(&remaining_methods),
                });
            }
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                if prompts.is_empty() {
                    state = handle
                        .authenticate_keyboard_interactive_respond(Vec::new())
                        .await
                        .map_err(|e| FlipError::SshAuthFailed {
                            stage: "authenticating".into(),
                            message: format!("keyboard-interactive respond failed: {e}"),
                        })?;
                    continue;
                }

                // §6.3 auto-answer rule: single non-echo password prompt + stored password -> auto-answer ONCE
                let is_single_pw_prompt = prompts.len() == 1
                    && !prompts[0].echo
                    && (prompts[0].prompt.trim().is_empty()
                        || prompts[0].prompt.to_ascii_lowercase().contains("password"));

                if is_single_pw_prompt
                    && !*auto_password_used
                    && let Some(pw) = auto_password
                {
                    *auto_password_used = true;
                    ctx.log(
                        ConnectionStage::Authenticating,
                        "info",
                        "Auto-answering single keyboard-interactive password prompt with stored password",
                    );
                    state = handle
                        .authenticate_keyboard_interactive_respond(vec![pw.to_string()])
                        .await
                        .map_err(|e| FlipError::SshAuthFailed {
                            stage: "authenticating".into(),
                            message: format!("keyboard-interactive respond failed: {e}"),
                        })?;
                    continue;
                }

                let ui_prompts: Vec<KbdIntPromptItem> = prompts
                    .into_iter()
                    .map(|p| KbdIntPromptItem {
                        prompt: p.prompt,
                        echo: p.echo,
                    })
                    .collect();

                let resp = ctx
                    .prompt(AuthPromptKind::KeyboardInteractive {
                        name,
                        instructions,
                        prompts: ui_prompts,
                    })
                    .await?;
                match resp {
                    AuthPromptResponse::KeyboardInteractive { responses } => {
                        state = handle
                            .authenticate_keyboard_interactive_respond(responses)
                            .await
                            .map_err(|e| FlipError::SshAuthFailed {
                                stage: "authenticating".into(),
                                message: format!("keyboard-interactive respond failed: {e}"),
                            })?;
                    }
                    _ => {
                        return Err(FlipError::Cancelled(
                            "keyboard-interactive cancelled by user".into(),
                        ));
                    }
                }
            }
        }
    }
    Ok(AuthStepOutcome::default())
}

#[cfg(test)]
mod plan2_auth_tests {
    use super::*;
    use russh::MethodKind;

    #[test]
    fn outcome_from_auth_result_preserves_mfa_partial_success_and_remaining_methods() {
        let mut remaining = russh::MethodSet::empty();
        remaining.push(MethodKind::KeyboardInteractive);
        remaining.push(MethodKind::Password);

        let partial = outcome_from_auth_result(&client::AuthResult::Failure {
            remaining_methods: remaining,
            partial_success: true,
        });
        assert!(!partial.succeeded);
        assert!(partial.partial_success);
        assert!(
            partial
                .remaining_methods
                .iter()
                .any(|m| m == "keyboard-interactive")
        );
        assert!(partial.remaining_methods.iter().any(|m| m == "password"));
        assert!(!partial.remaining_methods.iter().any(|m| m == "publickey"));

        let ok = outcome_from_auth_result(&client::AuthResult::Success);
        assert!(ok.succeeded);
        assert!(!ok.partial_success);
        assert!(ok.remaining_methods.is_empty());
    }
}
