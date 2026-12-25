use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use data_encoding::HEXLOWER;
use russh::client;
use sha2::{Digest, Sha256};

use crate::error::FlipResult;
use crate::ssh::client::{
    AuthenticatedSshHandle, FlipSshHandler, JumpChainGuard, RemoteForwardTable,
    ResolvedConnectTarget, SshConnectContext, open_ssh_authenticated_handle,
};
use crate::store::new_uuid_v7;

/// Default maximum concurrent channel leases multiplexed onto a single SSH transport before
/// spilling over to a fresh transport (stays conservatively below OpenSSH default `MaxSessions=10`).
pub const DEFAULT_MAX_LEASES_PER_TRANSPORT: usize = 8;

/// Default linger period after the last lease on a pooled transport is released so opening a
/// follow-up tab/SFTP/PF rule within seconds reuses the authenticated connection without 2FA.
pub const DEFAULT_IDLE_LINGER: Duration = Duration::from_secs(20);

/// Bucket key for `SshTransportPool`.
///
/// Guarantees:
/// - Any change to host address, port, credentials, proxy/jump chain, strict host-key mode,
///   agent forwarding, or username yields a distinct key (never reuses stale config).
/// - `private_mode` sessions always receive a unique `private_isolation_key` so private
///   transports are strictly isolated from non-private sessions and from each other.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TransportPoolKey {
    pub connection_identity_hash: String,
    pub private_isolation_key: Option<String>,
    pub agent_forwarding: bool,
    pub username: String,
}

impl TransportPoolKey {
    pub fn from_target(target: &ResolvedConnectTarget) -> Self {
        let mut h = Sha256::new();
        h.update(b"flip-ssh-pool-v1|");
        if let Some(ref cid) = target.connection_identity_hash {
            h.update(b"cid:");
            h.update(cid.as_bytes());
        } else {
            h.update(b"adhoc:");
        }
        h.update(b"|host_id:");
        h.update(target.host_id.as_deref().unwrap_or("").as_bytes());
        h.update(b"|addr:");
        h.update(target.address.trim().to_ascii_lowercase().as_bytes());
        h.update(b"|port:");
        h.update(target.port.to_be_bytes());
        h.update(b"|alias:");
        h.update(target.host_key_alias.as_deref().unwrap_or("").as_bytes());
        h.update(b"|key:");
        h.update(target.explicit_key_id.as_deref().unwrap_or("").as_bytes());
        h.update(b"|idonly:");
        h.update([u8::from(target.identities_only)]);
        h.update(b"|strict:");
        h.update([u8::from(target.strict_host_key_checking)]);
        h.update(b"|chain:");
        h.update(target.host_chain_id.as_deref().unwrap_or("").as_bytes());
        h.update(b"|pcmd:");
        h.update(target.proxy_command.as_deref().unwrap_or("").as_bytes());
        h.update(b"|proxy:");
        if let Some(ref p) = target.proxy {
            h.update(
                format!(
                    "{:?}:{}:{}:{}",
                    p.proxy_type,
                    p.host,
                    p.port,
                    p.username.as_deref().unwrap_or("")
                )
                .as_bytes(),
            );
        }
        h.update(b"|kh_override:");
        let kh_path_owned: Option<std::path::PathBuf> = target
            .system_known_hosts_path
            .clone()
            .or_else(|| dirs::home_dir().map(|d| d.join(".ssh").join("known_hosts")));
        if let Some(ref p) = target.system_known_hosts_path {
            h.update(p.to_string_lossy().as_bytes());
        }
        // Fingerprint system known_hosts so adding `@revoked` or rotating a host key
        // immediately invalidates reuse of any lingering pooled transport.
        h.update(b"|kh_fp:");
        if let Some(ref kh_path) = kh_path_owned
            && let Ok(meta) = std::fs::metadata(kh_path)
        {
            if meta.len() <= 2 * 1024 * 1024 {
                if let Ok(bytes) = std::fs::read(kh_path) {
                    h.update(Sha256::digest(&bytes));
                }
            } else {
                h.update(meta.len().to_be_bytes());
                if let Ok(mtime) = meta.modified()
                    && let Ok(dur) = mtime.duration_since(std::time::UNIX_EPOCH)
                {
                    h.update(dur.as_nanos().to_be_bytes());
                }
            }
        }
        h.update(b"|agent_override:");
        if let Some(ref p) = target.agent_sock_path {
            h.update(p.to_string_lossy().as_bytes());
        }
        h.update(b"|dial:");
        if let Some((ref dh, dp)) = target.dial_endpoint {
            h.update(dh.as_bytes());
            h.update(dp.to_be_bytes());
        }
        h.update(b"|pw_set:");
        if let Some(ref pw) = target.stored_password {
            // Hash stored password into the bucket key so rotating a host's password invalidates
            // reuse without ever storing plaintext password bytes in the key.
            let pw_hash = Sha256::digest(pw.as_bytes());
            h.update(pw_hash);
        }

        let private_isolation_key = if target.private_mode || !target.multiplexing_enabled {
            Some(new_uuid_v7())
        } else {
            None
        };

        Self {
            connection_identity_hash: HEXLOWER.encode(&h.finalize()),
            private_isolation_key,
            agent_forwarding: target.agent_forwarding,
            username: target.username.clone().unwrap_or_default(),
        }
    }

    pub fn is_isolated(&self) -> bool {
        self.private_isolation_key.is_some()
    }
}

pub struct PooledTransportEntry {
    pub entry_id: u64,
    pub handle: Arc<client::Handle<FlipSshHandler>>,
    pub chain_guard: Option<Arc<JumpChainGuard>>,
    pub remote_forwards: RemoteForwardTable,
    pub negotiated_kex: Option<String>,
    pub negotiated_cipher: Option<String>,
    pub negotiated_host_key: Option<String>,
    active_leases: AtomicUsize,
    max_leases: AtomicUsize,
    idle_seq: AtomicU64,
    evicted: AtomicBool,
}

impl PooledTransportEntry {
    fn from_authenticated(
        entry_id: u64,
        auth: AuthenticatedSshHandle,
        max_leases: usize,
        evicted: bool,
    ) -> Self {
        Self {
            entry_id,
            handle: Arc::new(auth.handle),
            chain_guard: auth.chain_guard,
            remote_forwards: auth.remote_forwards,
            negotiated_kex: auth.negotiated_kex,
            negotiated_cipher: auth.negotiated_cipher,
            negotiated_host_key: auth.negotiated_host_key,
            active_leases: AtomicUsize::new(1),
            max_leases: AtomicUsize::new(max_leases.max(1)),
            idle_seq: AtomicU64::new(1),
            evicted: AtomicBool::new(evicted),
        }
    }

    pub fn active_leases(&self) -> usize {
        self.active_leases.load(Ordering::Acquire)
    }

    fn is_usable(&self) -> bool {
        !self.evicted.load(Ordering::Acquire) && !self.handle.is_closed()
    }

    fn try_acquire_slot(&self) -> bool {
        if !self.is_usable() {
            return false;
        }
        let limit = self.max_leases.load(Ordering::Acquire);
        let mut cur = self.active_leases.load(Ordering::Acquire);
        loop {
            if cur >= limit || !self.is_usable() {
                return false;
            }
            match self.active_leases.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.idle_seq.fetch_add(1, Ordering::AcqRel);
                    return true;
                }
                Err(next) => cur = next,
            }
        }
    }

    fn disconnect_now(self: Arc<Self>, reason: &'static str) {
        let handle = Arc::clone(&self.handle);
        let chain_guard = self.chain_guard.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = tokio::time::timeout(
                    Duration::from_millis(800),
                    handle.disconnect(russh::Disconnect::ByApplication, reason, "en"),
                )
                .await;
                if let Some(cg) = chain_guard {
                    cg.teardown_now();
                }
            });
        } else if let Some(cg) = chain_guard {
            cg.teardown_now();
        }
    }
}

/// RAII lease over a pooled (or isolated) SSH transport.
/// Dropping the lease decrements `active_leases`; only when the last lease drops does the
/// transport begin `idle_linger` (or immediately disconnect if evicted/isolated).
pub struct PooledSshLease {
    pool: Arc<SshTransportPool>,
    key: TransportPoolKey,
    entry: Arc<PooledTransportEntry>,
    reused: bool,
    released: AtomicBool,
}

impl PooledSshLease {
    pub fn handle(&self) -> &Arc<client::Handle<FlipSshHandler>> {
        &self.entry.handle
    }

    pub fn chain_guard(&self) -> Option<&Arc<JumpChainGuard>> {
        self.entry.chain_guard.as_ref()
    }

    pub fn remote_forwards(&self) -> &RemoteForwardTable {
        &self.entry.remote_forwards
    }

    pub fn negotiated_kex(&self) -> Option<String> {
        self.entry.negotiated_kex.clone()
    }

    pub fn negotiated_cipher(&self) -> Option<String> {
        self.entry.negotiated_cipher.clone()
    }

    pub fn negotiated_host_key(&self) -> Option<String> {
        self.entry.negotiated_host_key.clone()
    }

    pub fn was_reused(&self) -> bool {
        self.reused
    }

    pub fn entry_id(&self) -> u64 {
        self.entry.entry_id
    }

    pub fn active_leases(&self) -> usize {
        self.entry.active_leases()
    }

    pub fn is_shared(&self) -> bool {
        self.entry.active_leases() > 1
    }

    /// Cap this entry's max leases to its current occupancy (used when the remote server rejects
    /// additional channels due to `MaxSessions`) so subsequent callers spill over to a new transport.
    pub fn mark_capacity_saturated(&self) {
        let cur = self.entry.active_leases().max(1);
        self.entry.max_leases.fetch_min(cur, Ordering::AcqRel);
    }

    /// Evict this transport from the pool immediately (e.g. after unexpected disconnect or zombie
    /// probe failure) so no subsequent caller borrows a dead handle.
    pub fn invalidate_transport(&self) {
        self.pool.evict_entry(&self.key, self.entry.entry_id);
    }

    /// Explicitly release the lease (idempotent; also invoked automatically on `Drop`).
    pub fn release_now(&self) {
        if self.released.swap(true, Ordering::AcqRel) {
            return;
        }
        self.pool.release_entry(&self.key, &self.entry);
    }
}

impl Drop for PooledSshLease {
    fn drop(&mut self) {
        self.release_now();
    }
}

/// Shared SSH transport multiplexing pool with per-bucket leasing, `MaxSessions` spillover,
/// idle linger, and strict `private_mode` isolation.
pub struct SshTransportPool {
    buckets: Mutex<HashMap<TransportPoolKey, Vec<Arc<PooledTransportEntry>>>>,
    next_entry_id: AtomicU64,
    max_leases_per_transport: usize,
    idle_linger: Duration,
}

impl Default for SshTransportPool {
    fn default() -> Self {
        Self::new()
    }
}

impl SshTransportPool {
    pub fn new() -> Self {
        Self::with_config(DEFAULT_MAX_LEASES_PER_TRANSPORT, DEFAULT_IDLE_LINGER)
    }

    pub fn with_config(max_leases_per_transport: usize, idle_linger: Duration) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            next_entry_id: AtomicU64::new(1),
            max_leases_per_transport: max_leases_per_transport.max(1),
            idle_linger,
        }
    }

    /// Try to acquire a lease from an already-authenticated pooled transport without dialing.
    pub fn try_acquire_existing(
        self: &Arc<Self>,
        target: &ResolvedConnectTarget,
    ) -> Option<PooledSshLease> {
        let key = TransportPoolKey::from_target(target);
        if key.is_isolated() {
            return None;
        }
        self.try_acquire_by_key(&key)
    }

    fn try_acquire_by_key(self: &Arc<Self>, key: &TransportPoolKey) -> Option<PooledSshLease> {
        let mut buckets = self.buckets.lock().unwrap();
        let list = buckets.get_mut(key)?;
        list.retain(|e| e.is_usable());
        for entry in list.iter() {
            if entry.try_acquire_slot() {
                return Some(PooledSshLease {
                    pool: Arc::clone(self),
                    key: key.clone(),
                    entry: Arc::clone(entry),
                    reused: true,
                    released: AtomicBool::new(false),
                });
            }
        }
        if list.is_empty() {
            buckets.remove(key);
        }
        None
    }

    /// Acquire a lease from the pool, or establish a new authenticated SSH transport and register
    /// it in the pool (unless `private_mode` or multiplexing is disabled, in which case the
    /// transport is strictly isolated and torn down immediately when its lease drops).
    pub async fn acquire_or_connect(
        self: &Arc<Self>,
        ctx: Arc<SshConnectContext>,
        target: ResolvedConnectTarget,
    ) -> FlipResult<PooledSshLease> {
        let key = TransportPoolKey::from_target(&target);
        if !key.is_isolated()
            && let Some(lease) = self.try_acquire_by_key(&key)
        {
            return Ok(lease);
        }

        let auth = open_ssh_authenticated_handle(ctx, target).await?;
        Ok(self.register_authenticated(key, auth))
    }

    /// Register a newly established `AuthenticatedSshHandle` into the pool (or as an isolated
    /// lease if `key.is_isolated()`).
    pub fn register_authenticated(
        self: &Arc<Self>,
        key: TransportPoolKey,
        auth: AuthenticatedSshHandle,
    ) -> PooledSshLease {
        let entry_id = self.next_entry_id.fetch_add(1, Ordering::Relaxed);
        let isolated = key.is_isolated();
        let entry = Arc::new(PooledTransportEntry::from_authenticated(
            entry_id,
            auth,
            self.max_leases_per_transport,
            isolated,
        ));
        if !isolated {
            let mut buckets = self.buckets.lock().unwrap();
            buckets
                .entry(key.clone())
                .or_default()
                .push(Arc::clone(&entry));
        }
        PooledSshLease {
            pool: Arc::clone(self),
            key,
            entry,
            reused: false,
            released: AtomicBool::new(false),
        }
    }

    /// Remove a specific transport entry from the pool and mark it evicted.
    pub fn evict_entry(&self, key: &TransportPoolKey, entry_id: u64) {
        let mut buckets = self.buckets.lock().unwrap();
        if let Some(list) = buckets.get_mut(key) {
            for e in list.iter() {
                if e.entry_id == entry_id {
                    e.evicted.store(true, Ordering::Release);
                }
            }
            list.retain(|e| e.entry_id != entry_id && e.is_usable());
            if list.is_empty() {
                buckets.remove(key);
            }
        }
    }

    /// Evict any pooled entry matching a given `russh` handle pointer (used by recovery when a
    /// handle fails keepalive probe).
    pub fn evict_handle(&self, handle: &Arc<client::Handle<FlipSshHandler>>) {
        let mut buckets = self.buckets.lock().unwrap();
        buckets.retain(|_, list| {
            list.retain(|e| {
                if Arc::ptr_eq(&e.handle, handle) {
                    e.evicted.store(true, Ordering::Release);
                    false
                } else {
                    e.is_usable()
                }
            });
            !list.is_empty()
        });
    }

    /// Number of currently pooled (non-isolated) live transports across all buckets.
    pub fn pooled_transport_count(&self) -> usize {
        let buckets = self.buckets.lock().unwrap();
        buckets
            .values()
            .flat_map(|v| v.iter())
            .filter(|e| e.is_usable())
            .count()
    }

    /// Total active lease count across all pooled (non-isolated) transports.
    pub fn active_lease_count(&self) -> usize {
        let buckets = self.buckets.lock().unwrap();
        buckets
            .values()
            .flat_map(|v| v.iter())
            .filter(|e| e.is_usable())
            .map(|e| e.active_leases.load(Ordering::Acquire))
            .sum()
    }

    fn release_entry(self: &Arc<Self>, key: &TransportPoolKey, entry: &Arc<PooledTransportEntry>) {
        let prev = entry.active_leases.fetch_sub(1, Ordering::AcqRel);
        if prev > 1 {
            return;
        }
        // Last active lease released: if isolated, evicted, closed, or zero linger -> disconnect now.
        if key.is_isolated()
            || entry.evicted.load(Ordering::Acquire)
            || entry.handle.is_closed()
            || self.idle_linger.is_zero()
        {
            self.evict_entry(key, entry.entry_id);
            Arc::clone(entry).disconnect_now("transport idle or evicted");
            return;
        }

        // Schedule idle linger expiration; any new acquire increments `idle_seq` and cancels teardown.
        let seq = entry.idle_seq.load(Ordering::Acquire);
        let pool = Arc::clone(self);
        let key_clone = key.clone();
        let entry_clone = Arc::clone(entry);
        let linger = self.idle_linger;
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                tokio::time::sleep(linger).await;
                if entry_clone.active_leases.load(Ordering::Acquire) == 0
                    && entry_clone.idle_seq.load(Ordering::Acquire) == seq
                {
                    pool.evict_entry(&key_clone, entry_clone.entry_id);
                    entry_clone.disconnect_now("pooled transport idle timeout");
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_target(
        addr: &str,
        port: u16,
        user: &str,
        private_mode: bool,
    ) -> ResolvedConnectTarget {
        ResolvedConnectTarget {
            host_id: Some("h1".into()),
            label: "web-01".into(),
            address: addr.into(),
            port,
            host_key_alias: None,
            username: Some(user.into()),
            stored_password: None,
            explicit_key_id: None,
            identities_only: false,
            agent_forwarding: false,
            strict_host_key_checking: true,
            sync_system_known_hosts: false,
            proxy: None,
            proxy_command: None,
            proxy_password: None,
            keepalive_interval_secs: 30,
            keepalive_count_max: 3,
            auto_reconnect: true,
            env_variables: vec![],
            startup_snippet_id: None,
            host_chain_id: None,
            dial_endpoint: None,
            enable_shell_integration: true,
            system_known_hosts_path: None,
            agent_sock_path: None,
            private_mode,
            multiplexing_enabled: true,
            tmux_attach: None,
            host_tmux_config: None,
            connection_identity_hash: Some("hash-a".into()),
        }
    }

    #[test]
    fn pool_key_isolates_private_mode_and_config_changes() {
        let t1 = sample_target("10.0.0.1", 22, "deploy", false);
        let t2 = sample_target("10.0.0.1", 22, "deploy", false);
        assert_eq!(
            TransportPoolKey::from_target(&t1),
            TransportPoolKey::from_target(&t2)
        );

        // Private mode generates distinct isolated keys every time and never collides with normal mode
        let p1 = sample_target("10.0.0.1", 22, "deploy", true);
        let p2 = sample_target("10.0.0.1", 22, "deploy", true);
        let kp1 = TransportPoolKey::from_target(&p1);
        let kp2 = TransportPoolKey::from_target(&p2);
        assert!(kp1.is_isolated());
        assert_ne!(kp1, TransportPoolKey::from_target(&t1));
        assert_ne!(kp1, kp2);

        // Config change (e.g. port, agent forwarding, identity hash, username, multiplexing toggle) changes key
        let mut t_port = t1.clone();
        t_port.port = 2222;
        assert_ne!(
            TransportPoolKey::from_target(&t1),
            TransportPoolKey::from_target(&t_port)
        );

        let mut t_af = t1.clone();
        t_af.agent_forwarding = true;
        assert_ne!(
            TransportPoolKey::from_target(&t1),
            TransportPoolKey::from_target(&t_af)
        );

        let mut t_nomux = t1.clone();
        t_nomux.multiplexing_enabled = false;
        assert!(TransportPoolKey::from_target(&t_nomux).is_isolated());
    }
}
