use std::cmp::Ordering;
use std::collections::HashMap;

use crate::store::entities::{
    GroupRecord, HostChainRecord, HostRecord, IdentityRecord, SnippetRecord,
};

/// Lazily populated entity partition storing records in exact SQLite `ORDER BY`
/// order alongside an `id -> index` hash map for O(1) point lookups without
/// duplicating record payloads in memory.
#[derive(Debug)]
pub(crate) struct IndexedCache<T> {
    pub(crate) ordered: Vec<T>,
    pub(crate) by_id: HashMap<String, usize>,
}

impl<T> IndexedCache<T> {
    pub(crate) fn from_ordered(ordered: Vec<T>, id_of: impl Fn(&T) -> &str) -> Self {
        let mut by_id = HashMap::with_capacity(ordered.len());
        for (idx, item) in ordered.iter().enumerate() {
            by_id.insert(id_of(item).to_string(), idx);
        }
        Self { ordered, by_id }
    }

    pub(crate) fn get(&self, id: &str) -> Option<&T> {
        self.by_id.get(id).map(|&idx| &self.ordered[idx])
    }

    pub(crate) fn list(&self) -> &[T] {
        &self.ordered
    }

    pub(crate) fn upsert(
        &mut self,
        id: String,
        item: T,
        id_of: impl Fn(&T) -> &str,
        cmp: impl Fn(&T, &T) -> Ordering,
    ) {
        if let Some(&old_idx) = self.by_id.get(&id) {
            self.ordered[old_idx] = item;
            let left_ok = old_idx == 0
                || cmp(&self.ordered[old_idx - 1], &self.ordered[old_idx]) != Ordering::Greater;
            let right_ok = old_idx + 1 == self.ordered.len()
                || cmp(&self.ordered[old_idx], &self.ordered[old_idx + 1]) != Ordering::Greater;
            if left_ok && right_ok {
                return;
            }
            let item = self.ordered.remove(old_idx);
            let new_idx = self
                .ordered
                .partition_point(|existing| cmp(existing, &item) != Ordering::Greater);
            self.ordered.insert(new_idx, item);
            let lo = old_idx.min(new_idx);
            let hi = old_idx.max(new_idx);
            for (idx, rec) in self.ordered[lo..=hi].iter().enumerate() {
                self.by_id.insert(id_of(rec).to_string(), lo + idx);
            }
        } else {
            let new_idx = self
                .ordered
                .partition_point(|existing| cmp(existing, &item) != Ordering::Greater);
            self.ordered.insert(new_idx, item);
            for idx in self.by_id.values_mut() {
                if *idx >= new_idx {
                    *idx += 1;
                }
            }
            self.by_id.insert(id, new_idx);
        }
    }

    pub(crate) fn remove(&mut self, id: &str) -> bool {
        if let Some(old_idx) = self.by_id.remove(id) {
            self.ordered.remove(old_idx);
            for idx in self.by_id.values_mut() {
                if *idx > old_idx {
                    *idx -= 1;
                }
            }
            true
        } else {
            false
        }
    }
}

/// In-memory read-through entity cache owned by `Store`.
///
/// Lock ordering rule: ALWAYS acquire `Store.conn` BEFORE `Store.entity_cache`.
/// Never acquire `Store.conn` while holding a read or write guard on `Store.entity_cache`.
///
/// Security invariant: only non-secret entity metadata (`*Record` structs) is cached;
/// decrypted secrets and raw encrypted password blobs are never stored here.
#[derive(Debug, Default)]
pub(crate) struct EntityCache {
    pub(crate) groups: Option<IndexedCache<GroupRecord>>,
    pub(crate) hosts: Option<IndexedCache<HostRecord>>,
    pub(crate) identities: Option<IndexedCache<IdentityRecord>>,
    pub(crate) snippets: Option<IndexedCache<SnippetRecord>>,
    pub(crate) host_chains: Option<IndexedCache<HostChainRecord>>,
}

impl EntityCache {
    pub(crate) fn clear_all(&mut self) {
        self.groups = None;
        self.hosts = None;
        self.identities = None;
        self.snippets = None;
        self.host_chains = None;
    }

    /// Group mutations can affect inherited `effective_environment` and
    /// `effective_protection_mode` on descendant groups and member hosts.
    pub(crate) fn invalidate_groups_and_hosts(&mut self) {
        self.groups = None;
        self.hosts = None;
    }

    pub(crate) fn invalidate_hosts(&mut self) {
        self.hosts = None;
    }

    pub(crate) fn invalidate_identities(&mut self) {
        self.identities = None;
    }
}
