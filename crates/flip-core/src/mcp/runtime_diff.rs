use std::collections::VecDeque;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::redact::{redact_text, truncate_preserving_redaction};

/// Per-entry ceiling for redacted diff bodies retained in run-scoped memory (D2).
pub const MAX_RUNTIME_DIFF_ENTRY_BYTES: usize = 32 * 1024;
/// Global memory ceiling across all retained runtime diffs (D2).
pub const MAX_RUNTIME_DIFF_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of runtime diff entries retained (FIFO eviction; D2).
pub const MAX_RUNTIME_DIFF_ENTRIES: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeDiffRecord {
    pub audit_id: String,
    pub ts: String,
    pub tool: String,
    pub remote_path: String,
    pub target_label: String,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub truncated: bool,
    pub diff_text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PendingRuntimeDiff {
    pub tool: String,
    pub remote_path: String,
    pub target_label: String,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub raw_diff: String,
    pub rollback_id: Option<String>,
}

struct RuntimeDiffInner {
    entries: VecDeque<RuntimeDiffRecord>,
    used_bytes: usize,
}

/// Run-scoped, bounded, redacted-only in-memory Diff store for AI Ops Center (v0.5.0 D2).
///
/// Guarantees:
/// - Diff bodies are NEVER persisted to SQLite.
/// - Every inserted diff passes through `crate::redact::redact_text` BEFORE storage and is
///   safely truncated at `MAX_RUNTIME_DIFF_ENTRY_BYTES` (`32 KiB`) without splitting redaction tokens.
/// - Global capacity is strictly capped by BOTH `MAX_RUNTIME_DIFF_ENTRIES` (`200`) and
///   `MAX_RUNTIME_DIFF_TOTAL_BYTES` (`16 MiB`) with deterministic FIFO eviction.
/// - Private sessions are refused and never inserted.
pub struct RuntimeDiffStore {
    max_entry_bytes: usize,
    max_total_bytes: usize,
    max_entries: usize,
    inner: Mutex<RuntimeDiffInner>,
}

impl Default for RuntimeDiffStore {
    fn default() -> Self {
        Self::new(
            MAX_RUNTIME_DIFF_ENTRY_BYTES,
            MAX_RUNTIME_DIFF_TOTAL_BYTES,
            MAX_RUNTIME_DIFF_ENTRIES,
        )
    }
}

impl RuntimeDiffStore {
    pub fn new(max_entry_bytes: usize, max_total_bytes: usize, max_entries: usize) -> Self {
        Self {
            max_entry_bytes: max_entry_bytes.max(256),
            max_total_bytes: max_total_bytes.max(512),
            max_entries: max_entries.max(1),
            inner: Mutex::new(RuntimeDiffInner {
                entries: VecDeque::new(),
                used_bytes: 0,
            }),
        }
    }

    pub fn insert(
        &self,
        audit_id: String,
        ts: String,
        pending: PendingRuntimeDiff,
        private_session: bool,
    ) -> bool {
        if private_session {
            return false;
        }
        let redacted = redact_text(&pending.raw_diff, &[]).redacted_text;
        let (diff_text, truncated) = if redacted.len() > self.max_entry_bytes {
            let (head, _) = truncate_preserving_redaction(
                &redacted,
                self.max_entry_bytes.saturating_sub(24),
            );
            (format!("{head}\n... [diff truncated]"), true)
        } else {
            (redacted, false)
        };
        let entry_bytes = diff_text.len()
            + pending.remote_path.len()
            + pending.target_label.len()
            + audit_id.len();
        if entry_bytes > self.max_total_bytes {
            return false;
        }

        let record = RuntimeDiffRecord {
            audit_id,
            ts,
            tool: pending.tool,
            remote_path: pending.remote_path,
            target_label: pending.target_label,
            added_lines: pending.added_lines,
            removed_lines: pending.removed_lines,
            truncated,
            diff_text,
            rollback_id: pending.rollback_id,
        };

        let mut inner = self.inner.lock().unwrap();
        // Replace existing audit_id if any
        if let Some(pos) = inner
            .entries
            .iter()
            .position(|e| e.audit_id == record.audit_id)
            && let Some(old) = inner.entries.remove(pos)
        {
            let old_sz = old.diff_text.len()
                + old.remote_path.len()
                + old.target_label.len()
                + old.audit_id.len();
            inner.used_bytes = inner.used_bytes.saturating_sub(old_sz);
        }
        while inner.entries.len() >= self.max_entries
            || inner.used_bytes.saturating_add(entry_bytes) > self.max_total_bytes
        {
            let Some(old) = inner.entries.pop_front() else {
                break;
            };
            let old_sz = old.diff_text.len()
                + old.remote_path.len()
                + old.target_label.len()
                + old.audit_id.len();
            inner.used_bytes = inner.used_bytes.saturating_sub(old_sz);
        }
        inner.used_bytes = inner.used_bytes.saturating_add(entry_bytes);
        inner.entries.push_back(record);
        true
    }

    pub fn get(&self, audit_id: &str) -> Option<RuntimeDiffRecord> {
        let inner = self.inner.lock().unwrap();
        inner
            .entries
            .iter()
            .find(|e| e.audit_id == audit_id)
            .cloned()
    }

    pub fn contains(&self, audit_id: &str) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.entries.iter().any(|e| e.audit_id == audit_id)
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().entries.is_empty()
    }

    pub fn used_bytes(&self) -> usize {
        self.inner.lock().unwrap().used_bytes
    }

    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.entries.clear();
        inner.used_bytes = 0;
    }
}
