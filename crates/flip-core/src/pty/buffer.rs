use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc};

/// Default per-session ring buffer capacity (2 MiB, §6.2).
pub const DEFAULT_RING_CAPACITY: usize = 2 * 1024 * 1024;
/// Compact small tail slices after `split_to` so a tiny slice never pins a 64 KiB backing buffer.
const COMPACT_SLICE_THRESHOLD: usize = 4 * 1024;

#[derive(Debug, Clone)]
pub struct OutputChunk {
    pub seq: u64,
    pub bytes: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachSnapshotMeta {
    pub output_seq: u64,
    pub first_block_seq: u64,
    pub event_seq: u64,
    pub truncated: bool,
    pub alt_screen: bool,
    pub needs_sigwinch: bool,
    pub snapshot_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct AttachSnapshot {
    pub meta: AttachSnapshotMeta,
    pub bytes: Vec<u8>,
}

struct BufferInner {
    cap_bytes: usize,
    chunks: VecDeque<Bytes>,
    ring_bytes: usize,
    output_seq: u64,
    total_blocks: u64,
    first_block_seq: u64,
    block_offsets: VecDeque<(u64, u64)>, // (block_seq, absolute byte offset)
    total_bytes_written: u64,
    truncated: bool,
    in_alt_screen: bool,
    alt_screen_truncated: bool,
    scan_tail: Vec<u8>,
    attached_tx: Option<mpsc::UnboundedSender<OutputChunk>>,
    last_output_at: Instant,
}

/// Thread-safe terminal session ring buffer guaranteeing atomic `attach()` snapshots
/// (zero gap, zero duplicate) and independent `output_seq` / `event_seq` (§6.2, §6.3).
pub struct SessionBuffer {
    inner: Mutex<BufferInner>,
    event_seq: AtomicU64,
    output_notify: Arc<Notify>,
}

impl SessionBuffer {
    pub fn new(cap_bytes: usize) -> Self {
        let cap = cap_bytes.max(64 * 1024);
        Self {
            inner: Mutex::new(BufferInner {
                cap_bytes: cap,
                chunks: VecDeque::new(),
                ring_bytes: 0,
                output_seq: 0,
                total_blocks: 0,
                first_block_seq: 1,
                block_offsets: VecDeque::new(),
                total_bytes_written: 0,
                truncated: false,
                in_alt_screen: false,
                alt_screen_truncated: false,
                scan_tail: Vec::with_capacity(32),
                attached_tx: None,
                last_output_at: Instant::now(),
            }),
            event_seq: AtomicU64::new(0),
            output_notify: Arc::new(Notify::new()),
        }
    }

    pub fn last_output_at(&self) -> Instant {
        self.inner.lock().unwrap().last_output_at
    }

    pub fn output_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.output_notify)
    }

    pub fn next_event_seq(&self) -> u64 {
        self.event_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn current_event_seq(&self) -> u64 {
        self.event_seq.load(Ordering::Acquire)
    }

    pub fn is_attached(&self) -> bool {
        self.inner.lock().unwrap().attached_tx.is_some()
    }

    /// Push PTY output bytes into the 2 MiB ring and forward to the attached consumer atomically.
    /// Returns `(output_seq, delivered_to_attached_consumer)`.
    pub fn push_output(&self, data: &[u8], starts_block: bool) -> (u64, bool) {
        if data.is_empty() {
            let guard = self.inner.lock().unwrap();
            return (guard.output_seq, guard.attached_tx.is_some());
        }
        self.push_output_bytes(Bytes::copy_from_slice(data), starts_block)
    }

    /// Zero-double-copy path using reference-counted `Bytes` shared between ring and attached channel.
    pub fn push_output_bytes(&self, data: Bytes, starts_block: bool) -> (u64, bool) {
        if data.is_empty() {
            let guard = self.inner.lock().unwrap();
            return (guard.output_seq, guard.attached_tx.is_some());
        }

        let mut inner = self.inner.lock().unwrap();

        if starts_block {
            inner.total_blocks += 1;
            let bseq = inner.total_blocks;
            let off = inner.total_bytes_written;
            inner.block_offsets.push_back((bseq, off));
        }

        update_alt_screen_state(&mut inner, &data);

        inner.output_seq += 1;
        let seq = inner.output_seq;
        inner.total_bytes_written += data.len() as u64;
        inner.last_output_at = Instant::now();

        // Append into chunked ring, preserving only up to `cap_bytes`.
        if data.len() >= inner.cap_bytes {
            inner.chunks.clear();
            let keep = data.slice(data.len() - inner.cap_bytes..);
            inner.ring_bytes = keep.len();
            inner.chunks.push_back(keep);
            if data.len() > inner.cap_bytes || inner.total_bytes_written > inner.cap_bytes as u64 {
                inner.truncated = true;
                if inner.in_alt_screen {
                    inner.alt_screen_truncated = true;
                }
            }
        } else {
            inner.ring_bytes += data.len();
            inner.chunks.push_back(data.clone());

            while inner.ring_bytes > inner.cap_bytes {
                let excess = inner.ring_bytes - inner.cap_bytes;
                if let Some(front) = inner.chunks.front_mut() {
                    if front.len() <= excess {
                        let removed = front.len();
                        inner.chunks.pop_front();
                        inner.ring_bytes -= removed;
                    } else {
                        let _ = front.split_to(excess);
                        if front.len() <= COMPACT_SLICE_THRESHOLD && excess > front.len() {
                            *front = Bytes::copy_from_slice(front);
                        }
                        inner.ring_bytes -= excess;
                    }
                    inner.truncated = true;
                    if inner.in_alt_screen {
                        inner.alt_screen_truncated = true;
                    }
                } else {
                    break;
                }
            }
        }

        let retained_start = inner
            .total_bytes_written
            .saturating_sub(inner.ring_bytes as u64);
        while let Some(&(bseq, offset)) = inner.block_offsets.front() {
            if offset < retained_start {
                inner.block_offsets.pop_front();
                inner.first_block_seq = bseq + 1;
            } else {
                break;
            }
        }

        let delivered = if let Some(ref tx) = inner.attached_tx {
            if tx.send(OutputChunk { seq, bytes: data }).is_ok() {
                true
            } else {
                inner.attached_tx = None;
                false
            }
        } else {
            false
        };

        drop(inner);
        self.output_notify.notify_waiters();

        (seq, delivered)
    }

    /// Atomically snapshot the ring buffer and subscribe to subsequent chunks.
    /// Any chunk with `seq <= snapshot.meta.output_seq` is in `snapshot.bytes`;
    /// all chunks delivered on the returned receiver have `seq > snapshot.meta.output_seq`.
    pub fn attach(&self) -> (AttachSnapshot, mpsc::UnboundedReceiver<OutputChunk>) {
        let mut inner = self.inner.lock().unwrap();
        let mut bytes = Vec::with_capacity(inner.ring_bytes);
        for chunk in &inner.chunks {
            bytes.extend_from_slice(chunk);
        }
        let needs_sigwinch = inner.in_alt_screen && inner.alt_screen_truncated;
        if needs_sigwinch {
            inner.alt_screen_truncated = false;
        }
        let meta = AttachSnapshotMeta {
            output_seq: inner.output_seq,
            first_block_seq: inner.first_block_seq,
            event_seq: self.current_event_seq(),
            truncated: inner.truncated,
            alt_screen: inner.in_alt_screen,
            needs_sigwinch,
            snapshot_bytes: bytes.len(),
        };

        let (tx, rx) = mpsc::unbounded_channel();
        inner.attached_tx = Some(tx);

        (AttachSnapshot { meta, bytes }, rx)
    }

    pub fn detach(&self) {
        self.inner.lock().unwrap().attached_tx = None;
    }

    pub fn total_bytes_written(&self) -> u64 {
        self.inner.lock().unwrap().total_bytes_written
    }

    pub fn is_in_alt_screen(&self) -> bool {
        self.inner.lock().unwrap().in_alt_screen
    }

    /// Read-only tail snapshot for MCP `read_terminal_output` without disturbing GUI attachment.
    /// Copies only the requested tail slice instead of materializing the full 2 MiB ring.
    /// Returns `(bytes, total_bytes_written, truncated)`.
    pub fn peek_recent_bytes(&self, max_bytes: usize) -> (Vec<u8>, u64, bool) {
        let inner = self.inner.lock().unwrap();
        let cap = max_bytes.max(1);
        let truncated = inner.truncated || inner.ring_bytes > cap;
        let skip = inner.ring_bytes.saturating_sub(cap);
        let take = inner.ring_bytes.saturating_sub(skip);
        let mut out = Vec::with_capacity(take);
        let mut remaining_skip = skip;
        for chunk in &inner.chunks {
            if remaining_skip >= chunk.len() {
                remaining_skip -= chunk.len();
                continue;
            }
            out.extend_from_slice(&chunk[remaining_skip..]);
            remaining_skip = 0;
        }
        (out, inner.total_bytes_written, truncated)
    }

    /// Read-only slice of bytes written since `since_offset` without copying skipped ring prefix.
    /// Returns `(bytes, new_total_offset, gap_truncated)`.
    pub fn peek_since_offset(&self, since_offset: u64) -> (Vec<u8>, u64, bool) {
        let inner = self.inner.lock().unwrap();
        let total = inner.total_bytes_written;
        if since_offset >= total {
            return (Vec::new(), total, false);
        }
        let ring_start = total.saturating_sub(inner.ring_bytes as u64);
        let gap_truncated = since_offset < ring_start;
        let skip = since_offset.saturating_sub(ring_start) as usize;
        if skip >= inner.ring_bytes {
            return (Vec::new(), total, gap_truncated);
        }
        let mut out = Vec::with_capacity(inner.ring_bytes - skip);
        let mut remaining_skip = skip;
        for chunk in &inner.chunks {
            if remaining_skip >= chunk.len() {
                remaining_skip -= chunk.len();
                continue;
            }
            out.extend_from_slice(&chunk[remaining_skip..]);
            remaining_skip = 0;
        }
        (out, total, gap_truncated)
    }
}

fn update_alt_screen_state(inner: &mut BufferInner, data: &[u8]) {
    // Combine up to 12 tail bytes from previous chunk so split escape sequences are detected.
    let mut window = Vec::with_capacity(inner.scan_tail.len() + data.len().min(64));
    window.extend_from_slice(&inner.scan_tail);
    let prefix_len = data.len().min(16);
    window.extend_from_slice(&data[..prefix_len]);

    scan_alt_markers(&window, &mut inner.in_alt_screen);
    if data.len() > prefix_len {
        scan_alt_markers(data, &mut inner.in_alt_screen);
    }

    let keep = data.len().min(12);
    inner.scan_tail.clear();
    if keep < 12 && !window.is_empty() {
        let take = window.len().min(12);
        inner
            .scan_tail
            .extend_from_slice(&window[window.len() - take..]);
    } else {
        inner
            .scan_tail
            .extend_from_slice(&data[data.len() - keep..]);
    }
}

fn scan_alt_markers(buf: &[u8], in_alt_screen: &mut bool) {
    // Scan left-to-right so enter/exit ordering in the same chunk is preserved accurately.
    let mut i = 0;
    while i < buf.len() {
        if buf[i] == 0x1b && i + 4 < buf.len() && buf[i + 1] == b'[' && buf[i + 2] == b'?' {
            let rem = &buf[i + 3..];
            if rem.starts_with(b"1049h") || rem.starts_with(b"1047h") || rem.starts_with(b"47h") {
                *in_alt_screen = true;
            } else if rem.starts_with(b"1049l")
                || rem.starts_with(b"1047l")
                || rem.starts_with(b"47l")
            {
                *in_alt_screen = false;
            }
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn ring_cap_truncation_block_seq_and_alt_screen_across_boundary() {
        let buf = SessionBuffer::new(64 * 1024);
        // Split "\x1b[?1049h" across two chunks
        buf.push_output(b"hello\x1b[?10", true);
        buf.push_output(b"49hworld", false);
        assert!(buf.inner.lock().unwrap().in_alt_screen);

        // Push > 64 KiB to force eviction while in alt-screen
        let big = vec![b'A'; 70 * 1024];
        buf.push_output(&big, true);

        let (snap, _rx) = buf.attach();
        assert_eq!(snap.bytes.len(), 64 * 1024);
        assert!(snap.meta.truncated);
        assert!(snap.meta.alt_screen);
        assert!(snap.meta.needs_sigwinch);
        assert!(snap.meta.first_block_seq >= 2);
    }

    #[tokio::test]
    async fn atomic_attach_under_concurrent_writes_has_zero_gap_and_zero_duplicate() {
        let buf = Arc::new(SessionBuffer::new(256 * 1024));
        let producer_buf = Arc::clone(&buf);

        let producer = tokio::spawn(async move {
            for i in 1u64..=2000 {
                let line = format!("L{i:04}\n");
                producer_buf.push_output(line.as_bytes(), false);
                if i % 50 == 0 {
                    tokio::task::yield_now().await;
                }
            }
        });

        tokio::task::yield_now().await;
        let (snap, mut rx) = buf.attach();
        producer.await.unwrap();

        let mut all = snap.bytes;
        let mut last_seq = snap.meta.output_seq;
        while let Ok(chunk) = rx.try_recv() {
            assert_eq!(chunk.seq, last_seq + 1, "gap or duplicate seq detected!");
            last_seq = chunk.seq;
            all.extend_from_slice(&chunk.bytes);
        }
        assert_eq!(last_seq, 2000);
        let text = String::from_utf8(all).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2000);
        assert_eq!(lines.first(), Some(&"L0001"));
        assert_eq!(lines.last(), Some(&"L2000"));
    }

    #[test]
    fn peek_recent_and_since_offset_slice_accurately_across_evicted_bytes_chunks() {
        let buf = SessionBuffer::new(64 * 1024);
        // Push 10 chunks of 10 KiB each (total 100 KiB > 64 KiB cap) so front chunk is split_to'd.
        for i in 0u8..10 {
            let chunk = vec![b'0' + i; 10 * 1024];
            buf.push_output(&chunk, false);
        }
        assert_eq!(buf.total_bytes_written(), 100 * 1024);

        let (recent, total, truncated) = buf.peek_recent_bytes(15 * 1024);
        assert_eq!(total, 100 * 1024);
        assert!(truncated);
        assert_eq!(recent.len(), 15 * 1024);
        assert!(recent[..5 * 1024].iter().all(|&b| b == b'8'));
        assert!(recent[5 * 1024..].iter().all(|&b| b == b'9'));

        let (since, total2, gap) = buf.peek_since_offset(95 * 1024);
        assert_eq!(total2, 100 * 1024);
        assert!(!gap);
        assert_eq!(since.len(), 5 * 1024);
        assert!(since.iter().all(|&b| b == b'9'));

        let (since_old, _, gap_old) = buf.peek_since_offset(1024);
        assert!(gap_old);
        assert_eq!(since_old.len(), 64 * 1024);
    }
}
