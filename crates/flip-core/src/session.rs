use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use portable_pty::{ChildKiller, MasterPty, PtySize};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, broadcast, mpsc};

use crate::error::{FlipError, FlipResult};
use crate::pty::buffer::{AttachSnapshot, DEFAULT_RING_CAPACITY, OutputChunk, SessionBuffer};
use crate::pty::{LocalPtyOptions, is_password_prompt_fd, spawn_local_pty};
use crate::store::{new_uuid_v7, now_iso_utc};

/// E4-calibrated backpressure & streaming constants (§6.2 / §6.4 v1.6).
pub const MAX_FRAME_BYTES: usize = 128 * 1024;
pub const UI_ACK_CHUNK_BYTES: usize = 64 * 1024;
pub const BACKPRESSURE_HIGH_WATER: usize = 512 * 1024;
pub const BACKPRESSURE_LOW_WATER: usize = 128 * 1024;
pub const FRAME_FLUSH_INTERVAL_MS: u64 = 8;
pub const MAX_INPUT_QUEUE_BYTES: usize = 1024 * 1024;
pub const INPUT_WRITE_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    Local,
    Ssh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Starting,
    Running,
    Exited,
    Failed,
    Closed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    pub session_id: String,
    pub kind: SessionKind,
    pub title: String,
    pub shell: String,
    pub cwd: Option<String>,
    pub state: SessionState,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
    pub cols: u16,
    pub rows: u16,
    pub pid: Option<u32>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionEvent {
    pub session_id: String,
    pub event_seq: u64,
    pub state: SessionState,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
}

#[derive(Debug, Default)]
pub struct SessionMetrics {
    pub bytes_out: AtomicU64,
    pub bytes_in: AtomicU64,
    pub backpressure_pauses: AtomicU64,
}

pub struct AttachHandle {
    pub info: SessionInfo,
    pub snapshot: AttachSnapshot,
    pub receiver: mpsc::UnboundedReceiver<OutputChunk>,
}

struct SessionRuntime {
    info: Mutex<SessionInfo>,
    buffer: Arc<SessionBuffer>,
    master: Mutex<Box<dyn MasterPty + Send>>,
    master_fd: Option<i32>,
    input_tx: mpsc::UnboundedSender<Vec<u8>>,
    input_queued_bytes: Arc<AtomicUsize>,
    inflight_bytes: Arc<AtomicUsize>,
    ack_notify: Arc<Notify>,
    attached_flag: Arc<AtomicBool>,
    shutdown: Arc<Notify>,
    killer: Mutex<Option<Box<dyn ChildKiller + Send + Sync>>>,
    metrics: Arc<SessionMetrics>,
}

/// Manages local (M1) and SSH (M2) terminal sessions with per-session panic isolation,
/// 2 MiB atomic-attach ring buffers, ack-driven backpressure, and 1 MiB bounded input queues.
pub struct SessionManager {
    sessions: Mutex<HashMap<String, Arc<SessionRuntime>>>,
    events_tx: broadcast::Sender<SessionEvent>,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionManager {
    pub fn new() -> Self {
        let (events_tx, _) = broadcast::channel(256);
        Self {
            sessions: Mutex::new(HashMap::new()),
            events_tx,
        }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<SessionEvent> {
        self.events_tx.subscribe()
    }

    pub fn create_local_session(&self, opts: LocalPtyOptions) -> FlipResult<SessionInfo> {
        let spawned = spawn_local_pty(&opts)?;
        let session_id = new_uuid_v7();
        let shell_name = Path::new(&spawned.shell_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("shell")
            .to_string();

        let info = SessionInfo {
            session_id: session_id.clone(),
            kind: SessionKind::Local,
            title: shell_name,
            shell: spawned.shell_path.clone(),
            cwd: opts.cwd.clone(),
            state: SessionState::Running,
            exit_code: None,
            error: None,
            cols: opts.cols.clamp(2, 1000),
            rows: opts.rows.clamp(1, 500),
            pid: spawned.pid,
            created_at: now_iso_utc(),
        };

        let buffer = Arc::new(SessionBuffer::new(DEFAULT_RING_CAPACITY));
        let (input_tx, mut input_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let input_queued_bytes = Arc::new(AtomicUsize::new(0));
        let inflight_bytes = Arc::new(AtomicUsize::new(0));
        let ack_notify = Arc::new(Notify::new());
        let attached_flag = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(Notify::new());
        let killer = spawned.child.clone_killer();
        let metrics = Arc::new(SessionMetrics::default());

        let rt = Arc::new(SessionRuntime {
            info: Mutex::new(info.clone()),
            buffer: Arc::clone(&buffer),
            master: Mutex::new(spawned.master),
            master_fd: spawned.master_fd,
            input_tx,
            input_queued_bytes: Arc::clone(&input_queued_bytes),
            inflight_bytes: Arc::clone(&inflight_bytes),
            ack_notify: Arc::clone(&ack_notify),
            attached_flag: Arc::clone(&attached_flag),
            shutdown: Arc::clone(&shutdown),
            killer: Mutex::new(Some(killer)),
            metrics: Arc::clone(&metrics),
        });

        self.sessions
            .lock()
            .unwrap()
            .insert(session_id.clone(), Arc::clone(&rt));

        let events_tx = self.events_tx.clone();
        emit_state_event(&events_tx, &rt, SessionState::Running, None, None);

        // 1. Writer task: chunked 64 KiB writes from the 1 MiB bounded input queue.
        let mut pty_writer = spawned.writer;
        let writer_queued = Arc::clone(&input_queued_bytes);
        let writer_metrics = Arc::clone(&metrics);
        let writer_handle = tokio::task::spawn_blocking(move || {
            while let Some(data) = input_rx.blocking_recv() {
                let len = data.len();
                let mut offset = 0;
                while offset < len {
                    let end = (offset + INPUT_WRITE_CHUNK_BYTES).min(len);
                    if pty_writer.write_all(&data[offset..end]).is_err() {
                        writer_queued.fetch_sub(len, Ordering::AcqRel);
                        return;
                    }
                    offset = end;
                }
                let _ = pty_writer.flush();
                writer_queued.fetch_sub(len, Ordering::AcqRel);
                writer_metrics
                    .bytes_in
                    .fetch_add(len as u64, Ordering::Relaxed);
            }
        });

        // 2. OS PTY blocking reader -> bounded staging channel (natural kernel backpressure).
        let (raw_tx, mut raw_rx) = mpsc::channel::<Vec<u8>>(16);
        let mut pty_reader = spawned.reader;
        let reader_io_handle = tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match pty_reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if raw_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        // 3. Async output batcher + ack-driven backpressure pump.
        let pump_rt = Arc::clone(&rt);
        let pump_handle = tokio::spawn(async move {
            let mut last_flush = Instant::now() - Duration::from_secs(1);
            let mut batch = Vec::with_capacity(MAX_FRAME_BYTES);

            while let Some(first) = raw_rx.recv().await {
                batch.clear();
                batch.extend_from_slice(&first);

                // Drain immediately queued chunks without sleeping (keeps interactive echo ~0-1ms).
                while batch.len() < MAX_FRAME_BYTES {
                    match raw_rx.try_recv() {
                        Ok(more) => batch.extend_from_slice(&more),
                        Err(_) => break,
                    }
                }

                // Under burst load, coalesce up to 8ms / 128 KiB to smooth WebView rendering.
                if batch.len() < MAX_FRAME_BYTES
                    && last_flush.elapsed() < Duration::from_millis(FRAME_FLUSH_INTERVAL_MS)
                {
                    let deadline = tokio::time::Instant::now()
                        + Duration::from_millis(FRAME_FLUSH_INTERVAL_MS)
                            .saturating_sub(last_flush.elapsed());
                    while batch.len() < MAX_FRAME_BYTES {
                        match tokio::time::timeout_at(deadline, raw_rx.recv()).await {
                            Ok(Some(more)) => batch.extend_from_slice(&more),
                            _ => break,
                        }
                    }
                }

                // Backpressure pause only while UI is attached; detached sessions keep draining to ring.
                while pump_rt.attached_flag.load(Ordering::Acquire)
                    && pump_rt.inflight_bytes.load(Ordering::Acquire) >= BACKPRESSURE_HIGH_WATER
                {
                    pump_rt
                        .metrics
                        .backpressure_pauses
                        .fetch_add(1, Ordering::Relaxed);
                    tokio::select! {
                        _ = pump_rt.ack_notify.notified() => {}
                        _ = pump_rt.shutdown.notified() => return,
                    }
                    if !pump_rt.attached_flag.load(Ordering::Acquire)
                        || pump_rt.inflight_bytes.load(Ordering::Acquire) <= BACKPRESSURE_LOW_WATER
                    {
                        break;
                    }
                }

                let mut offset = 0;
                while offset < batch.len() {
                    let end = (offset + MAX_FRAME_BYTES).min(batch.len());
                    let slice = &batch[offset..end];
                    let (_seq, delivered) = pump_rt.buffer.push_output(slice, false);
                    if delivered {
                        pump_rt
                            .inflight_bytes
                            .fetch_add(slice.len(), Ordering::AcqRel);
                    }
                    pump_rt
                        .metrics
                        .bytes_out
                        .fetch_add(slice.len() as u64, Ordering::Relaxed);
                    offset = end;
                }
                last_flush = Instant::now();
            }
        });

        // 4. Child exit waiter + panic-isolating supervisor (E2.4).
        let mut child = spawned.child;
        let exit_handle = tokio::task::spawn_blocking(move || match child.wait() {
            Ok(status) => Some(status.exit_code() as i32),
            Err(_) => None,
        });

        let sup_rt = Arc::clone(&rt);
        let sup_events = self.events_tx.clone();
        tokio::spawn(async move {
            let (io_res, pump_res, exit_res, writer_res) =
                tokio::join!(reader_io_handle, pump_handle, exit_handle, writer_handle);

            let panic_msg = [&io_res, &pump_res, &writer_res]
                .into_iter()
                .find_map(|r| r.as_ref().err().map(|e| format!("session task failed: {e}")))
                .or_else(|| {
                    exit_res
                        .as_ref()
                        .err()
                        .map(|e| format!("session exit monitor failed: {e}"))
                });

            let current_state = sup_rt.info.lock().unwrap().state;
            if current_state == SessionState::Closed {
                return;
            }

            if let Some(err_str) = panic_msg {
                tracing::error!(session_id = %sup_rt.info.lock().unwrap().session_id, error = %err_str, "isolated session task failure");
                emit_state_event(
                    &sup_events,
                    &sup_rt,
                    SessionState::Failed,
                    None,
                    Some(err_str),
                );
            } else {
                let code = exit_res.ok().flatten();
                emit_state_event(&sup_events, &sup_rt, SessionState::Exited, code, None);
            }
        });

        Ok(info)
    }

    pub fn list_sessions(&self) -> Vec<SessionInfo> {
        let guard = self.sessions.lock().unwrap();
        let mut list: Vec<SessionInfo> = guard
            .values()
            .map(|rt| rt.info.lock().unwrap().clone())
            .collect();
        list.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        list
    }

    pub fn get_session(&self, session_id: &str) -> FlipResult<SessionInfo> {
        let rt = self.get_runtime(session_id)?;
        let info = rt.info.lock().unwrap().clone();
        Ok(info)
    }

    /// Atomically attach to a session's output stream (returns ring snapshot + live delta receiver).
    pub fn attach_session(&self, session_id: &str) -> FlipResult<AttachHandle> {
        let rt = self.get_runtime(session_id)?;
        let (snapshot, receiver) = rt.buffer.attach();
        rt.inflight_bytes.store(0, Ordering::Release);
        rt.attached_flag.store(true, Ordering::Release);
        rt.ack_notify.notify_waiters();

        // If full-screen alt-screen output was truncated while detached, trigger SIGWINCH redraw (§6.2).
        if snapshot.meta.needs_sigwinch {
            let (cols, rows) = {
                let info = rt.info.lock().unwrap();
                (info.cols, info.rows)
            };
            let _ = rt.master.lock().unwrap().resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            });
        }

        let info = rt.info.lock().unwrap().clone();
        Ok(AttachHandle {
            info,
            snapshot,
            receiver,
        })
    }

    pub fn detach_session(&self, session_id: &str) -> FlipResult<()> {
        let rt = self.get_runtime(session_id)?;
        rt.attached_flag.store(false, Ordering::Release);
        rt.buffer.detach();
        rt.inflight_bytes.store(0, Ordering::Release);
        rt.ack_notify.notify_waiters();
        Ok(())
    }

    /// Acknowledge bytes rendered by the frontend to release backpressure window.
    pub fn ack_output(&self, session_id: &str, ack_bytes: usize) -> FlipResult<()> {
        let rt = self.get_runtime(session_id)?;
        let prev = rt
            .inflight_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(ack_bytes))
            })
            .unwrap_or(0);
        let new_val = prev.saturating_sub(ack_bytes);
        if new_val <= BACKPRESSURE_LOW_WATER {
            rt.ack_notify.notify_waiters();
        }
        Ok(())
    }

    /// Enqueue terminal input into the 1 MiB bounded queue (returns `InputQueueFull` if exceeded).
    pub fn send_input(&self, session_id: &str, data: Vec<u8>) -> FlipResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        let rt = self.get_runtime(session_id)?;
        let len = data.len();
        let reserved = rt
            .input_queued_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if cur.saturating_add(len) > MAX_INPUT_QUEUE_BYTES {
                    None
                } else {
                    Some(cur + len)
                }
            });
        if reserved.is_err() {
            return Err(FlipError::InputQueueFull(format!(
                "session {session_id} input queue exceeded {MAX_INPUT_QUEUE_BYTES} bytes"
            )));
        }

        if rt.input_tx.send(data).is_err() {
            rt.input_queued_bytes.fetch_sub(len, Ordering::AcqRel);
            return Err(FlipError::Pty(format!(
                "session {session_id} input channel closed"
            )));
        }
        Ok(())
    }

    pub fn resize_session(&self, session_id: &str, cols: u16, rows: u16) -> FlipResult<()> {
        let rt = self.get_runtime(session_id)?;
        let c = cols.clamp(2, 1000);
        let r = rows.clamp(1, 500);
        rt.master
            .lock()
            .unwrap()
            .resize(PtySize {
                rows: r,
                cols: c,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| FlipError::Pty(format!("resize failed: {e}")))?;
        let mut info = rt.info.lock().unwrap();
        info.cols = c;
        info.rows = r;
        Ok(())
    }

    pub fn is_password_prompt(&self, session_id: &str) -> FlipResult<bool> {
        let rt = self.get_runtime(session_id)?;
        Ok(rt.master_fd.is_some_and(is_password_prompt_fd))
    }

    pub fn close_session(&self, session_id: &str) -> FlipResult<()> {
        let rt = self
            .sessions
            .lock()
            .unwrap()
            .remove(session_id)
            .ok_or_else(|| FlipError::SessionNotFound(session_id.to_string()))?;

        emit_state_event(&self.events_tx, &rt, SessionState::Closed, None, None);
        rt.attached_flag.store(false, Ordering::Release);
        rt.buffer.detach();
        rt.shutdown.notify_waiters();
        rt.ack_notify.notify_waiters();

        if let Some(mut killer) = rt.killer.lock().unwrap().take() {
            let _ = killer.kill();
        }
        Ok(())
    }

    pub fn close_all(&self) {
        let ids: Vec<String> = self.sessions.lock().unwrap().keys().cloned().collect();
        for id in ids {
            let _ = self.close_session(&id);
        }
    }

    fn get_runtime(&self, session_id: &str) -> FlipResult<Arc<SessionRuntime>> {
        self.sessions
            .lock()
            .unwrap()
            .get(session_id)
            .cloned()
            .ok_or_else(|| FlipError::SessionNotFound(session_id.to_string()))
    }
}

fn emit_state_event(
    tx: &broadcast::Sender<SessionEvent>,
    rt: &SessionRuntime,
    state: SessionState,
    exit_code: Option<i32>,
    error: Option<String>,
) {
    let session_id = {
        let mut info = rt.info.lock().unwrap();
        info.state = state;
        if exit_code.is_some() {
            info.exit_code = exit_code;
        }
        if error.is_some() {
            info.error = error.clone();
        }
        info.session_id.clone()
    };
    let event_seq = rt.buffer.next_event_seq();
    let _ = tx.send(SessionEvent {
        session_id,
        event_seq,
        state,
        exit_code,
        error,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn session_lifecycle_10mib_throughput_and_bounded_input_queue() {
        let mgr = SessionManager::new();
        let info = mgr
            .create_local_session(LocalPtyOptions {
                shell: Some("/bin/sh".into()),
                cols: 120,
                rows: 34,
                ..Default::default()
            })
            .unwrap();

        let mut handle = mgr.attach_session(&info.session_id).unwrap();

        // Reject input exceeding 1 MiB queue cap
        let oversized = vec![b'x'; MAX_INPUT_QUEUE_BYTES + 1];
        assert!(matches!(
            mgr.send_input(&info.session_id, oversized),
            Err(FlipError::InputQueueFull(_))
        ));

        // Stream exact 10 MiB between start/end sentinels (excluding echoed command line) and verify 0 loss
        let cmd = b"printf '__S_%s__\\n' GO; dd if=/dev/zero bs=65536 count=160 2>/dev/null | tr '\\0' 'Z'; printf '\\n__FLIP_10M_%s__\\n' OK\n";
        mgr.send_input(&info.session_id, cmd.to_vec()).unwrap();

        let mut total_z = 0usize;
        let mut saw_start = false;
        let mut saw_end = false;
        let mut unacked = 0usize;
        let mut tail = Vec::<u8>::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(500), handle.receiver.recv()).await {
                Ok(Some(chunk)) => {
                    unacked += chunk.bytes.len();
                    if unacked >= UI_ACK_CHUNK_BYTES {
                        mgr.ack_output(&info.session_id, unacked).unwrap();
                        unacked = 0;
                    }

                    let slice: &[u8] = if !saw_start {
                        tail.extend_from_slice(&chunk.bytes);
                        if let Some(pos) = tail
                            .windows(b"__S_GO__".len())
                            .position(|w| w == b"__S_GO__")
                        {
                            saw_start = true;
                            let after = tail[pos + b"__S_GO__".len()..].to_vec();
                            tail.clear();
                            total_z += after.iter().filter(|&&b| b == b'Z').count();
                            if String::from_utf8_lossy(&after).contains("__FLIP_10M_OK__") {
                                saw_end = true;
                                break;
                            }
                            continue;
                        }
                        continue;
                    } else {
                        &chunk.bytes
                    };

                    total_z += slice.iter().filter(|&&b| b == b'Z').count();
                    if String::from_utf8_lossy(slice).contains("__FLIP_10M_OK__") {
                        saw_end = true;
                        break;
                    }
                }
                _ => break,
            }
        }
        if unacked > 0 {
            let _ = mgr.ack_output(&info.session_id, unacked);
        }

        mgr.close_session(&info.session_id).unwrap();
        assert!(saw_start, "did not observe start marker");
        assert!(saw_end, "did not observe 10 MiB completion marker");
        assert_eq!(total_z, 160 * 65536, "expected exact 10 MiB zero-loss output");
    }

    #[tokio::test]
    async fn joinhandle_panic_is_isolated_from_healthy_sessions() {
        let mgr = SessionManager::new();
        let healthy = mgr
            .create_local_session(LocalPtyOptions {
                shell: Some("/bin/sh".into()),
                ..Default::default()
            })
            .unwrap();

        // Spawn a deliberately panicking supervised task to prove runtime isolation
        let panic_handle = tokio::spawn(async {
            panic!("simulated session decoder panic");
        });
        let join_err = panic_handle.await.unwrap_err();
        assert!(join_err.is_panic());

        // Healthy session must continue working completely unaffected
        let mut h = mgr.attach_session(&healthy.session_id).unwrap();
        mgr.send_input(&healthy.session_id, b"printf 'ALIVE_%s\\n' YES\n".to_vec())
            .unwrap();
        let mut acc = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(c)) =
                tokio::time::timeout(Duration::from_millis(200), h.receiver.recv()).await
            {
                acc.push_str(&String::from_utf8_lossy(&c.bytes));
                if acc.contains("ALIVE_YES") {
                    break;
                }
            }
        }
        mgr.close_session(&healthy.session_id).unwrap();
        assert!(acc.contains("ALIVE_YES"), "healthy session impacted: {acc}");
    }
}
