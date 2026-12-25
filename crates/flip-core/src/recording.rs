use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use data_encoding::BASE64;
use hkdf::Hkdf;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, mpsc, oneshot};
use zeroize::Zeroizing;

use crate::crypto::{decrypt_db_field, encrypt_db_field, random_bytes, random_key32};
use crate::error::{FlipError, FlipResult};
use crate::paths::{set_mode_0600, set_mode_0700};
use crate::shell_integration::osc::CommandBlock;
use crate::store::settings::RecordingSettings;
use crate::store::{Store, new_uuid_v7, now_iso_utc};

pub const FLIPCAST_MAGIC: &[u8; 9] = b"FLIPCAST1";
pub const FLIPSIDECAR_MAGIC: &[u8; 8] = b"FLIPSID1";
pub const FLIPCAST_VERSION: u8 = 1;
pub const FLAG_ENCRYPTED: u8 = 0x01;
const FRAME_FLUSH_THRESHOLD_BYTES: usize = 64 * 1024;
/// Maximum number of queued recording events per session before cooperative backpressure engages.
/// At 128 KiB per output chunk, queued output is bounded to 16 MiB.
pub const RECORDER_QUEUE_CAPACITY: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionLogRecord {
    pub id: String,
    pub connection_id: String,
    pub host_label: String,
    pub file_name: String,
    pub size: u64,
    pub encrypted: bool,
    pub checksum: Option<String>,
    pub command_count: u64,
    pub status: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    #[serde(default = "default_session_kind")]
    pub session_kind: String,
    #[serde(default)]
    pub last_cwd: Option<String>,
    #[serde(default)]
    pub command_preview: Option<String>,
    #[serde(default)]
    pub recording_group_id: Option<String>,
    #[serde(default)]
    pub started_at_ms: i64,
    #[serde(default)]
    pub host_id: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingGroupRecord {
    pub id: String,
    pub title: String,
    pub layout_json: String,
    pub started_at: String,
    pub started_at_ms: i64,
    pub ended_at: Option<String>,
    pub pane_count: usize,
    pub total_size: u64,
    pub total_command_count: u64,
    pub status: String,
    pub encrypted: bool,
    pub panes: Vec<SessionLogRecord>,
}

fn default_session_kind() -> String {
    "local".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsciicastTerm {
    pub cols: u16,
    pub rows: u16,
    #[serde(rename = "type")]
    pub term_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsciicastHeader {
    pub version: u8,
    pub term: AsciicastTerm,
    pub timestamp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce_prefix: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingEvent {
    pub delta_secs: f64,
    pub elapsed_ms: u64,
    pub kind: String,
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingIndexEntry {
    pub kind: String, // "keyframe" | "resize" | "marker"
    pub elapsed_ms: u64,
    pub frame_seq: u64,
    pub file_offset: u64,
    pub event_index: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingIndexResult {
    pub meta: SessionLogRecord,
    pub header: AsciicastHeader,
    pub entries: Vec<RecordingIndexEntry>,
    pub total_frames: u64,
    pub incomplete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingPlaybackSlice {
    pub log_id: String,
    pub header: AsciicastHeader,
    pub from_frame_seq: u64,
    pub next_frame_seq: Option<u64>,
    pub total_frames: u64,
    pub incomplete: bool,
    pub events: Vec<RecordingEvent>,
}

pub fn recordings_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("recordings")
}

fn derive_sidecar_key(session_key: &[u8; 32]) -> FlipResult<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(None, session_key);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(b"flipcast-sidecar-v1", okm.as_mut())
        .map_err(|_| FlipError::Crypto("HKDF sidecar key derivation failed".into()))?;
    Ok(okm)
}

fn frame_nonce(prefix: &[u8; 16], frame_seq: u64) -> XNonce {
    let mut nonce = [0u8; 24];
    nonce[..16].copy_from_slice(prefix);
    nonce[16..].copy_from_slice(&frame_seq.to_be_bytes());
    XNonce::from(nonce)
}

fn frame_aad(header_hash: &[u8; 32], frame_seq: u64, is_final: u8) -> Vec<u8> {
    let mut aad = Vec::with_capacity(11 + 32 + 8 + 1);
    aad.extend_from_slice(b"flipcast:v1");
    aad.extend_from_slice(header_hash);
    aad.extend_from_slice(&frame_seq.to_be_bytes());
    aad.push(is_final);
    aad
}

fn sidecar_aad(header_hash: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(19 + 32);
    aad.extend_from_slice(b"flipcast-sidecar:v1");
    aad.extend_from_slice(header_hash);
    aad
}

/// Heuristic detector for SSH remote password/passphrase/OTP prompts (§6.10 best-effort input suppression).
pub fn looks_like_ssh_secret_prompt(output_tail: &str) -> bool {
    let trimmed = output_tail.trim_end();
    if trimmed.is_empty() {
        return false;
    }
    let last_line = trimmed
        .rsplit(['\n', '\r'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    (last_line.contains("password")
        || last_line.contains("passphrase")
        || last_line.contains("verification code")
        || last_line.contains("enter pin")
        || last_line.contains("otp"))
        && (last_line.ends_with(':') || last_line.ends_with("? "))
}

/// Live streaming session recorder supporting both encrypted `FLIPCAST1` (default)
/// and plaintext asciicast v3 NDJSON, with encrypted/plaintext index sidecar (§6.10).
pub struct SessionRecorder {
    pub log_id: String,
    store: Arc<Store>,
    file_path: PathBuf,
    sidecar_path: PathBuf,
    file: File,
    encrypted: bool,
    record_input: bool,
    session_key: Option<Zeroizing<[u8; 32]>>,
    nonce_prefix: Option<[u8; 16]>,
    header_hash: [u8; 32],
    started_instant: Instant,
    last_event_instant: Instant,
    next_frame_seq: u64,
    event_count: u64,
    command_count: u64,
    pending_ndjson: String,
    current_file_offset: u64,
    index_entries: Vec<RecordingIndexEntry>,
    utf8_carry: Vec<u8>,
    ssh_secret_prompt_active: bool,
    recent_ssh_tail: String,
    preview_commands: Vec<String>,
    last_cwd: Option<String>,
    finished: bool,
    incomplete: bool,
}

impl SessionRecorder {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        store: Arc<Store>,
        data_dir: &Path,
        connection_id: &str,
        host_label: &str,
        cols: u16,
        rows: u16,
        encrypted: bool,
        record_input: bool,
    ) -> FlipResult<Self> {
        Self::start_with_meta(
            store,
            data_dir,
            connection_id,
            host_label,
            "local",
            None,
            cols,
            rows,
            encrypted,
            record_input,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_with_meta(
        store: Arc<Store>,
        data_dir: &Path,
        connection_id: &str,
        host_label: &str,
        session_kind: &str,
        initial_cwd: Option<&str>,
        cols: u16,
        rows: u16,
        encrypted: bool,
        record_input: bool,
    ) -> FlipResult<Self> {
        Self::start_with_governance(
            store,
            data_dir,
            connection_id,
            host_label,
            session_kind,
            initial_cwd,
            None,
            None,
            cols,
            rows,
            encrypted,
            record_input,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_with_governance(
        store: Arc<Store>,
        data_dir: &Path,
        connection_id: &str,
        host_label: &str,
        session_kind: &str,
        initial_cwd: Option<&str>,
        host_id: Option<&str>,
        environment: Option<&str>,
        cols: u16,
        rows: u16,
        encrypted: bool,
        record_input: bool,
    ) -> FlipResult<Self> {
        let rec_dir = recordings_dir(data_dir);
        fs::create_dir_all(&rec_dir)?;
        set_mode_0700(&rec_dir)?;

        let log_id = new_uuid_v7();
        let file_name = format!("{log_id}.flipcast");
        let file_path = rec_dir.join(&file_name);
        let sidecar_path = if encrypted {
            rec_dir.join(format!("{log_id}.index.enc"))
        } else {
            rec_dir.join(format!("{log_id}.index.ndjson"))
        };

        let (session_key, key_enc, nonce_prefix) = if encrypted {
            let dek = store.require_dek()?;
            let sk = random_key32()?;
            let wrapped = encrypt_db_field(&dek, "session_logs", &log_id, "key_enc", sk.as_ref())?;
            let np = random_bytes::<16>()?;
            (Some(sk), Some(wrapped), Some(np))
        } else {
            (None, None, None)
        };

        let ts_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let header = AsciicastHeader {
            version: 3,
            term: AsciicastTerm {
                cols,
                rows,
                term_type: "xterm-256color".into(),
            },
            timestamp: ts_secs,
            title: Some(host_label.to_string()),
            nonce_prefix: nonce_prefix.map(|np| BASE64.encode(&np)),
        };
        let header_json =
            serde_json::to_vec(&header).map_err(|e| FlipError::Storage(e.to_string()))?;
        let header_hash_digest = Sha256::digest(&header_json);
        let mut header_hash = [0u8; 32];
        header_hash.copy_from_slice(&header_hash_digest);

        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .read(true)
            .open(&file_path)?;
        set_mode_0600(&file_path)?;

        let current_file_offset = if encrypted {
            file.write_all(FLIPCAST_MAGIC)?;
            file.write_all(&[FLIPCAST_VERSION, FLAG_ENCRYPTED])?;
            file.write_all(&(header_json.len() as u32).to_be_bytes())?;
            file.write_all(&header_json)?;
            file.flush()?;
            (FLIPCAST_MAGIC.len() + 2 + 4 + header_json.len()) as u64
        } else {
            file.write_all(&header_json)?;
            file.write_all(b"\n")?;
            file.flush()?;
            (header_json.len() + 1) as u64
        };

        // Insert SQLite session_logs row (never storing nonce_prefix in SQLite per §6.10!)
        let started_at = now_iso_utc();
        let started_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        let norm_cwd = initial_cwd
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        {
            let conn = store.conn_lock();
            conn.execute(
                "INSERT INTO session_logs
                    (id, connection_id, host_label, file_name, size, encrypted, key_enc, checksum, command_count, status, started_at, ended_at, session_kind, last_cwd, command_preview, recording_group_id, started_at_ms, host_id, environment)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 0, 'recording', ?8, NULL, ?9, ?10, NULL, NULL, ?11, ?12, ?13)",
                params![
                    log_id,
                    connection_id,
                    host_label,
                    file_name,
                    current_file_offset as i64,
                    if encrypted { 1i64 } else { 0i64 },
                    key_enc,
                    started_at,
                    session_kind,
                    norm_cwd,
                    started_at_ms,
                    host_id,
                    environment,
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }

        let now = Instant::now();
        let initial_keyframe = RecordingIndexEntry {
            kind: "keyframe".into(),
            elapsed_ms: 0,
            frame_seq: 0,
            file_offset: current_file_offset,
            event_index: 0,
            cols: Some(cols),
            rows: Some(rows),
            command: None,
            cwd: None,
            exit_code: None,
            duration_ms: None,
        };

        Ok(Self {
            log_id,
            store,
            file_path,
            sidecar_path,
            file,
            encrypted,
            record_input,
            session_key,
            nonce_prefix,
            header_hash,
            started_instant: now,
            last_event_instant: now,
            next_frame_seq: 0,
            event_count: 0,
            command_count: 0,
            pending_ndjson: String::with_capacity(FRAME_FLUSH_THRESHOLD_BYTES + 1024),
            current_file_offset,
            index_entries: vec![initial_keyframe],
            utf8_carry: Vec::with_capacity(4),
            ssh_secret_prompt_active: false,
            recent_ssh_tail: String::new(),
            preview_commands: Vec::new(),
            last_cwd: norm_cwd,
            finished: false,
            incomplete: false,
        })
    }

    /// Decode streaming UTF-8 bytes without corrupting multi-byte characters split across PTY chunks.
    fn decode_utf8_streaming(&mut self, incoming: &[u8]) -> String {
        let mut combined = Vec::with_capacity(self.utf8_carry.len() + incoming.len());
        combined.extend_from_slice(&self.utf8_carry);
        combined.extend_from_slice(incoming);
        self.utf8_carry.clear();

        let mut out = String::with_capacity(combined.len());
        let mut slice: &[u8] = &combined;
        loop {
            match std::str::from_utf8(slice) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(e) => {
                    let valid_up_to = e.valid_up_to();
                    if valid_up_to > 0 {
                        out.push_str(unsafe {
                            std::str::from_utf8_unchecked(&slice[..valid_up_to])
                        });
                    }
                    match e.error_len() {
                        Some(bad_len) => {
                            out.push('\u{FFFD}');
                            slice = &slice[valid_up_to + bad_len..];
                        }
                        None => {
                            self.utf8_carry.extend_from_slice(&slice[valid_up_to..]);
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    pub fn record_output(&mut self, bytes: &[u8], is_ssh: bool) -> FlipResult<()> {
        self.record_output_at(bytes, is_ssh, Instant::now())
    }

    pub fn record_output_at(&mut self, bytes: &[u8], is_ssh: bool, at: Instant) -> FlipResult<()> {
        if self.finished || bytes.is_empty() {
            return Ok(());
        }
        let text = self.decode_utf8_streaming(bytes);
        if text.is_empty() {
            return Ok(());
        }
        if is_ssh && self.record_input {
            self.recent_ssh_tail.push_str(&text);
            if self.recent_ssh_tail.len() > 256 {
                let keep_from = self.recent_ssh_tail.len() - 256;
                let cut = self.recent_ssh_tail.ceil_char_boundary(keep_from);
                self.recent_ssh_tail.drain(..cut);
            }
            if looks_like_ssh_secret_prompt(&self.recent_ssh_tail) {
                self.ssh_secret_prompt_active = true;
            }
        }
        self.push_event_at("o", &text, at)?;
        if self.pending_ndjson.len() >= FRAME_FLUSH_THRESHOLD_BYTES {
            self.flush_frame(false)?;
        }
        Ok(())
    }

    pub fn record_input(
        &mut self,
        bytes: &[u8],
        local_password_prompt: bool,
        is_ssh: bool,
    ) -> FlipResult<()> {
        self.record_input_at(bytes, local_password_prompt, is_ssh, Instant::now())
    }

    pub fn record_input_at(
        &mut self,
        bytes: &[u8],
        local_password_prompt: bool,
        is_ssh: bool,
        at: Instant,
    ) -> FlipResult<()> {
        if self.finished || !self.record_input || bytes.is_empty() {
            return Ok(());
        }
        if local_password_prompt {
            return Ok(());
        }
        if is_ssh && self.ssh_secret_prompt_active {
            if bytes.contains(&b'\r') || bytes.contains(&b'\n') {
                self.ssh_secret_prompt_active = false;
                self.recent_ssh_tail.clear();
            }
            return Ok(());
        }
        let text = String::from_utf8_lossy(bytes);
        self.push_event_at("i", &text, at)?;
        if self.pending_ndjson.len() >= FRAME_FLUSH_THRESHOLD_BYTES {
            self.flush_frame(false)?;
        }
        Ok(())
    }

    pub fn record_resize(&mut self, cols: u16, rows: u16) -> FlipResult<()> {
        self.record_resize_at(cols, rows, Instant::now())
    }

    pub fn record_resize_at(&mut self, cols: u16, rows: u16, at: Instant) -> FlipResult<()> {
        if self.finished {
            return Ok(());
        }
        self.flush_frame(false)?;
        let elapsed_ms = at
            .saturating_duration_since(self.started_instant)
            .as_millis() as u64;
        self.index_entries.push(RecordingIndexEntry {
            kind: "resize".into(),
            elapsed_ms,
            frame_seq: self.next_frame_seq,
            file_offset: self.current_file_offset,
            event_index: self.event_count,
            cols: Some(cols),
            rows: Some(rows),
            command: None,
            cwd: None,
            exit_code: None,
            duration_ms: None,
        });
        let data = format!("{cols}x{rows}");
        self.push_event_at("r", &data, at)?;
        self.flush_frame(false)
    }

    pub fn update_cwd(&mut self, cwd: &str) {
        if self.finished {
            return;
        }
        let trimmed = cwd.trim();
        if trimmed.is_empty() || self.last_cwd.as_deref() == Some(trimmed) {
            return;
        }
        self.last_cwd = Some(trimmed.to_string());
        let conn = self.store.conn_lock();
        let _ = conn.execute(
            "UPDATE session_logs SET last_cwd = ?1 WHERE id = ?2",
            params![trimmed, self.log_id],
        );
    }

    pub fn record_command_marker(&mut self, block: &CommandBlock) -> FlipResult<()> {
        self.record_command_marker_at(block, Instant::now())
    }

    pub fn record_command_marker_at(
        &mut self,
        block: &CommandBlock,
        at: Instant,
    ) -> FlipResult<()> {
        if self.finished {
            return Ok(());
        }
        self.flush_frame(false)?;
        self.command_count += 1;
        if !block.cwd.trim().is_empty() {
            self.last_cwd = Some(block.cwd.trim().to_string());
        }
        if !block.secret_filtered {
            let cmd_clean = block.command.trim();
            if !cmd_clean.is_empty() && self.preview_commands.len() < 3 {
                let clipped: String = cmd_clean.chars().take(48).collect();
                if !self.preview_commands.contains(&clipped) {
                    self.preview_commands.push(clipped);
                }
            }
        }
        let elapsed_ms = at
            .saturating_duration_since(self.started_instant)
            .as_millis() as u64;
        self.index_entries.push(RecordingIndexEntry {
            kind: "marker".into(),
            elapsed_ms,
            frame_seq: self.next_frame_seq,
            file_offset: self.current_file_offset,
            event_index: self.event_count,
            cols: None,
            rows: None,
            command: Some(block.command.clone()),
            cwd: if block.cwd.is_empty() {
                None
            } else {
                Some(block.cwd.clone())
            },
            exit_code: block.exit_code,
            duration_ms: Some(block.duration_ms),
        });
        let marker_json = serde_json::json!({
            "index": block.block_seq,
            "command": block.command,
            "cwd": block.cwd,
            "exitCode": block.exit_code,
            "durationMs": block.duration_ms,
            "startedAt": block.started_at,
        })
        .to_string();
        self.push_event_at("m", &marker_json, at)?;
        self.flush_frame(false)?;
        let preview =
            (!self.preview_commands.is_empty()).then(|| self.preview_commands.join(" · "));
        let live_size = fs::metadata(&self.file_path)
            .map(|m| m.len())
            .unwrap_or(0)
            .max(self.current_file_offset);
        {
            let conn = self.store.conn_lock();
            let _ = conn.execute(
                "UPDATE session_logs SET command_count = ?1, size = ?2, last_cwd = COALESCE(?3, last_cwd), command_preview = COALESCE(?4, command_preview) WHERE id = ?5",
                params![
                    self.command_count as i64,
                    live_size as i64,
                    self.last_cwd.as_deref(),
                    preview.as_deref(),
                    self.log_id
                ],
            );
        }
        Ok(())
    }

    /// Finalize recording with an authenticated `is_final=1` frame, persist encrypted/plaintext
    /// index sidecar, compute file SHA-256, and update SQLite `session_logs` row.
    pub fn finish(&mut self, exit_code: Option<i32>) -> FlipResult<SessionLogRecord> {
        self.finish_at(exit_code, Instant::now())
    }

    pub fn finish_at(
        &mut self,
        exit_code: Option<i32>,
        at: Instant,
    ) -> FlipResult<SessionLogRecord> {
        if self.finished {
            return get_session_log(&self.store, &self.log_id);
        }
        if !self.utf8_carry.is_empty() {
            let leftover = String::from_utf8_lossy(&self.utf8_carry).to_string();
            self.utf8_carry.clear();
            let _ = self.push_event_at("o", &leftover, at);
        }
        if let Some(code) = exit_code {
            let _ = self.push_event_at("x", &code.to_string(), at);
        }
        self.flush_frame(true)?;
        self.file.flush()?;
        self.write_sidecar()?;
        self.finished = true;

        let checksum = sha256_file(&self.file_path)?;
        let size = fs::metadata(&self.file_path)?.len();
        let ended_at = now_iso_utc();
        {
            let conn = self.store.conn_lock();
            conn.execute(
                "UPDATE session_logs SET size = ?1, checksum = ?2, command_count = ?3, status = ?6, ended_at = ?4
                 WHERE id = ?5",
                params![
                    size as i64,
                    checksum,
                    self.command_count as i64,
                    ended_at,
                    self.log_id,
                    if self.incomplete { "incomplete" } else { "completed" }
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        get_session_log(&self.store, &self.log_id)
    }

    fn push_event_at(&mut self, kind: &str, data: &str, at: Instant) -> FlipResult<()> {
        let effective_at = if at < self.last_event_instant {
            self.last_event_instant
        } else {
            at
        };
        let delta = effective_at
            .saturating_duration_since(self.last_event_instant)
            .as_secs_f64();
        self.last_event_instant = effective_at;
        let line = serde_json::to_string(&(delta, kind, data))
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        self.pending_ndjson.push_str(&line);
        self.pending_ndjson.push('\n');
        self.event_count += 1;
        Ok(())
    }

    fn flush_frame(&mut self, is_final: bool) -> FlipResult<()> {
        if self.pending_ndjson.is_empty() && !is_final {
            return Ok(());
        }
        let payload_bytes = self.pending_ndjson.as_bytes();
        let seq = self.next_frame_seq;
        let frame_start_offset = self.current_file_offset;

        if self.encrypted {
            let sk = self
                .session_key
                .as_ref()
                .ok_or_else(|| FlipError::Crypto("missing session recording key".into()))?;
            let prefix = self
                .nonce_prefix
                .as_ref()
                .ok_or_else(|| FlipError::Crypto("missing nonce prefix".into()))?;
            let final_flag: u8 = if is_final { 1 } else { 0 };
            let cipher = XChaCha20Poly1305::new((&**sk).into());
            let nonce = frame_nonce(prefix, seq);
            let aad = frame_aad(&self.header_hash, seq, final_flag);
            let ct = cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: payload_bytes,
                        aad: &aad,
                    },
                )
                .map_err(|_| FlipError::Crypto("recording frame encryption failed".into()))?;

            self.file.write_all(&seq.to_be_bytes())?;
            self.file.write_all(&[final_flag])?;
            self.file.write_all(&(ct.len() as u32).to_be_bytes())?;
            self.file.write_all(&ct)?;
            self.current_file_offset += (8 + 1 + 4 + ct.len()) as u64;
        } else {
            self.file.write_all(payload_bytes)?;
            self.current_file_offset += payload_bytes.len() as u64;
        }

        // Periodic keyframe every 4 frames (256 KiB) for fast random seek in large logs
        if seq > 0 && seq.is_multiple_of(4) && !is_final {
            let elapsed_ms = self
                .last_event_instant
                .saturating_duration_since(self.started_instant)
                .as_millis() as u64;
            self.index_entries.push(RecordingIndexEntry {
                kind: "keyframe".into(),
                elapsed_ms,
                frame_seq: seq,
                file_offset: frame_start_offset,
                event_index: self.event_count,
                cols: None,
                rows: None,
                command: None,
                cwd: None,
                exit_code: None,
                duration_ms: None,
            });
        }

        self.next_frame_seq += 1;
        self.pending_ndjson.clear();
        Ok(())
    }

    fn write_sidecar(&self) -> FlipResult<()> {
        let mut ndjson = String::new();
        for entry in &self.index_entries {
            let line =
                serde_json::to_string(entry).map_err(|e| FlipError::Storage(e.to_string()))?;
            ndjson.push_str(&line);
            ndjson.push('\n');
        }
        if self.encrypted {
            let sk = self
                .session_key
                .as_ref()
                .ok_or_else(|| FlipError::Crypto("missing session key for sidecar".into()))?;
            let subkey = derive_sidecar_key(sk)?;
            let cipher = XChaCha20Poly1305::new((&*subkey).into());
            let nonce_bytes = random_bytes::<24>()?;
            let nonce = XNonce::from(nonce_bytes);
            let aad = sidecar_aad(&self.header_hash);
            let ct = cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: ndjson.as_bytes(),
                        aad: &aad,
                    },
                )
                .map_err(|_| FlipError::Crypto("sidecar encryption failed".into()))?;
            let mut out = Vec::with_capacity(FLIPSIDECAR_MAGIC.len() + 24 + ct.len());
            out.extend_from_slice(FLIPSIDECAR_MAGIC);
            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(&ct);
            fs::write(&self.sidecar_path, &out)?;
            set_mode_0600(&self.sidecar_path)?;
        } else {
            fs::write(&self.sidecar_path, ndjson.as_bytes())?;
            set_mode_0600(&self.sidecar_path)?;
        }
        Ok(())
    }
}

impl Drop for SessionRecorder {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.finish(None);
        }
    }
}

enum RecorderFinishReply {
    Async(oneshot::Sender<FlipResult<SessionLogRecord>>),
    Sync(std::sync::mpsc::SyncSender<FlipResult<SessionLogRecord>>),
}

impl RecorderFinishReply {
    fn send(self, result: FlipResult<SessionLogRecord>) {
        match self {
            Self::Async(tx) => {
                let _ = tx.send(result);
            }
            Self::Sync(tx) => {
                let _ = tx.send(result);
            }
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum RecorderCommand {
    Output {
        bytes: Vec<u8>,
        is_ssh: bool,
        at: Instant,
    },
    Input {
        bytes: Vec<u8>,
        is_ssh: bool,
        at: Instant,
    },
    Resize {
        cols: u16,
        rows: u16,
        at: Instant,
    },
    UpdateCwd {
        cwd: String,
    },
    CommandMarker {
        block: CommandBlock,
        at: Instant,
    },
    Finish {
        exit_code: Option<i32>,
        at: Instant,
        retention: Option<(Arc<Store>, PathBuf)>,
        reply: Option<RecorderFinishReply>,
    },
}

// A full channel must not stall the synchronous input and resize paths. Attach their
// bounded backlog to the next packet (including Finish) to preserve input ordering.
type RecorderPacket = (Vec<RecorderCommand>, RecorderCommand);

#[derive(Default)]
struct RecorderBacklog {
    events: Vec<RecorderCommand>,
    input_bytes: usize,
}

impl RecorderBacklog {
    fn packet(&mut self, cmd: RecorderCommand) -> RecorderPacket {
        self.input_bytes = 0;
        (std::mem::take(&mut self.events), cmd)
    }

    fn push(&mut self, cmd: RecorderCommand) -> bool {
        if let RecorderCommand::Input { bytes, .. } = &cmd {
            if self.events.len() >= RECORDER_QUEUE_CAPACITY
                || self.input_bytes + bytes.len() > 64 * 1024
            {
                return false;
            }
            self.input_bytes += bytes.len();
        } else if matches!(self.events.last(), Some(RecorderCommand::Resize { .. })) {
            // Only consecutive resizes can be coalesced without moving an input.
            self.events.pop();
        }
        self.events.push(cmd);
        true
    }
}

/// Async-friendly handle to a `SessionRecorder` owned exclusively by a dedicated blocking worker.
///
/// All encryption (`XChaCha20Poly1305`), file I/O, sidecar writing, full-file SHA-256 hashing,
/// SQLite `session_logs` updates, and retention enforcement execute off Tokio worker threads in
/// strict FIFO order through a bounded `mpsc` channel.
#[derive(Clone)]
pub struct AsyncSessionRecorder {
    pub log_id: String,
    store: Arc<Store>,
    record_input: bool,
    tx: mpsc::Sender<RecorderPacket>,
    backlog: Arc<Mutex<RecorderBacklog>>,
    dropped_events: Arc<AtomicU64>,
}

impl AsyncSessionRecorder {
    pub fn new(recorder: SessionRecorder) -> Self {
        Self::with_capacity(recorder, RECORDER_QUEUE_CAPACITY)
    }

    pub fn with_capacity(recorder: SessionRecorder, capacity: usize) -> Self {
        Self::spawn(recorder, capacity, None)
    }

    pub(crate) fn tracked(
        recorder: SessionRecorder,
        guard: tokio::sync::watch::Receiver<bool>,
    ) -> Self {
        Self::spawn(recorder, RECORDER_QUEUE_CAPACITY, Some(guard))
    }

    fn spawn(
        recorder: SessionRecorder,
        capacity: usize,
        guard: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Self {
        let cap = capacity.max(1);
        let log_id = recorder.log_id.clone();
        let store = Arc::clone(&recorder.store);
        let record_input = recorder.record_input;
        let (tx, rx) = mpsc::channel(cap);
        let dropped_events = Arc::new(AtomicU64::new(0));
        let dropped = Arc::clone(&dropped_events);
        let worker_fn = move || {
            run_recorder_worker(recorder, rx, &dropped);
            drop(guard);
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(worker_fn);
        } else {
            let _ = std::thread::Builder::new()
                .name("flip-recorder".into())
                .spawn(worker_fn);
        }
        Self {
            log_id,
            store,
            record_input,
            tx,
            backlog: Arc::new(Mutex::new(RecorderBacklog::default())),
            dropped_events,
        }
    }

    pub fn dropped_events(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    fn try_queue(
        &self,
        cmd: RecorderCommand,
    ) -> Result<(), mpsc::error::TrySendError<RecorderPacket>> {
        let mut backlog = self.backlog.lock().unwrap();
        self.tx.try_send(backlog.packet(cmd))
    }

    async fn send_cooperative(&self, cmd: RecorderCommand, shutdown: Option<&Notify>) {
        match self.try_queue(cmd) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(cmd)) => {
                if let Some(notify) = shutdown {
                    tokio::select! {
                        _ = self.tx.send(cmd) => {}
                        _ = notify.notified() => {
                            self.dropped_events.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                } else {
                    let _ = self.tx.send(cmd).await;
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    fn try_send_nonblocking(&self, cmd: RecorderCommand) {
        let mut backlog = self.backlog.lock().unwrap();
        match self.tx.try_reserve() {
            Ok(permit) => return permit.send(backlog.packet(cmd)),
            Err(mpsc::error::TrySendError::Closed(_)) => return,
            Err(mpsc::error::TrySendError::Full(_)) => {}
        }
        if !backlog.push(cmd) {
            let dropped = self.dropped_events.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped == 1 || dropped.is_multiple_of(128) {
                tracing::warn!(
                    log_id = %self.log_id,
                    dropped_events = dropped,
                    "recorder queue full; dropped non-blocking sync event to avoid stalling caller"
                );
            }
        }
    }

    /// Enqueue PTY output with producer-side timestamp capture and cooperative async backpressure.
    pub async fn record_output(&self, bytes: Vec<u8>, is_ssh: bool, shutdown: Option<&Notify>) {
        if bytes.is_empty() {
            return;
        }
        let at = Instant::now();
        self.send_cooperative(RecorderCommand::Output { bytes, is_ssh, at }, shutdown)
            .await;
    }

    /// Non-blocking enqueue of user input with producer-side timestamp capture.
    pub fn try_record_input(&self, bytes: &[u8], local_password_prompt: bool, is_ssh: bool) {
        if !self.record_input || local_password_prompt || bytes.is_empty() {
            return;
        }
        let at = Instant::now();
        self.try_send_nonblocking(RecorderCommand::Input {
            bytes: bytes.to_vec(),
            is_ssh,
            at,
        });
    }

    /// Non-blocking enqueue of terminal resize with producer-side timestamp capture.
    pub fn try_record_resize(&self, cols: u16, rows: u16) {
        let at = Instant::now();
        self.try_send_nonblocking(RecorderCommand::Resize { cols, rows, at });
    }

    /// Enqueue CWD update with cooperative async backpressure.
    pub async fn update_cwd(&self, cwd: String, shutdown: Option<&Notify>) {
        if cwd.trim().is_empty() {
            return;
        }
        self.send_cooperative(RecorderCommand::UpdateCwd { cwd }, shutdown)
            .await;
    }

    /// Enqueue command marker with producer-side timestamp capture and cooperative async backpressure.
    pub async fn record_command_marker(&self, block: CommandBlock, shutdown: Option<&Notify>) {
        let at = Instant::now();
        self.send_cooperative(RecorderCommand::CommandMarker { block, at }, shutdown)
            .await;
    }

    /// Fire-and-forget teardown finalization (used by session exit/close supervisors).
    /// Never blocks a Tokio worker thread and never drops the `Finish` command even if the queue is full.
    pub fn finish_background(
        &self,
        exit_code: Option<i32>,
        retention: Option<(Arc<Store>, PathBuf)>,
    ) {
        let cmd = RecorderCommand::Finish {
            exit_code,
            at: Instant::now(),
            retention,
            reply: None,
        };
        match self.try_queue(cmd) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(cmd)) => {
                let tx = self.tx.clone();
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let _ = tx.send(cmd).await;
                    });
                } else {
                    let _ = std::thread::Builder::new()
                        .name("flip-recorder-finish".into())
                        .spawn(move || {
                            let _ = tx.blocking_send(cmd);
                        });
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    /// Async completion handshake via a `oneshot` reply channel. Drains all prior queued frames,
    /// finalizes the recording, runs optional retention on the blocking worker, and returns metadata.
    pub async fn finish_async(
        &self,
        exit_code: Option<i32>,
        retention: Option<(Arc<Store>, PathBuf)>,
    ) -> FlipResult<SessionLogRecord> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let cmd = RecorderCommand::Finish {
            exit_code,
            at: Instant::now(),
            retention,
            reply: Some(RecorderFinishReply::Async(reply_tx)),
        };
        let packet = self.backlog.lock().unwrap().packet(cmd);
        if self.tx.send(packet).await.is_err() {
            return get_session_log(&self.store, &self.log_id);
        }
        match reply_rx.await {
            Ok(res) => res,
            Err(_) => get_session_log(&self.store, &self.log_id),
        }
    }

    /// Synchronous completion handshake safe to call from both non-Tokio threads and inside a
    /// Tokio runtime (including `current_thread` tests) without panicking.
    pub fn finish_sync(
        &self,
        exit_code: Option<i32>,
        retention: Option<(Arc<Store>, PathBuf)>,
    ) -> FlipResult<SessionLogRecord> {
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        let cmd = RecorderCommand::Finish {
            exit_code,
            at: Instant::now(),
            retention,
            reply: Some(RecorderFinishReply::Sync(reply_tx)),
        };
        let mut packet = self.backlog.lock().unwrap().packet(cmd);
        loop {
            match self.tx.try_send(packet) {
                Ok(()) => break,
                Err(mpsc::error::TrySendError::Full(returned)) => {
                    packet = returned;
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return get_session_log(&self.store, &self.log_id);
                }
            }
        }
        match reply_rx.recv() {
            Ok(res) => res,
            Err(_) => get_session_log(&self.store, &self.log_id),
        }
    }
}

fn run_recorder_worker(
    mut recorder: SessionRecorder,
    mut rx: mpsc::Receiver<RecorderPacket>,
    dropped: &AtomicU64,
) {
    while let Some((pending, cmd)) = rx.blocking_recv() {
        for event in pending.into_iter().chain(std::iter::once(cmd)) {
            let result = match event {
                RecorderCommand::Output { bytes, is_ssh, at } => {
                    recorder.record_output_at(&bytes, is_ssh, at)
                }
                RecorderCommand::Input { bytes, is_ssh, at } => {
                    recorder.record_input_at(&bytes, false, is_ssh, at)
                }
                RecorderCommand::Resize { cols, rows, at } => {
                    recorder.record_resize_at(cols, rows, at)
                }
                RecorderCommand::UpdateCwd { cwd } => {
                    recorder.update_cwd(&cwd);
                    continue;
                }
                RecorderCommand::CommandMarker { block, at } => {
                    recorder.record_command_marker_at(&block, at)
                }
                RecorderCommand::Finish {
                    exit_code,
                    at,
                    retention,
                    reply,
                } => {
                    recorder.incomplete |= dropped.load(Ordering::Relaxed) != 0;
                    let res = recorder.finish_at(exit_code, at);
                    if res.is_err() {
                        tracing::error!(log_id = %recorder.log_id, "recording finalization failed");
                    }
                    if let Some((store, data_dir)) = retention
                        && let Ok(cfg) = store.get_settings()
                    {
                        let _ = enforce_recording_retention(&store, &data_dir, &cfg.recording);
                    }
                    if let Some(reply) = reply {
                        reply.send(res);
                    }
                    return;
                }
            };
            if result.is_err() {
                recorder.incomplete = true;
                tracing::warn!(log_id = %recorder.log_id, "recording event failed");
            }
        }
    }
    recorder.incomplete = true;
}

pub fn sha256_file(path: &Path) -> FlipResult<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(data_encoding::HEXLOWER.encode(&hasher.finalize()))
}

// =========================================================================
// Store Queries, Decryption, Random Seek, asciicast v3 Export & Retention
// =========================================================================

fn session_log_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionLogRecord> {
    let started_at: String = r.get(9)?;
    let raw_ms: i64 = r.get::<_, Option<i64>>(15)?.unwrap_or(0);
    let started_at_ms = if raw_ms > 0 {
        raw_ms
    } else {
        started_at.parse::<i64>().unwrap_or(0).saturating_mul(1000)
    };
    Ok(SessionLogRecord {
        id: r.get(0)?,
        connection_id: r.get(1)?,
        host_label: r.get(2)?,
        file_name: r.get(3)?,
        size: r.get::<_, i64>(4)?.max(0) as u64,
        encrypted: r.get::<_, i64>(5)? != 0,
        checksum: r.get(6)?,
        command_count: r.get::<_, i64>(7)?.max(0) as u64,
        status: r.get(8)?,
        started_at,
        ended_at: r.get(10)?,
        session_kind: r
            .get::<_, Option<String>>(11)?
            .unwrap_or_else(|| "local".into()),
        last_cwd: r.get(12)?,
        command_preview: r.get(13)?,
        recording_group_id: r.get(14)?,
        started_at_ms,
        host_id: r.get(16)?,
        environment: r.get(17)?,
    })
}

pub fn list_session_logs(store: &Store) -> FlipResult<Vec<SessionLogRecord>> {
    let conn = store.conn_lock();
    let mut stmt = conn
        .prepare(
            "SELECT id, connection_id, host_label, file_name, size, encrypted, checksum, command_count, status, started_at, ended_at, session_kind, last_cwd, command_preview, recording_group_id, started_at_ms, host_id, environment
             FROM session_logs ORDER BY started_at_ms DESC, started_at DESC, id DESC",
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    let rows = stmt
        .query_map([], session_log_from_row)
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
    }
    Ok(out)
}

pub fn rename_session_log(
    store: &Store,
    log_id: &str,
    host_label: &str,
) -> FlipResult<SessionLogRecord> {
    let clean = host_label.trim();
    if clean.is_empty() {
        return Err(FlipError::InvalidArgument(
            "recording title cannot be empty".into(),
        ));
    }
    if clean.chars().count() > 120 {
        return Err(FlipError::InvalidArgument(
            "recording title must be <= 120 characters".into(),
        ));
    }
    {
        let conn = store.conn_lock();
        let affected = conn
            .execute(
                "UPDATE session_logs SET host_label = ?1 WHERE id = ?2",
                params![clean, log_id],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if affected == 0 {
            return Err(FlipError::NotFound(format!(
                "session log not found: {log_id}"
            )));
        }
    }
    get_session_log(store, log_id)
}

/// Remove completed/incomplete recordings that executed 0 commands (e.g. empty auto-recorded tabs).
/// For split recording groups, only clean up a group when ALL panes in the group have 0 commands
/// and none are actively recording, so idle helper panes are never ripped out of an active split cast.
pub fn delete_empty_session_logs(store: &Store, data_dir: &Path) -> FlipResult<usize> {
    let logs = list_session_logs(store)?;
    let groups = list_recording_groups(store)?;
    let mut non_empty_group_ids = std::collections::HashSet::<String>::new();
    for g in &groups {
        if g.status == "recording" || g.total_command_count > 0 {
            non_empty_group_ids.insert(g.id.clone());
        }
    }
    let mut removed = 0usize;
    for log in logs {
        if let Some(ref gid) = log.recording_group_id
            && non_empty_group_ids.contains(gid)
        {
            continue;
        }
        if log.status != "recording" && log.command_count == 0 {
            delete_session_log(store, data_dir, &log.id)?;
            removed += 1;
        }
    }
    Ok(removed)
}

pub fn get_session_log(store: &Store, log_id: &str) -> FlipResult<SessionLogRecord> {
    let conn = store.conn_lock();
    conn.query_row(
        "SELECT id, connection_id, host_label, file_name, size, encrypted, checksum, command_count, status, started_at, ended_at, session_kind, last_cwd, command_preview, recording_group_id, started_at_ms, host_id, environment
         FROM session_logs WHERE id = ?1",
        params![log_id],
        session_log_from_row,
    )
    .optional()
    .map_err(|e| FlipError::Storage(e.to_string()))?
    .ok_or_else(|| FlipError::NotFound(format!("session log not found: {log_id}")))
}

pub fn load_session_key(store: &Store, log_id: &str) -> FlipResult<Zeroizing<[u8; 32]>> {
    let dek = store.require_dek()?;
    let key_enc: Vec<u8> = {
        let conn = store.conn_lock();
        conn.query_row(
            "SELECT key_enc FROM session_logs WHERE id = ?1",
            params![log_id],
            |r| r.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()
        .map_err(|e| FlipError::Storage(e.to_string()))?
        .flatten()
        .ok_or_else(|| {
            FlipError::Crypto(format!("missing encrypted key for session log {log_id}"))
        })?
    };
    let pt = decrypt_db_field(&dek, "session_logs", log_id, "key_enc", &key_enc)?;
    if pt.len() != 32 {
        return Err(FlipError::Crypto(
            "invalid decrypted session key length".into(),
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&pt);
    Ok(out)
}

fn parse_flipcast_header(file: &mut File) -> FlipResult<(AsciicastHeader, [u8; 32], u64)> {
    file.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 9];
    file.read_exact(&mut magic)
        .map_err(|_| FlipError::Crypto("truncated FLIPCAST1 magic header".into()))?;
    if &magic != FLIPCAST_MAGIC {
        return Err(FlipError::Crypto("invalid FLIPCAST1 magic".into()));
    }
    let mut vf = [0u8; 2];
    file.read_exact(&mut vf)?;
    if vf[0] != FLIPCAST_VERSION {
        return Err(FlipError::Crypto(format!(
            "unsupported FLIPCAST version {}",
            vf[0]
        )));
    }
    let mut hlen_b = [0u8; 4];
    file.read_exact(&mut hlen_b)?;
    let hlen = u32::from_be_bytes(hlen_b) as usize;
    if hlen == 0 || hlen > 64 * 1024 {
        return Err(FlipError::Crypto("invalid FLIPCAST header length".into()));
    }
    let mut hbytes = vec![0u8; hlen];
    file.read_exact(&mut hbytes)?;
    let digest = Sha256::digest(&hbytes);
    let mut header_hash = [0u8; 32];
    header_hash.copy_from_slice(&digest);

    let header: AsciicastHeader = serde_json::from_slice(&hbytes)
        .map_err(|e| FlipError::Crypto(format!("invalid FLIPCAST header JSON: {e}")))?;
    let data_start = (9 + 2 + 4 + hlen) as u64;
    Ok((header, header_hash, data_start))
}

fn decode_nonce_prefix(header: &AsciicastHeader) -> FlipResult<[u8; 16]> {
    let b64 = header.nonce_prefix.as_deref().ok_or_else(|| {
        FlipError::Crypto("encrypted FLIPCAST header missing nonce_prefix".into())
    })?;
    let raw = BASE64
        .decode(b64.as_bytes())
        .map_err(|_| FlipError::Crypto("invalid nonce_prefix base64".into()))?;
    if raw.len() != 16 {
        return Err(FlipError::Crypto("invalid nonce_prefix length".into()));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn parse_ndjson_events(
    ndjson: &str,
    elapsed_secs: &mut f64,
    out: &mut Vec<RecordingEvent>,
) -> FlipResult<()> {
    for line in ndjson.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tuple: (f64, String, String) = serde_json::from_str(trimmed)
            .map_err(|e| FlipError::Crypto(format!("corrupted asciicast event line: {e}")))?;
        *elapsed_secs += tuple.0.max(0.0);
        out.push(RecordingEvent {
            delta_secs: tuple.0,
            elapsed_ms: (*elapsed_secs * 1000.0).round() as u64,
            kind: tuple.1,
            data: tuple.2,
        });
    }
    Ok(())
}

/// Read the decrypted sidecar index for instant random seek & command block jump (§6.10).
pub fn read_session_log_index(
    store: &Store,
    data_dir: &Path,
    log_id: &str,
) -> FlipResult<RecordingIndexResult> {
    let meta = get_session_log(store, log_id)?;
    let rec_dir = recordings_dir(data_dir);
    let file_path = rec_dir.join(&meta.file_name);
    let mut file = File::open(&file_path)?;

    if meta.encrypted {
        let sk = load_session_key(store, log_id)?;
        let (header, header_hash, _data_start) = parse_flipcast_header(&mut file)?;
        let sidecar_path = rec_dir.join(format!("{log_id}.index.enc"));
        let entries = if sidecar_path.is_file() {
            let raw = fs::read(&sidecar_path)?;
            if raw.len() < FLIPSIDECAR_MAGIC.len() + 24 + 16
                || &raw[..FLIPSIDECAR_MAGIC.len()] != FLIPSIDECAR_MAGIC
            {
                return Err(FlipError::Crypto(
                    "invalid encrypted index sidecar header".into(),
                ));
            }
            let subkey = derive_sidecar_key(&sk)?;
            let cipher = XChaCha20Poly1305::new((&*subkey).into());
            let mut nb = [0u8; 24];
            nb.copy_from_slice(&raw[8..32]);
            let nonce = XNonce::from(nb);
            let aad = sidecar_aad(&header_hash);
            let pt = cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &raw[32..],
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    FlipError::Crypto("sidecar index AEAD verification failed (tampered)".into())
                })?;
            let text = String::from_utf8(pt)
                .map_err(|_| FlipError::Crypto("sidecar index invalid UTF-8".into()))?;
            let mut list = Vec::new();
            for line in text.lines() {
                if !line.trim().is_empty() {
                    list.push(
                        serde_json::from_str::<RecordingIndexEntry>(line)
                            .map_err(|e| FlipError::Crypto(format!("bad sidecar entry: {e}")))?,
                    );
                }
            }
            list
        } else {
            Vec::new()
        };

        let total_frames = entries.iter().map(|e| e.frame_seq + 1).max().unwrap_or(1);
        let incomplete = meta.status != "completed";
        Ok(RecordingIndexResult {
            meta,
            header,
            entries,
            total_frames,
            incomplete,
        })
    } else {
        let mut reader = BufReader::new(file);
        let mut first_line = String::new();
        reader.read_line(&mut first_line)?;
        let header: AsciicastHeader = serde_json::from_str(&first_line)
            .map_err(|e| FlipError::Storage(format!("invalid plaintext header: {e}")))?;
        let sidecar_path = rec_dir.join(format!("{log_id}.index.ndjson"));
        let mut entries = Vec::new();
        if sidecar_path.is_file() {
            let text = fs::read_to_string(&sidecar_path)?;
            for line in text.lines() {
                if !line.trim().is_empty() {
                    entries.push(
                        serde_json::from_str::<RecordingIndexEntry>(line)
                            .map_err(|e| FlipError::Storage(format!("bad sidecar entry: {e}")))?,
                    );
                }
            }
        }
        let total_frames = entries.iter().map(|e| e.frame_seq + 1).max().unwrap_or(1);
        let incomplete = meta.status != "completed";
        Ok(RecordingIndexResult {
            meta,
            header,
            entries,
            total_frames,
            incomplete,
        })
    }
}

/// Read and authenticate recording frames.
/// - When `seek_offset` & `seek_frame_seq` are supplied (from the verified index sidecar),
///   seeks directly in O(1) to that authenticated frame without decrypting earlier frames!
/// - When reading from frame 0 (`seek_offset == None`), verifies every frame strictly in order
///   and flags `incomplete = true` if the stream ends without an `is_final = 1` frame.
/// - On ANY decryption / authentication / tampering error, returns `Err(FlipError::Crypto)` and ZERO partial data!
pub fn read_session_log_events(
    store: &Store,
    data_dir: &Path,
    log_id: &str,
    seek_frame_seq: Option<u64>,
    seek_offset: Option<u64>,
    max_frames: Option<usize>,
) -> FlipResult<RecordingPlaybackSlice> {
    let meta = get_session_log(store, log_id)?;
    let file_path = recordings_dir(data_dir).join(&meta.file_name);
    let mut file = File::open(&file_path)?;

    if !meta.encrypted {
        let mut reader = BufReader::new(file);
        let mut first_line = String::new();
        reader.read_line(&mut first_line)?;
        let header: AsciicastHeader = serde_json::from_str(&first_line)
            .map_err(|e| FlipError::Storage(format!("invalid plaintext header: {e}")))?;
        if let Some(off) = seek_offset {
            reader.seek(SeekFrom::Start(off))?;
        }
        let mut body = String::new();
        reader.read_to_string(&mut body)?;
        let mut events = Vec::new();
        let mut elapsed = 0.0;
        parse_ndjson_events(&body, &mut elapsed, &mut events)?;
        return Ok(RecordingPlaybackSlice {
            log_id: log_id.to_string(),
            header,
            from_frame_seq: seek_frame_seq.unwrap_or(0),
            next_frame_seq: None,
            total_frames: 1,
            incomplete: meta.status != "completed",
            events,
        });
    }

    let sk = load_session_key(store, log_id)?;
    let (header, header_hash, data_start) = parse_flipcast_header(&mut file)?;
    let prefix = decode_nonce_prefix(&header)?;
    let cipher = XChaCha20Poly1305::new((&*sk).into());

    let start_seq = seek_frame_seq.unwrap_or(0);
    let start_off = seek_offset.unwrap_or(data_start);
    let file_len = file.metadata()?.len();
    if start_off < data_start || start_off > file_len {
        return Err(FlipError::InvalidArgument(format!(
            "invalid FLIPCAST seek offset {start_off} (valid range {data_start}..={file_len})"
        )));
    }
    file.seek(SeekFrom::Start(start_off))?;

    let mut expected_seq = start_seq;
    let mut frames_read = 0usize;
    let mut saw_final = false;
    let mut elapsed_secs = 0.0;
    let mut events = Vec::new();
    let mut next_frame_seq = None;

    while file.stream_position()? < file_len {
        if let Some(limit) = max_frames
            && frames_read >= limit
        {
            next_frame_seq = Some(expected_seq);
            break;
        }
        let mut fhdr = [0u8; 13];
        if let Err(e) = file.read_exact(&mut fhdr) {
            return Err(FlipError::Crypto(format!(
                "corrupted or mid-frame truncated FLIPCAST frame header at seq {expected_seq}: {e}"
            )));
        }
        let seq = u64::from_be_bytes(fhdr[0..8].try_into().unwrap());
        let is_final = fhdr[8];
        let ct_len = u32::from_be_bytes(fhdr[9..13].try_into().unwrap()) as usize;
        if seq != expected_seq {
            return Err(FlipError::Crypto(format!(
                "FLIPCAST frame sequence mismatch: expected {expected_seq}, got {seq}"
            )));
        }
        if is_final > 1 || !(16..=16 * 1024 * 1024).contains(&ct_len) {
            return Err(FlipError::Crypto(format!(
                "invalid FLIPCAST frame metadata at seq {seq}"
            )));
        }
        let mut ct = vec![0u8; ct_len];
        file.read_exact(&mut ct).map_err(|e| {
            FlipError::Crypto(format!(
                "truncated FLIPCAST frame ciphertext at seq {seq}: {e}"
            ))
        })?;

        let nonce = frame_nonce(&prefix, seq);
        let aad = frame_aad(&header_hash, seq, is_final);
        let pt = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                FlipError::Crypto(format!(
                    "FLIPCAST AEAD decryption failed at frame {seq} (wrong key or tampered data)"
                ))
            })?;
        let text = String::from_utf8(pt)
            .map_err(|_| FlipError::Crypto(format!("invalid UTF-8 in frame {seq}")))?;
        parse_ndjson_events(&text, &mut elapsed_secs, &mut events)?;

        expected_seq += 1;
        frames_read += 1;
        if is_final == 1 {
            saw_final = true;
            if file.stream_position()? != file_len {
                return Err(FlipError::Crypto(
                    "trailing unauthenticated bytes detected after FLIPCAST final frame".into(),
                ));
            }
            break;
        }
    }

    let incomplete = meta.status == "incomplete" || (next_frame_seq.is_none() && !saw_final);
    Ok(RecordingPlaybackSlice {
        log_id: log_id.to_string(),
        header,
        from_frame_seq: start_seq,
        next_frame_seq,
        total_frames: expected_seq,
        incomplete,
        events,
    })
}

/// Export a verified recording to standard unencrypted asciicast v3 `.cast` file (0600 permissions).
/// Authenticates and decrypts ALL frames before touching `dest_path` so failure NEVER writes partial data!
pub fn export_asciicast_v3(
    store: &Store,
    data_dir: &Path,
    log_id: &str,
    dest_path: &Path,
) -> FlipResult<u64> {
    let slice = read_session_log_events(store, data_dir, log_id, None, None, None)?;

    let mut out = String::new();
    let export_header = AsciicastHeader {
        version: 3,
        term: slice.header.term,
        timestamp: slice.header.timestamp,
        title: slice.header.title,
        nonce_prefix: None, // strip internal encryption metadata on standard .cast export
    };
    out.push_str(
        &serde_json::to_string(&export_header).map_err(|e| FlipError::Storage(e.to_string()))?,
    );
    out.push('\n');

    for ev in &slice.events {
        let line = serde_json::to_string(&(ev.delta_secs, &ev.kind, &ev.data))
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        out.push_str(&line);
        out.push('\n');
    }

    if let Ok(meta) = fs::symlink_metadata(dest_path)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return Err(FlipError::InvalidArgument(format!(
            "refusing to export .cast to symlink or directory: {}",
            dest_path.display()
        )));
    }
    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.{}.cast.tmp",
        dest_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("export"),
        new_uuid_v7()
    );
    let tmp = dest_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(tmp_name);
    {
        let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        f.write_all(out.as_bytes())?;
        f.flush()?;
    }
    set_mode_0600(&tmp)?;
    fs::rename(&tmp, dest_path)?;
    set_mode_0600(dest_path)?;
    Ok(out.len() as u64)
}

pub fn delete_session_log(store: &Store, data_dir: &Path, log_id: &str) -> FlipResult<()> {
    let meta = get_session_log(store, log_id)?;
    let rec_dir = recordings_dir(data_dir);
    let _ = fs::remove_file(rec_dir.join(&meta.file_name));
    let _ = fs::remove_file(rec_dir.join(format!("{log_id}.index.enc")));
    let _ = fs::remove_file(rec_dir.join(format!("{log_id}.index.ndjson")));
    let conn = store.conn_lock();
    conn.execute("DELETE FROM session_logs WHERE id = ?1", params![log_id])
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    // If deleting a member drops a split recording group below 2 panes, unwrap any lone survivor
    // back into a standalone log and delete the now-obsolete group row; otherwise prune layout_json.
    if let Some(ref gid) = meta.recording_group_id {
        let remaining_ids: Vec<(String, String)> = {
            let mut stmt = conn
                .prepare("SELECT id, host_label FROM session_logs WHERE recording_group_id = ?1")
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map(params![gid], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(|e| FlipError::Storage(e.to_string()))?;
            let mut list = Vec::new();
            for row in rows {
                list.push(row.map_err(|e| FlipError::Storage(e.to_string()))?);
            }
            list
        };
        if remaining_ids.len() < 2 {
            let _ = conn.execute(
                "UPDATE session_logs SET recording_group_id = NULL WHERE recording_group_id = ?1",
                params![gid],
            );
            let _ = conn.execute("DELETE FROM recording_groups WHERE id = ?1", params![gid]);
        } else if let Ok(Some(old_layout)) = conn
            .query_row(
                "SELECT layout_json FROM recording_groups WHERE id = ?1",
                params![gid],
                |r| r.get::<_, String>(0),
            )
            .optional()
        {
            let pruned = reconcile_layout_value(&old_layout, &remaining_ids);
            if let Ok(pruned_json) = serde_json::to_string(&pruned) {
                let _ = conn.execute(
                    "UPDATE recording_groups SET layout_json = ?1, updated_at = ?2 WHERE id = ?3",
                    params![pruned_json, now_iso_utc(), gid],
                );
            }
        }
    }
    Ok(())
}

fn prune_layout_node(
    node: &serde_json::Value,
    valid_ids: &std::collections::HashSet<&str>,
    seen: &mut std::collections::HashSet<String>,
) -> Option<serde_json::Value> {
    match node.get("kind").and_then(|v| v.as_str()) {
        Some("split") => {
            let first = node
                .get("first")
                .and_then(|n| prune_layout_node(n, valid_ids, seen));
            let second = node
                .get("second")
                .and_then(|n| prune_layout_node(n, valid_ids, seen));
            match (first, second) {
                (Some(a), Some(b)) => Some(serde_json::json!({
                    "kind": "split",
                    "direction": node.get("direction").and_then(|v| v.as_str()).unwrap_or("horizontal"),
                    "ratio": node.get("ratio").and_then(|v| v.as_f64()).unwrap_or(0.5),
                    "first": a,
                    "second": b,
                })),
                (Some(only), None) | (None, Some(only)) => Some(only),
                (None, None) => None,
            }
        }
        Some("pane") => {
            let lid = node.get("logId").and_then(|v| v.as_str())?;
            if !valid_ids.contains(lid) || !seen.insert(lid.to_string()) {
                return None;
            }
            Some(node.clone())
        }
        _ => None,
    }
}

fn reconcile_layout_value(
    layout_json: &str,
    valid_panes: &[(String, String)],
) -> serde_json::Value {
    let valid_ids: std::collections::HashSet<&str> =
        valid_panes.iter().map(|(id, _)| id.as_str()).collect();
    let mut seen = std::collections::HashSet::<String>::new();
    let mut root = serde_json::from_str::<serde_json::Value>(layout_json)
        .ok()
        .and_then(|v| prune_layout_node(&v, &valid_ids, &mut seen));

    for (id, label) in valid_panes {
        if seen.contains(id) {
            continue;
        }
        let leaf = serde_json::json!({ "kind": "pane", "logId": id, "title": label });
        root = Some(match root {
            None => leaf,
            Some(existing) => serde_json::json!({
                "kind": "split",
                "direction": "horizontal",
                "ratio": 0.5,
                "first": existing,
                "second": leaf,
            }),
        });
    }

    root.unwrap_or_else(|| serde_json::json!({ "kind": "pane", "logId": "", "title": "pane" }))
}

// =========================================================================
// Split-Screen Whole-Tab Recording Groups & Self-Contained HTML Export
// =========================================================================

fn assemble_recording_group(
    id: String,
    title: String,
    layout_json: String,
    stored_started_at: String,
    stored_started_at_ms: i64,
    stored_ended_at: Option<String>,
    mut panes: Vec<SessionLogRecord>,
) -> RecordingGroupRecord {
    panes.sort_by(|a, b| {
        a.started_at_ms
            .cmp(&b.started_at_ms)
            .then_with(|| a.id.cmp(&b.id))
    });
    let pane_count = panes.len();
    let total_size: u64 = panes.iter().map(|p| p.size).sum();
    let total_command_count: u64 = panes.iter().map(|p| p.command_count).sum();
    let encrypted = panes.iter().any(|p| p.encrypted);

    let (started_at, started_at_ms) = panes
        .iter()
        .min_by_key(|p| p.started_at_ms)
        .map(|p| (p.started_at.clone(), p.started_at_ms))
        .unwrap_or((stored_started_at, stored_started_at_ms));

    let status = if panes.iter().any(|p| p.status == "recording") {
        "recording".to_string()
    } else if panes.iter().any(|p| p.status == "incomplete") {
        "incomplete".to_string()
    } else {
        "completed".to_string()
    };

    let ended_at = if status == "recording" {
        None
    } else {
        panes
            .iter()
            .filter_map(|p| p.ended_at.clone())
            .max()
            .or(stored_ended_at)
    };

    RecordingGroupRecord {
        id,
        title,
        layout_json,
        started_at,
        started_at_ms,
        ended_at,
        pane_count,
        total_size,
        total_command_count,
        status,
        encrypted,
        panes,
    }
}

pub fn upsert_recording_group(
    store: &Store,
    group_id: Option<&str>,
    title: &str,
    layout_json: &str,
    log_ids: &[String],
) -> FlipResult<RecordingGroupRecord> {
    let clean_title = title.trim();
    if clean_title.is_empty() {
        return Err(FlipError::InvalidArgument(
            "recording group title cannot be empty".into(),
        ));
    }
    let clean_title: String = clean_title.chars().take(120).collect();

    // Validate layout_json is valid JSON
    serde_json::from_str::<serde_json::Value>(layout_json)
        .map_err(|e| FlipError::InvalidArgument(format!("invalid layoutJson: {e}")))?;

    // Deduplicate log_ids preserving order
    let mut seen = std::collections::HashSet::<String>::new();
    let unique_ids: Vec<String> = log_ids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && seen.insert(s.clone()))
        .collect();
    if unique_ids.len() < 2 {
        return Err(FlipError::InvalidArgument(
            "recording group requires at least 2 distinct session logs".into(),
        ));
    }

    let all_logs = list_session_logs(store)?;
    let members: Vec<SessionLogRecord> = unique_ids
        .iter()
        .filter_map(|id| all_logs.iter().find(|l| &l.id == id).cloned())
        .collect();
    if members.len() < 2 {
        return Err(FlipError::NotFound(
            "fewer than 2 valid session logs found for recording group".into(),
        ));
    }

    let gid = group_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(new_uuid_v7);

    let (started_at, started_at_ms) = members
        .iter()
        .min_by_key(|p| p.started_at_ms)
        .map(|p| (p.started_at.clone(), p.started_at_ms))
        .unwrap_or_else(|| {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as i64;
            (now_iso_utc(), now_ms)
        });
    let ended_at = if members.iter().any(|p| p.status == "recording") {
        None
    } else {
        members.iter().filter_map(|p| p.ended_at.clone()).max()
    };
    let updated_at = now_iso_utc();

    {
        let conn = store.conn_lock();
        conn.execute(
            "INSERT INTO recording_groups (id, title, layout_json, started_at, started_at_ms, ended_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
               title = excluded.title,
               layout_json = excluded.layout_json,
               started_at = excluded.started_at,
               started_at_ms = excluded.started_at_ms,
               ended_at = excluded.ended_at,
               updated_at = excluded.updated_at",
            params![
                gid,
                clean_title,
                layout_json,
                started_at,
                started_at_ms,
                ended_at,
                updated_at
            ],
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;

        // Track any previous group IDs whose logs are moving into `gid` so stale 1-pane groups are pruned
        let mut touched_old_groups = std::collections::HashSet::<String>::new();
        for m in &members {
            if let Some(ref prev_gid) = m.recording_group_id
                && prev_gid != &gid
            {
                touched_old_groups.insert(prev_gid.clone());
            }
            conn.execute(
                "UPDATE session_logs SET recording_group_id = ?1 WHERE id = ?2",
                params![gid, m.id],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        for old_gid in touched_old_groups {
            let rem: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM session_logs WHERE recording_group_id = ?1",
                    params![old_gid],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if rem < 2 {
                let _ = conn.execute(
                    "UPDATE session_logs SET recording_group_id = NULL WHERE recording_group_id = ?1",
                    params![old_gid],
                );
                let _ = conn.execute(
                    "DELETE FROM recording_groups WHERE id = ?1",
                    params![old_gid],
                );
            }
        }
    }

    get_recording_group(store, &gid)
}

pub fn list_recording_groups(store: &Store) -> FlipResult<Vec<RecordingGroupRecord>> {
    let all_logs = list_session_logs(store)?;
    let mut by_group: std::collections::HashMap<String, Vec<SessionLogRecord>> =
        std::collections::HashMap::new();
    for log in all_logs {
        if let Some(ref gid) = log.recording_group_id {
            by_group.entry(gid.clone()).or_default().push(log);
        }
    }

    let raw_rows: Vec<(String, String, String, String, i64, Option<String>)> = {
        let conn = store.conn_lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, title, layout_json, started_at, started_at_ms, ended_at
                 FROM recording_groups
                 ORDER BY started_at_ms DESC, started_at DESC, id DESC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mapped = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<i64>>(4)?.unwrap_or(0),
                    r.get::<_, Option<String>>(5)?,
                ))
            })
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let mut list = Vec::new();
        for item in mapped {
            list.push(item.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
        list
    };

    let mut groups = Vec::new();
    let mut orphan_ids = Vec::new();
    for (id, title, layout_json, started_at, started_at_ms, ended_at) in raw_rows {
        let panes = by_group.remove(&id).unwrap_or_default();
        if panes.len() < 2 {
            orphan_ids.push(id);
            continue;
        }
        groups.push(assemble_recording_group(
            id,
            title,
            layout_json,
            started_at,
            started_at_ms,
            ended_at,
            panes,
        ));
    }

    if !orphan_ids.is_empty() {
        let conn = store.conn_lock();
        for oid in orphan_ids {
            let _ = conn.execute(
                "UPDATE session_logs SET recording_group_id = NULL WHERE recording_group_id = ?1",
                params![oid],
            );
            let _ = conn.execute("DELETE FROM recording_groups WHERE id = ?1", params![oid]);
        }
    }

    groups.sort_by(|a, b| {
        b.started_at_ms
            .cmp(&a.started_at_ms)
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(groups)
}

pub fn get_recording_group(store: &Store, group_id: &str) -> FlipResult<RecordingGroupRecord> {
    let conn = store.conn_lock();
    let row: Option<(String, String, String, String, i64, Option<String>)> = conn
        .query_row(
            "SELECT id, title, layout_json, started_at, started_at_ms, ended_at
             FROM recording_groups WHERE id = ?1",
            params![group_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<i64>>(4)?.unwrap_or(0),
                    r.get::<_, Option<String>>(5)?,
                ))
            },
        )
        .optional()
        .map_err(|e| FlipError::Storage(e.to_string()))?;

    let Some((id, title, layout_json, started_at, started_at_ms, ended_at)) = row else {
        return Err(FlipError::NotFound(format!(
            "recording group not found: {group_id}"
        )));
    };

    let mut panes = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT id, connection_id, host_label, file_name, size, encrypted, checksum, command_count, status, started_at, ended_at, session_kind, last_cwd, command_preview, recording_group_id, started_at_ms, host_id, environment
                 FROM session_logs WHERE recording_group_id = ?1
                 ORDER BY started_at_ms DESC, started_at DESC, id DESC",
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![&id], session_log_from_row)
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        for r in rows {
            panes.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
        }
    }

    if panes.len() < 2 {
        let _ = conn.execute(
            "UPDATE session_logs SET recording_group_id = NULL WHERE recording_group_id = ?1",
            params![&id],
        );
        let _ = conn.execute("DELETE FROM recording_groups WHERE id = ?1", params![&id]);
        return Err(FlipError::NotFound(format!(
            "recording group not found: {group_id}"
        )));
    }

    Ok(assemble_recording_group(
        id,
        title,
        layout_json,
        started_at,
        started_at_ms,
        ended_at,
        panes,
    ))
}

pub fn rename_recording_group(
    store: &Store,
    group_id: &str,
    title: &str,
) -> FlipResult<RecordingGroupRecord> {
    let clean = title.trim();
    if clean.is_empty() {
        return Err(FlipError::InvalidArgument(
            "recording group title cannot be empty".into(),
        ));
    }
    if clean.chars().count() > 120 {
        return Err(FlipError::InvalidArgument(
            "recording group title must be <= 120 characters".into(),
        ));
    }
    {
        let conn = store.conn_lock();
        let affected = conn
            .execute(
                "UPDATE recording_groups SET title = ?1, updated_at = ?2 WHERE id = ?3",
                params![clean, now_iso_utc(), group_id],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        if affected == 0 {
            return Err(FlipError::NotFound(format!(
                "recording group not found: {group_id}"
            )));
        }
    }
    get_recording_group(store, group_id)
}

pub fn delete_recording_group(store: &Store, data_dir: &Path, group_id: &str) -> FlipResult<usize> {
    let group = get_recording_group(store, group_id)?;
    let mut removed = 0usize;
    for pane in &group.panes {
        if delete_session_log(store, data_dir, &pane.id).is_ok() {
            removed += 1;
        }
    }
    let conn = store.conn_lock();
    let _ = conn.execute(
        "DELETE FROM recording_groups WHERE id = ?1",
        params![group_id],
    );
    Ok(removed)
}

fn read_all_events_for_export(
    store: &Store,
    data_dir: &Path,
    log_id: &str,
) -> FlipResult<(
    AsciicastHeader,
    Vec<RecordingEvent>,
    Vec<RecordingIndexEntry>,
)> {
    let idx = read_session_log_index(store, data_dir, log_id)?;
    let mut all_events = Vec::new();
    let mut next_seq: Option<u64> = Some(0);
    let mut guard = 0usize;
    while let Some(seq) = next_seq {
        guard += 1;
        if guard > 10_000 {
            break;
        }
        let slice = read_session_log_events(store, data_dir, log_id, Some(seq), None, Some(256))?;
        all_events.extend(slice.events);
        next_seq = slice.next_frame_seq;
    }
    Ok((idx.header, all_events, idx.entries))
}

fn html_escape_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Export an entire split-screen recording group as a single self-contained offline HTML replay file.
/// Zero external CDN dependencies; safely escapes embedded JSON and renders terminal streams via DOM text nodes.
pub fn export_recording_group_html(
    store: &Store,
    data_dir: &Path,
    group_id: &str,
    dest_path: &Path,
) -> FlipResult<u64> {
    let group = get_recording_group(store, group_id)?;
    let valid_pairs: Vec<(String, String)> = group
        .panes
        .iter()
        .map(|p| (p.id.clone(), p.host_label.clone()))
        .collect();
    let layout_val = reconcile_layout_value(&group.layout_json, &valid_pairs);

    let min_start = group.started_at_ms;
    let mut tracks = Vec::new();
    let mut total_duration_ms: u64 = 0;

    for pane in &group.panes {
        let (header, events, entries) = read_all_events_for_export(store, data_dir, &pane.id)?;
        let offset_ms = pane.started_at_ms.saturating_sub(min_start).max(0) as u64;
        let last_ev_ms = events.last().map(|e| e.elapsed_ms).unwrap_or(0);
        total_duration_ms = total_duration_ms.max(offset_ms.saturating_add(last_ev_ms));

        let compact_events: Vec<serde_json::Value> = events
            .into_iter()
            .filter(|e| e.kind == "o" || e.kind == "r")
            .map(|e| serde_json::json!([e.elapsed_ms, e.kind, e.data]))
            .collect();
        let markers: Vec<serde_json::Value> = entries
            .into_iter()
            .filter(|e| e.kind == "marker")
            .map(|e| {
                serde_json::json!({
                    "elapsedMs": offset_ms.saturating_add(e.elapsed_ms),
                    "command": e.command.unwrap_or_default(),
                    "exitCode": e.exit_code,
                    "hostLabel": pane.host_label,
                })
            })
            .collect();

        tracks.push(serde_json::json!({
            "logId": pane.id,
            "hostLabel": pane.host_label,
            "sessionKind": pane.session_kind,
            "offsetMs": offset_ms,
            "cols": header.term.cols,
            "rows": header.term.rows,
            "events": compact_events,
            "markers": markers,
        }));
    }

    let payload = serde_json::json!({
        "title": group.title,
        "startedAt": group.started_at,
        "totalDurationMs": total_duration_ms,
        "layout": layout_val,
        "tracks": tracks,
    });
    let safe_json = serde_json::to_string(&payload)
        .map_err(|e| FlipError::Storage(e.to_string()))?
        .replace("</", "<\\/")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    let safe_title = html_escape_text(&group.title);

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>flip Split Cast — {safe_title}</title>
<style>
  :root {{ color-scheme: dark; --bg: #0b0d12; --surface: #131720; --border: #232a36; --text: #e6edf3; --muted: #8b949e; --accent: #3b82f6; }}
  * {{ box-sizing: border-box; }}
  html, body {{ margin: 0; height: 100%; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; display: flex; flex-direction: column; overflow: hidden; }}
  header {{ display: flex; align-items: center; gap: 10px; padding: 10px 14px; background: var(--surface); border-bottom: 1px solid var(--border); flex-shrink: 0; }}
  header h1 {{ font-size: 13px; margin: 0; font-weight: 600; }}
  .badge {{ font-size: 11px; padding: 2px 7px; border-radius: 999px; background: rgba(59,130,246,.16); color: #93c5fd; }}
  .controls {{ display: flex; align-items: center; gap: 8px; flex: 1; margin-left: 12px; }}
  button, select {{ background: #1c2230; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 4px 10px; font-size: 12px; cursor: pointer; }}
  button.primary {{ background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }}
  input[type=range] {{ flex: 1; accent-color: var(--accent); }}
  .time {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; color: var(--muted); min-width: 96px; text-align: right; }}
  main {{ flex: 1; display: flex; min-height: 0; padding: 10px; gap: 10px; }}
  #stage {{ flex: 1; display: flex; min-width: 0; min-height: 0; }}
  aside {{ width: 250px; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; display: flex; flex-direction: column; overflow: hidden; flex-shrink: 0; }}
  aside h2 {{ font-size: 11.5px; margin: 0; padding: 8px 10px; border-bottom: 1px solid var(--border); color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }}
  #markers {{ flex: 1; overflow-y: auto; padding: 6px; display: flex; flex-direction: column; gap: 4px; }}
  .marker {{ text-align: left; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; padding: 6px 8px; border-radius: 6px; background: #0f131b; border: 1px solid var(--border); display: flex; flex-direction: column; gap: 2px; }}
  .marker:hover {{ border-color: var(--accent); }}
  .marker-meta {{ display: flex; justify-content: space-between; color: var(--muted); font-size: 10.5px; }}
  .split {{ display: flex; flex: 1; min-width: 0; min-height: 0; gap: 6px; }}
  .split.horizontal {{ flex-direction: row; }}
  .split.vertical {{ flex-direction: column; }}
  .pane {{ display: flex; flex-direction: column; min-width: 0; min-height: 0; background: #0a0c10; border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }}
  .pane-head {{ display: flex; align-items: center; justify-content: space-between; padding: 5px 10px; background: var(--surface); border-bottom: 1px solid var(--border); font-size: 11.5px; font-weight: 600; flex-shrink: 0; }}
  .pane-body {{ flex: 1; overflow: auto; margin: 0; padding: 8px 10px; font-family: "SF Mono", Menlo, Monaco, Consolas, monospace; font-size: 12px; line-height: 1.42; white-space: pre-wrap; word-break: break-all; user-select: text; }}
</style>
</head>
<body>
<header>
  <h1>{safe_title}</h1>
  <span class="badge" id="paneCount"></span>
  <div class="controls">
    <button id="playBtn" class="primary">Play</button>
    <button id="replayBtn">Replay</button>
    <select id="speedSel">
      <option value="0.5">0.5x</option>
      <option value="1" selected>1x</option>
      <option value="2">2x</option>
      <option value="4">4x</option>
    </select>
    <input id="scrubber" type="range" min="0" max="1000" value="0" />
    <span class="time" id="timeLabel">00:00 / 00:00</span>
  </div>
</header>
<main>
  <div id="stage"></div>
  <aside>
    <h2>Commands</h2>
    <div id="markers"></div>
  </aside>
</main>
<script>
const CAST = {safe_json};
const SGR_COLORS = {{
  30:'#4b5563',31:'#f87171',32:'#4ade80',33:'#facc15',34:'#60a5fa',35:'#c084fc',36:'#22d3ee',37:'#e5e7eb',
  90:'#6b7280',91:'#fca5a5',92:'#86efac',93:'#fde047',94:'#93c5fd',95:'#d8b4fe',96:'#67e8f9',97:'#ffffff'
}};
function fmtMs(ms) {{
  const s = Math.max(0, Math.floor(ms / 1000));
  const m = Math.floor(s / 60);
  return String(m).padStart(2,'0') + ':' + String(s % 60).padStart(2,'0');
}}
function stripAndApply(state, raw) {{
  let i = 0;
  while (i < raw.length) {{
    const ch = raw[i];
    if (ch === '\x1b') {{
      const next = raw[i+1];
      if (next === '[') {{
        let j = i + 2;
        while (j < raw.length && !((raw.charCodeAt(j) >= 0x40 && raw.charCodeAt(j) <= 0x7e))) j++;
        const fin = raw[j] || '';
        const params = raw.slice(i + 2, j);
        if (fin === 'm') {{
          const codes = params ? params.split(';').map(Number) : [0];
          for (const c of codes) {{
            if (c === 0) {{ state.color = null; state.bold = false; }}
            else if (c === 1) state.bold = true;
            else if (SGR_COLORS[c]) state.color = SGR_COLORS[c];
          }}
        }} else if (fin === 'J' && (params === '2' || params === '3')) {{
          state.chunks = [];
        }}
        i = j + 1;
        continue;
      }} else if (next === ']' || next === 'P' || next === '_' || next === '^') {{
        let j = i + 2;
        while (j < raw.length) {{
          if (raw.charCodeAt(j) === 7) {{ j += 1; break; }}
          if (raw[j] === '\x1b' && raw[j+1] === '\\') {{ j += 2; break; }}
          j++;
        }}
        i = j;
        continue;
      }}
      i += 2; continue;
    }}
    if (ch === '\r') {{
      if (raw[i+1] === '\n') {{ pushText(state, '\n'); i += 2; }} else {{ i += 1; }}
      continue;
    }}
    if (ch === '\b') {{
      if (state.chunks.length > 0) {{
        const last = state.chunks[state.chunks.length - 1];
        if (last.text.length > 0 && !last.text.endsWith('\n')) last.text = last.text.slice(0, -1);
      }}
      i++; continue;
    }}
    if (raw.charCodeAt(i) < 32 && ch !== '\n' && ch !== '\t') {{ i++; continue; }}
    let start = i;
    while (i < raw.length && raw.charCodeAt(i) >= 32) i++;
    pushText(state, raw.slice(start, i));
  }}
}}
function pushText(state, txt) {{
  const last = state.chunks[state.chunks.length - 1];
  if (last && last.color === state.color && last.bold === state.bold) last.text += txt;
  else state.chunks.push({{ text: txt, color: state.color, bold: state.bold }});
}}
function renderState(pre, state) {{
  const frag = document.createDocumentFragment();
  for (const c of state.chunks) {{
    if (!c.color && !c.bold) frag.appendChild(document.createTextNode(c.text));
    else {{
      const sp = document.createElement('span');
      if (c.color) sp.style.color = c.color;
      if (c.bold) sp.style.fontWeight = '600';
      sp.textContent = c.text;
      frag.appendChild(sp);
    }}
  }}
  pre.replaceChildren(frag);
  pre.scrollTop = pre.scrollHeight;
}}

const trackMap = new Map(CAST.tracks.map(t => [t.logId, t]));
const paneEls = new Map();
const paneStates = new Map();
document.getElementById('paneCount').textContent = CAST.tracks.length + ' panes';

function buildNode(node) {{
  if (node.kind === 'split' && node.first && node.second) {{
    const box = document.createElement('div');
    box.className = 'split ' + (node.direction === 'vertical' ? 'vertical' : 'horizontal');
    const a = buildNode(node.first);
    const b = buildNode(node.second);
    const r = Number(node.ratio || 0.5);
    a.style.flex = String(r);
    b.style.flex = String(1 - r);
    box.appendChild(a);
    box.appendChild(b);
    return box;
  }}
  const tr = trackMap.get(node.logId);
  const pane = document.createElement('div');
  pane.className = 'pane';
  const head = document.createElement('div');
  head.className = 'pane-head';
  const title = document.createElement('span');
  title.textContent = (tr && tr.hostLabel) || node.title || 'pane';
  const kind = document.createElement('span');
  kind.className = 'badge';
  kind.textContent = (tr && tr.sessionKind) || 'term';
  head.appendChild(title);
  head.appendChild(kind);
  const body = document.createElement('pre');
  body.className = 'pane-body';
  pane.appendChild(head);
  pane.appendChild(body);
  if (tr) {{
    paneEls.set(tr.logId, body);
    paneStates.set(tr.logId, {{ chunks: [], color: null, bold: false, cursor: 0 }});
  }}
  return pane;
}}

document.getElementById('stage').appendChild(buildNode(CAST.layout));

const allMarkers = CAST.tracks.flatMap(t => t.markers || []).sort((a,b) => a.elapsedMs - b.elapsedMs);
const markersEl = document.getElementById('markers');
for (const m of allMarkers) {{
  const btn = document.createElement('button');
  btn.className = 'marker';
  const meta = document.createElement('div');
  meta.className = 'marker-meta';
  const h = document.createElement('span'); h.textContent = m.hostLabel;
  const tm = document.createElement('span'); tm.textContent = fmtMs(m.elapsedMs);
  meta.appendChild(h); meta.appendChild(tm);
  const cmd = document.createElement('div'); cmd.textContent = '$ ' + (m.command || '(marker)');
  btn.appendChild(meta); btn.appendChild(cmd);
  btn.onclick = () => scrubTo(m.elapsedMs);
  markersEl.appendChild(btn);
}}

const totalMs = Math.max(1, CAST.totalDurationMs || 1);
const scrubber = document.getElementById('scrubber');
const timeLabel = document.getElementById('timeLabel');
const playBtn = document.getElementById('playBtn');
const speedSel = document.getElementById('speedSel');
scrubber.max = String(totalMs);

let curMs = 0, playing = false, rafId = 0, lastWall = 0;

function syncUI() {{
  scrubber.value = String(Math.round(curMs));
  timeLabel.textContent = fmtMs(curMs) + ' / ' + fmtMs(totalMs);
  playBtn.textContent = playing ? 'Pause' : 'Play';
}}

function advanceTo(targetMs) {{
  for (const tr of CAST.tracks) {{
    const st = paneStates.get(tr.logId);
    const el = paneEls.get(tr.logId);
    if (!st || !el) continue;
    let dirty = false;
    while (st.cursor < tr.events.length) {{
      const [evMs, kind, data] = tr.events[st.cursor];
      if (tr.offsetMs + evMs > targetMs) break;
      if (kind === 'o') {{ stripAndApply(st, data); dirty = true; }}
      st.cursor++;
    }}
    if (dirty) renderState(el, st);
  }}
}}

function scrubTo(targetMs) {{
  playing = false;
  cancelAnimationFrame(rafId);
  curMs = Math.max(0, Math.min(totalMs, targetMs));
  for (const tr of CAST.tracks) {{
    const st = {{ chunks: [], color: null, bold: false, cursor: 0 }};
    paneStates.set(tr.logId, st);
    const el = paneEls.get(tr.logId);
    if (el) el.replaceChildren();
  }}
  advanceTo(curMs);
  syncUI();
}}

function step(now) {{
  if (!playing) return;
  const spd = Number(speedSel.value || 1);
  const dt = lastWall ? Math.min(80, now - lastWall) : 16;
  lastWall = now;
  curMs = Math.min(totalMs, curMs + dt * spd);
  advanceTo(curMs);
  syncUI();
  if (curMs >= totalMs) {{ playing = false; syncUI(); return; }}
  rafId = requestAnimationFrame(step);
}}

playBtn.onclick = () => {{
  if (curMs >= totalMs) scrubTo(0);
  playing = !playing;
  lastWall = 0;
  syncUI();
  if (playing) rafId = requestAnimationFrame(step);
}};
document.getElementById('replayBtn').onclick = () => {{
  scrubTo(0);
  playing = true;
  lastWall = 0;
  syncUI();
  rafId = requestAnimationFrame(step);
}};
scrubber.oninput = (e) => scrubTo(Number(e.target.value));
syncUI();
</script>
</body>
</html>
"#
    );

    if let Ok(meta) = fs::symlink_metadata(dest_path)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return Err(FlipError::InvalidArgument(format!(
            "refusing to export split HTML to symlink or directory: {}",
            dest_path.display()
        )));
    }
    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        dest_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("splitcast"),
        new_uuid_v7()
    );
    let tmp = dest_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(tmp_name);
    {
        let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        f.write_all(html.as_bytes())?;
        f.flush()?;
    }
    set_mode_0600(&tmp)?;
    fs::rename(&tmp, dest_path)?;
    set_mode_0600(dest_path)?;
    Ok(html.len() as u64)
}

/// Mark any recordings left in `'recording'` state from a previous crash as `'incomplete'` (§6.10).
pub fn recover_orphaned_recordings(store: &Store, data_dir: &Path) -> FlipResult<usize> {
    let logs = list_session_logs(store)?;
    let rec_dir = recordings_dir(data_dir);
    let mut recovered = 0usize;
    for log in logs {
        if log.status == "recording" {
            let p = rec_dir.join(&log.file_name);
            let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(log.size);
            let conn = store.conn_lock();
            let _ = conn.execute(
                "UPDATE session_logs SET status = 'incomplete', size = ?1, ended_at = COALESCE(ended_at, ?2) WHERE id = ?3",
                params![size as i64, now_iso_utc(), log.id],
            );
            recovered += 1;
        }
    }
    Ok(recovered)
}

/// Enforce BOTH `retention_days` age cutoff AND `max_total_mib` quota by deleting oldest
/// completed/incomplete recordings (§6.10).
pub fn enforce_recording_retention(
    store: &Store,
    data_dir: &Path,
    settings: &RecordingSettings,
) -> FlipResult<usize> {
    let mut logs: Vec<SessionLogRecord> = list_session_logs(store)?
        .into_iter()
        .filter(|l| l.status != "recording")
        .collect();
    logs.sort_by(|a, b| a.started_at.cmp(&b.started_at));

    let rec_dir = recordings_dir(data_dir);
    let max_age = std::time::Duration::from_secs(
        (settings.retention_days.max(1) as u64).saturating_mul(86_400),
    );
    let now = SystemTime::now();

    let mut deleted = 0usize;
    let mut survivors = Vec::with_capacity(logs.len());

    for log in logs {
        let expired = fs::metadata(rec_dir.join(&log.file_name))
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|mt| now.duration_since(mt).ok())
            .is_some_and(|age| age > max_age);
        if expired && delete_session_log(store, data_dir, &log.id).is_ok() {
            deleted += 1;
            continue;
        }
        survivors.push(log);
    }

    let max_bytes = settings.max_total_mib.saturating_mul(1024 * 1024);
    let mut total_bytes: u64 = survivors.iter().map(|l| l.size).sum();

    for log in survivors {
        if total_bytes <= max_bytes {
            break;
        }
        if delete_session_log(store, data_dir, &log.id).is_ok() {
            total_bytes = total_bytes.saturating_sub(log.size);
            deleted += 1;
        }
    }
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;

    #[test]
    fn encrypted_flipcast_roundtrip_random_seek_tamper_reject_and_truncation_detection() {
        let dir = PathBuf::from(format!("/tmp/fl-rec-unit-{}", new_uuid_v7()));
        let store = Arc::new(
            Store::open(
                &FlipPaths::from_data_dir(dir.clone()),
                Arc::new(InMemoryKeychain::default()),
            )
            .unwrap(),
        );

        let mut rec = SessionRecorder::start(
            Arc::clone(&store),
            &dir,
            "sess-1",
            "prod-web",
            120,
            34,
            true,
            true,
        )
        .unwrap();

        // Password prompt input must be suppressed on local (!ECHO && ICANON) AND SSH heuristic
        rec.record_output(b"Password: ", true).unwrap();
        rec.record_input(b"TOP_SECRET_PW\r", false, true).unwrap();
        rec.record_input(b"LOCAL_SECRET\r", true, false).unwrap();
        rec.record_output(b"Welcome\r\n", true).unwrap();
        rec.record_resize(140, 40).unwrap();

        let blk = CommandBlock {
            id: new_uuid_v7(),
            block_seq: 1,
            session_id: "sess-1".into(),
            host_id: None,
            command: "uname -a".into(),
            command_source: crate::shell_integration::osc::CommandSource::Osc1337,
            cwd: "/home/ops".into(),
            exit_code: Some(0),
            started_at: now_iso_utc(),
            ended_at: Some(now_iso_utc()),
            duration_ms: 15,
            shell: Some("zsh".into()),
            secret_filtered: false,
            ..Default::default()
        };
        rec.record_command_marker(&blk).unwrap();
        rec.record_output(b"Linux prod 6.8\r\n", true).unwrap();
        let meta = rec.finish(Some(0)).unwrap();
        assert_eq!(meta.status, "completed");
        assert!(meta.encrypted);

        // Zero plaintext leakage in .flipcast or .index.enc
        let raw_cast = fs::read(recordings_dir(&dir).join(&meta.file_name)).unwrap();
        let raw_idx =
            fs::read(recordings_dir(&dir).join(format!("{}.index.enc", meta.id))).unwrap();
        for needle in [
            "TOP_SECRET_PW",
            "LOCAL_SECRET",
            "Linux prod 6.8",
            "uname -a",
            "/home/ops",
        ] {
            assert!(
                !raw_cast
                    .windows(needle.len())
                    .any(|w| w == needle.as_bytes()),
                "plaintext {needle} leaked in .flipcast"
            );
            assert!(
                !raw_idx
                    .windows(needle.len())
                    .any(|w| w == needle.as_bytes()),
                "plaintext {needle} leaked in .index.enc"
            );
        }

        // Verify sidecar index & O(1) random seek to marker frame!
        let idx = read_session_log_index(&store, &dir, &meta.id).unwrap();
        assert!(!idx.incomplete);
        let marker = idx.entries.iter().find(|e| e.kind == "marker").unwrap();
        assert_eq!(marker.command.as_deref(), Some("uname -a"));

        let seeked = read_session_log_events(
            &store,
            &dir,
            &meta.id,
            Some(marker.frame_seq),
            Some(marker.file_offset),
            None,
        )
        .unwrap();
        assert!(
            seeked
                .events
                .iter()
                .any(|e| e.kind == "m" && e.data.contains("uname -a"))
        );
        assert!(
            seeked
                .events
                .iter()
                .any(|e| e.data.contains("Linux prod 6.8"))
        );

        // Full playback & asciicast v3 export (0600, no leaked passwords)
        let export_path = dir.join("export.cast");
        export_asciicast_v3(&store, &dir, &meta.id, &export_path).unwrap();
        let exported = fs::read_to_string(&export_path).unwrap();
        assert!(exported.contains("\"version\":3"));
        assert!(exported.contains("Linux prod 6.8"));
        assert!(!exported.contains("TOP_SECRET_PW"));
        assert!(!exported.contains("LOCAL_SECRET"));

        // Tamper ciphertext -> MUST fail decryption with zero partial output!
        let cast_path = recordings_dir(&dir).join(&meta.file_name);
        let mut tampered = fs::read(&cast_path).unwrap();
        let last = tampered.len() - 5;
        tampered[last] ^= 0xff;
        fs::write(&cast_path, &tampered).unwrap();
        assert!(read_session_log_events(&store, &dir, &meta.id, None, None, None).is_err());

        let tampered_export = dir.join("tampered.cast");
        assert!(export_asciicast_v3(&store, &dir, &meta.id, &tampered_export).is_err());
        assert!(
            !tampered_export.exists(),
            "failed export must not write partial file"
        );

        // Regression test: split multi-byte UTF-8 across chunks + trailing garbage detection
        let mut rec_utf8 = SessionRecorder::start(
            Arc::clone(&store),
            &dir,
            "sess-utf8",
            "utf8-host",
            80,
            24,
            true,
            false,
        )
        .unwrap();
        let utf8_sample = "中文终端录制🎉完成";
        for &b in utf8_sample.as_bytes() {
            rec_utf8.record_output(&[b], false).unwrap();
        }
        let umeta = rec_utf8.finish(Some(0)).unwrap();
        let uslice = read_session_log_events(&store, &dir, &umeta.id, None, None, None).unwrap();
        let joined: String = uslice
            .events
            .iter()
            .filter(|e| e.kind == "o")
            .map(|e| e.data.as_str())
            .collect();
        assert_eq!(
            joined, utf8_sample,
            "split UTF-8 bytes must reconstruct losslessly"
        );

        // Appending trailing garbage after is_final=1 MUST be rejected!
        let upath = recordings_dir(&dir).join(&umeta.file_name);
        let mut with_tail = fs::read(&upath).unwrap();
        with_tail.extend_from_slice(b"TRAILING_GARBAGE");
        fs::write(&upath, &with_tail).unwrap();
        assert!(matches!(
            read_session_log_events(&store, &dir, &umeta.id, None, None, None),
            Err(FlipError::Crypto(_))
        ));

        // Orphaned 'recording' left by crash is recovered to 'incomplete' on startup
        let mut rec_orphan = SessionRecorder::start(
            Arc::clone(&store),
            &dir,
            "sess-orphan",
            "orphan-host",
            80,
            24,
            true,
            false,
        )
        .unwrap();
        rec_orphan
            .record_output(b"before crash\r\n", false)
            .unwrap();
        rec_orphan.flush_frame(false).unwrap();
        let orphan_id = rec_orphan.log_id.clone();
        std::mem::forget(rec_orphan); // simulate SIGKILL (no Drop)
        let recovered = recover_orphaned_recordings(&store, &dir).unwrap();
        assert_eq!(recovered, 1);
        assert_eq!(
            get_session_log(&store, &orphan_id).unwrap().status,
            "incomplete"
        );

        // Export destination symlink MUST be rejected
        #[cfg(unix)]
        {
            let target = dir.join("sym-target.txt");
            let sym = dir.join("sym-export.cast");
            fs::write(&target, b"keep").unwrap();
            std::os::unix::fs::symlink(&target, &sym).unwrap();
            assert!(export_asciicast_v3(&store, &dir, &orphan_id, &sym).is_err());
            assert_eq!(fs::read(&target).unwrap(), b"keep");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recording_metadata_live_counts_rename_and_cleanup_empty() {
        let dir = std::env::temp_dir().join(format!("flip-rec-meta-{}", new_uuid_v7()));
        fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(
            Store::open(
                &FlipPaths::from_data_dir(dir.clone()),
                Arc::new(InMemoryKeychain::default()),
            )
            .unwrap(),
        );

        // 1. Live SSH recording: metadata & command_count persist BEFORE finish()
        let mut ssh_rec = SessionRecorder::start_with_meta(
            Arc::clone(&store),
            &dir,
            "sess-ssh-1",
            "gateway (root@10.0.0.1:22)",
            "ssh",
            Some("/var/log"),
            120,
            32,
            true,
            false,
        )
        .unwrap();
        ssh_rec.update_cwd("/etc/nginx");
        let live_before_cmd = get_session_log(&store, &ssh_rec.log_id).unwrap();
        assert_eq!(live_before_cmd.session_kind, "ssh");
        assert_eq!(live_before_cmd.last_cwd.as_deref(), Some("/etc/nginx"));
        assert_eq!(live_before_cmd.command_count, 0);

        let ok_blk = CommandBlock {
            id: new_uuid_v7(),
            block_seq: 1,
            session_id: "sess-ssh-1".into(),
            host_id: None,
            command: "nginx -t".into(),
            command_source: crate::shell_integration::osc::CommandSource::Osc1337,
            cwd: "/etc/nginx".into(),
            exit_code: Some(0),
            started_at: now_iso_utc(),
            ended_at: Some(now_iso_utc()),
            duration_ms: 12,
            shell: Some("bash".into()),
            secret_filtered: false,
            ..Default::default()
        };
        let secret_blk = CommandBlock {
            id: new_uuid_v7(),
            block_seq: 2,
            session_id: "sess-ssh-1".into(),
            host_id: None,
            command: "export TOKEN=supersecret".into(),
            command_source: crate::shell_integration::osc::CommandSource::Osc1337,
            cwd: "/etc/nginx".into(),
            exit_code: Some(0),
            started_at: now_iso_utc(),
            ended_at: Some(now_iso_utc()),
            duration_ms: 4,
            shell: Some("bash".into()),
            secret_filtered: true,
            ..Default::default()
        };
        ssh_rec.record_command_marker(&ok_blk).unwrap();
        ssh_rec.record_command_marker(&secret_blk).unwrap();

        let live_after_cmd = get_session_log(&store, &ssh_rec.log_id).unwrap();
        assert_eq!(live_after_cmd.command_count, 2);
        assert_eq!(live_after_cmd.command_preview.as_deref(), Some("nginx -t"));
        assert!(live_after_cmd.size > 0);
        let ssh_meta = ssh_rec.finish(Some(0)).unwrap();

        // 2. Rename recording label (reject empty, persist trimmed)
        assert!(rename_session_log(&store, &ssh_meta.id, "   ").is_err());
        let renamed = rename_session_log(&store, &ssh_meta.id, "prod nginx check").unwrap();
        assert_eq!(renamed.host_label, "prod nginx check");

        // 3. Completed empty recording (0 cmds) + still-active recording (0 cmds)
        let mut empty_done = SessionRecorder::start_with_meta(
            Arc::clone(&store),
            &dir,
            "sess-local-empty",
            "zsh",
            "local",
            Some("/tmp"),
            80,
            24,
            true,
            false,
        )
        .unwrap();
        let empty_meta = empty_done.finish(Some(0)).unwrap();
        let empty_file = recordings_dir(&dir).join(&empty_meta.file_name);
        assert!(empty_file.exists());

        let active_empty = SessionRecorder::start_with_meta(
            Arc::clone(&store),
            &dir,
            "sess-local-live",
            "zsh",
            "local",
            Some("/tmp"),
            80,
            24,
            true,
            false,
        )
        .unwrap();
        let active_id = active_empty.log_id.clone();

        // Cleanup removes completed empty recording only, preserves active & non-empty
        let removed = delete_empty_session_logs(&store, &dir).unwrap();
        assert_eq!(removed, 1);
        assert!(!empty_file.exists());
        let remaining = list_session_logs(&store).unwrap();
        let ids: Vec<&str> = remaining.iter().map(|r| r.id.as_str()).collect();
        assert!(ids.contains(&ssh_meta.id.as_str()));
        assert!(ids.contains(&active_id.as_str()));
        assert!(!ids.contains(&empty_meta.id.as_str()));

        drop(active_empty);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_recording_group_upsert_empty_guard_html_export_and_delete() {
        let dir = std::env::temp_dir().join(format!("flip-rec-grp-{}", new_uuid_v7()));
        fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(
            Store::open(
                &FlipPaths::from_data_dir(dir.clone()),
                Arc::new(InMemoryKeychain::default()),
            )
            .unwrap(),
        );

        let mut r1 = SessionRecorder::start_with_meta(
            Arc::clone(&store),
            &dir,
            "sess-gw",
            "ts-prod-ali",
            "ssh",
            Some("/root"),
            100,
            30,
            true,
            false,
        )
        .unwrap();
        r1.record_output(b"hello </script> world\r\n", true)
            .unwrap();
        r1.record_command_marker(&CommandBlock {
            id: new_uuid_v7(),
            block_seq: 1,
            session_id: "sess-gw".into(),
            host_id: None,
            command: "uptime".into(),
            command_source: crate::shell_integration::osc::CommandSource::Osc1337,
            cwd: "/root".into(),
            exit_code: Some(0),
            started_at: now_iso_utc(),
            ended_at: Some(now_iso_utc()),
            duration_ms: 15,
            shell: Some("bash".into()),
            secret_filtered: false,
            ..Default::default()
        })
        .unwrap();
        let m1 = r1.finish(Some(0)).unwrap();

        let mut r2 = SessionRecorder::start_with_meta(
            Arc::clone(&store),
            &dir,
            "sess-ali2",
            "ts-prod-ali2",
            "ssh",
            Some("/root"),
            100,
            30,
            true,
            false,
        )
        .unwrap();
        r2.record_output(b"pane 2 output\r\n", true).unwrap();
        // Deliberately leave r2 with 0 commands to verify empty cleanup protects grouped panes
        let m2 = r2.finish(Some(0)).unwrap();

        let layout = serde_json::json!({
            "kind": "split",
            "direction": "horizontal",
            "ratio": 0.5,
            "first": { "kind": "pane", "logId": m1.id, "title": "ts-prod-ali" },
            "second": { "kind": "pane", "logId": m2.id, "title": "ts-prod-ali2" }
        })
        .to_string();

        let grp = upsert_recording_group(
            &store,
            None,
            "ts (2)",
            &layout,
            &[m1.id.clone(), m2.id.clone()],
        )
        .unwrap();
        assert_eq!(grp.pane_count, 2);
        assert_eq!(grp.total_command_count, 1);
        assert_eq!(grp.status, "completed");

        // Cleanup empty logs MUST NOT strip m2 out of a non-empty split group!
        let cleaned = delete_empty_session_logs(&store, &dir).unwrap();
        assert_eq!(cleaned, 0);
        assert_eq!(list_recording_groups(&store).unwrap().len(), 1);

        // Rename group
        let renamed = rename_recording_group(&store, &grp.id, "ts-cluster-check").unwrap();
        assert_eq!(renamed.title, "ts-cluster-check");

        // Export offline HTML and verify </script> is safely escaped
        let html_path = dir.join("cluster.html");
        let bytes = export_recording_group_html(&store, &dir, &grp.id, &html_path).unwrap();
        assert!(bytes > 1000);
        let html_str = fs::read_to_string(&html_path).unwrap();
        assert!(html_str.contains("ts-cluster-check"));
        assert!(html_str.contains("ts-prod-ali2"));
        assert!(html_str.contains("hello <\\/script> world"));
        assert!(!html_str.contains("hello </script> world"));

        // Delete 1 pane from a 3-pane group -> group stays alive with 2 panes & pruned layout_json
        let mut r3 = SessionRecorder::start_with_meta(
            Arc::clone(&store),
            &dir,
            "sess-gw3",
            "gateway",
            "ssh",
            Some("/root"),
            100,
            30,
            true,
            false,
        )
        .unwrap();
        r3.record_output(b"pane 3\r\n", true).unwrap();
        let m3 = r3.finish(Some(0)).unwrap();
        let layout3 = serde_json::json!({
            "kind": "split",
            "direction": "horizontal",
            "ratio": 0.5,
            "first": { "kind": "pane", "logId": m1.id, "title": "ts-prod-ali" },
            "second": {
                "kind": "split",
                "direction": "vertical",
                "ratio": 0.5,
                "first": { "kind": "pane", "logId": m2.id, "title": "ts-prod-ali2" },
                "second": { "kind": "pane", "logId": m3.id, "title": "gateway" }
            }
        })
        .to_string();
        let grp3 = upsert_recording_group(
            &store,
            Some(&grp.id),
            "ts-cluster-check",
            &layout3,
            &[m1.id.clone(), m2.id.clone(), m3.id.clone()],
        )
        .unwrap();
        assert_eq!(grp3.pane_count, 3);
        delete_session_log(&store, &dir, &m3.id).unwrap();
        let after_prune = get_recording_group(&store, &grp.id).unwrap();
        assert_eq!(after_prune.pane_count, 2);
        assert!(!after_prune.layout_json.contains(&m3.id));
        assert!(after_prune.layout_json.contains(&m1.id));
        assert!(after_prune.layout_json.contains(&m2.id));

        // Refuse HTML export to a directory
        assert!(export_recording_group_html(&store, &dir, &grp.id, &dir).is_err());

        // Delete entire group removes both remaining member files and the group row
        let deleted = delete_recording_group(&store, &dir, &grp.id).unwrap();
        assert_eq!(deleted, 2);
        assert!(list_recording_groups(&store).unwrap().is_empty());
        assert!(list_session_logs(&store).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn get_recording_group_uses_direct_pk_lookup_and_cleans_orphans() {
        let dir = std::env::temp_dir().join(format!("flip_rec_pk_test_{}", new_uuid_v7()));
        let paths = FlipPaths::from_data_dir(dir.clone());
        let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());

        // Missing ID returns NotFound in 1 query
        let (q_missing, res_missing) =
            store.count_sql_queries(|| get_recording_group(&store, "no-such-group"));
        assert!(matches!(res_missing, Err(FlipError::NotFound(_))));
        assert_eq!(q_missing, 1);

        // Seed 3 recording groups (6 session logs total)
        let mut group_ids = Vec::new();
        for g_idx in 0..3 {
            let mut m_ids = Vec::new();
            for p_idx in 0..2 {
                let mut rec = SessionRecorder::start_with_meta(
                    Arc::clone(&store),
                    &dir,
                    &format!("sess-{g_idx}-{p_idx}"),
                    &format!("host-{g_idx}-{p_idx}"),
                    "ssh",
                    Some("/tmp"),
                    80,
                    24,
                    true,
                    false,
                )
                .unwrap();
                rec.record_output(b"ok\r\n", true).unwrap();
                let meta = rec.finish(Some(0)).unwrap();
                m_ids.push(meta.id);
            }
            let layout = serde_json::json!({
                "kind": "split",
                "direction": "horizontal",
                "ratio": 0.5,
                "first": { "kind": "pane", "logId": m_ids[0], "title": "p0" },
                "second": { "kind": "pane", "logId": m_ids[1], "title": "p1" }
            })
            .to_string();
            let grp =
                upsert_recording_group(&store, None, &format!("group-{g_idx}"), &layout, &m_ids)
                    .unwrap();
            group_ids.push(grp.id);
        }

        // Direct lookup executes exactly 2 queries (recording_groups PK + session_logs by recording_group_id)
        let (q_get, loaded) =
            store.count_sql_queries(|| get_recording_group(&store, &group_ids[1]).unwrap());
        assert_eq!(loaded.id, group_ids[1]);
        assert_eq!(loaded.pane_count, 2);
        assert_eq!(q_get, 2);

        // Orphan cleanup: unlink one pane directly so group has < 2 panes
        let orphan_gid = &group_ids[0];
        let surviving_pane_id = get_recording_group(&store, orphan_gid).unwrap().panes[0]
            .id
            .clone();
        {
            let conn = store.conn_lock();
            conn.execute(
                "UPDATE session_logs SET recording_group_id = NULL WHERE id = ?1",
                params![surviving_pane_id],
            )
            .unwrap();
        }
        let orphan_res = get_recording_group(&store, orphan_gid);
        assert!(matches!(orphan_res, Err(FlipError::NotFound(_))));
        // Verify orphan group row was deleted and remaining pane's recording_group_id was cleared
        {
            let conn = store.conn_lock();
            let group_exists: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM recording_groups WHERE id = ?1",
                    params![orphan_gid],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(group_exists, 0);
            let linked_panes: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM session_logs WHERE recording_group_id = ?1",
                    params![orphan_gid],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(linked_panes, 0);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
