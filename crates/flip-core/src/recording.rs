use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use data_encoding::BASE64;
use hkdf::Hkdf;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
        let norm_cwd = initial_cwd
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        {
            let conn = store.conn_lock();
            conn.execute(
                "INSERT INTO session_logs
                    (id, connection_id, host_label, file_name, size, encrypted, key_enc, checksum, command_count, status, started_at, ended_at, session_kind, last_cwd, command_preview)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 0, 'recording', ?8, NULL, ?9, ?10, NULL)",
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
                        out.push_str(unsafe { std::str::from_utf8_unchecked(&slice[..valid_up_to]) });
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
        self.push_event("o", &text)?;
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
        self.push_event("i", &text)?;
        if self.pending_ndjson.len() >= FRAME_FLUSH_THRESHOLD_BYTES {
            self.flush_frame(false)?;
        }
        Ok(())
    }

    pub fn record_resize(&mut self, cols: u16, rows: u16) -> FlipResult<()> {
        if self.finished {
            return Ok(());
        }
        self.flush_frame(false)?;
        let elapsed_ms = self.started_instant.elapsed().as_millis() as u64;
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
        self.push_event("r", &data)?;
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
        let elapsed_ms = self.started_instant.elapsed().as_millis() as u64;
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
        self.push_event("m", &marker_json)?;
        self.flush_frame(false)?;
        let preview = (!self.preview_commands.is_empty()).then(|| self.preview_commands.join(" · "));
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
        if self.finished {
            return get_session_log(&self.store, &self.log_id);
        }
        if !self.utf8_carry.is_empty() {
            let leftover = String::from_utf8_lossy(&self.utf8_carry).to_string();
            self.utf8_carry.clear();
            let _ = self.push_event("o", &leftover);
        }
        if let Some(code) = exit_code {
            let _ = self.push_event("x", &code.to_string());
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
                "UPDATE session_logs SET size = ?1, checksum = ?2, command_count = ?3, status = 'completed', ended_at = ?4
                 WHERE id = ?5",
                params![
                    size as i64,
                    checksum,
                    self.command_count as i64,
                    ended_at,
                    self.log_id
                ],
            )
            .map_err(|e| FlipError::Storage(e.to_string()))?;
        }
        get_session_log(&self.store, &self.log_id)
    }

    fn push_event(&mut self, kind: &str, data: &str) -> FlipResult<()> {
        let now = Instant::now();
        let delta = now
            .saturating_duration_since(self.last_event_instant)
            .as_secs_f64();
        self.last_event_instant = now;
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
        if seq > 0 && seq % 4 == 0 && !is_final {
            let elapsed_ms = self.started_instant.elapsed().as_millis() as u64;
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
            let line = serde_json::to_string(entry)
                .map_err(|e| FlipError::Storage(e.to_string()))?;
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

fn sha256_file(path: &Path) -> FlipResult<String> {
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

pub fn list_session_logs(store: &Store) -> FlipResult<Vec<SessionLogRecord>> {
    let conn = store.conn_lock();
    let mut stmt = conn
        .prepare(
            "SELECT id, connection_id, host_label, file_name, size, encrypted, checksum, command_count, status, started_at, ended_at, session_kind, last_cwd, command_preview
             FROM session_logs ORDER BY started_at DESC, id DESC",
        )
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| {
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
                started_at: r.get(9)?,
                ended_at: r.get(10)?,
                session_kind: r
                    .get::<_, Option<String>>(11)?
                    .unwrap_or_else(|| "local".into()),
                last_cwd: r.get(12)?,
                command_preview: r.get(13)?,
            })
        })
        .map_err(|e| FlipError::Storage(e.to_string()))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| FlipError::Storage(e.to_string()))?);
    }
    Ok(out)
}

pub fn rename_session_log(store: &Store, log_id: &str, host_label: &str) -> FlipResult<SessionLogRecord> {
    let clean = host_label.trim();
    if clean.is_empty() {
        return Err(FlipError::InvalidArgument("recording title cannot be empty".into()));
    }
    if clean.chars().count() > 120 {
        return Err(FlipError::InvalidArgument("recording title must be <= 120 characters".into()));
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
            return Err(FlipError::NotFound(format!("session log not found: {log_id}")));
        }
    }
    get_session_log(store, log_id)
}

/// Remove completed/incomplete recordings that executed 0 commands (e.g. empty auto-recorded tabs).
pub fn delete_empty_session_logs(store: &Store, data_dir: &Path) -> FlipResult<usize> {
    let logs = list_session_logs(store)?;
    let mut removed = 0usize;
    for log in logs {
        if log.status != "recording" && log.command_count == 0 {
            delete_session_log(store, data_dir, &log.id)?;
            removed += 1;
        }
    }
    Ok(removed)
}

pub fn get_session_log(store: &Store, log_id: &str) -> FlipResult<SessionLogRecord> {
    list_session_logs(store)?
        .into_iter()
        .find(|l| l.id == log_id)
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
        .ok_or_else(|| FlipError::Crypto(format!("missing encrypted key for session log {log_id}")))?
    };
    let pt = decrypt_db_field(&dek, "session_logs", log_id, "key_enc", &key_enc)?;
    if pt.len() != 32 {
        return Err(FlipError::Crypto("invalid decrypted session key length".into()));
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
    let b64 = header
        .nonce_prefix
        .as_deref()
        .ok_or_else(|| FlipError::Crypto("encrypted FLIPCAST header missing nonce_prefix".into()))?;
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
                return Err(FlipError::Crypto("invalid encrypted index sidecar header".into()));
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
        if is_final > 1 || ct_len < 16 || ct_len > 16 * 1024 * 1024 {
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
            .decrypt(&nonce, Payload { msg: &ct, aad: &aad })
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

    let incomplete = next_frame_seq.is_none() && !saw_final;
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
    Ok(())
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
        };
        rec.record_command_marker(&blk).unwrap();
        rec.record_output(b"Linux prod 6.8\r\n", true).unwrap();
        let meta = rec.finish(Some(0)).unwrap();
        assert_eq!(meta.status, "completed");
        assert!(meta.encrypted);

        // Zero plaintext leakage in .flipcast or .index.enc
        let raw_cast = fs::read(recordings_dir(&dir).join(&meta.file_name)).unwrap();
        let raw_idx = fs::read(recordings_dir(&dir).join(format!("{}.index.enc", meta.id))).unwrap();
        for needle in ["TOP_SECRET_PW", "LOCAL_SECRET", "Linux prod 6.8", "uname -a", "/home/ops"] {
            assert!(
                !raw_cast.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "plaintext {needle} leaked in .flipcast"
            );
            assert!(
                !raw_idx.windows(needle.len()).any(|w| w == needle.as_bytes()),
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
        assert!(seeked.events.iter().any(|e| e.kind == "m" && e.data.contains("uname -a")));
        assert!(seeked.events.iter().any(|e| e.data.contains("Linux prod 6.8")));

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
        assert!(!tampered_export.exists(), "failed export must not write partial file");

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
        assert_eq!(joined, utf8_sample, "split UTF-8 bytes must reconstruct losslessly");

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
        rec_orphan.record_output(b"before crash\r\n", false).unwrap();
        rec_orphan.flush_frame(false).unwrap();
        let orphan_id = rec_orphan.log_id.clone();
        std::mem::forget(rec_orphan); // simulate SIGKILL (no Drop)
        let recovered = recover_orphaned_recordings(&store, &dir).unwrap();
        assert_eq!(recovered, 1);
        assert_eq!(get_session_log(&store, &orphan_id).unwrap().status, "incomplete");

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
}
