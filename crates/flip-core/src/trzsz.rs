//! Pure-Rust `trzsz` v1.1 in-terminal file transfer protocol engine.
//!
//! Works transparently across local PTY, SSH, jump-host chains, Docker/K8s exec,
//! Mosh, and tmux panes without requiring SFTP access.
//!
//! Security invariants:
//! - Received file/directory names are strictly validated against path traversal (`..`,
//!   absolute paths, path separators, NUL/control characters).
//! - Downloads ignore untrusted remote `overwrite` flags, reject any local symlink
//!   component under `save_dir`, and create files with `create_new` + `O_NOFOLLOW`.
//! - File reads/writes stream directly inside `flip-core` with bounded chunk memory;
//!   raw file bytes never cross WebView IPC.
//! - Duplicate trigger `unique_id` values are ignored so scrollback replays cannot
//!   re-trigger file dialogs.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use data_encoding::BASE64;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::error::{FlipError, FlipResult};

const TRIGGER_MARKER: &[u8] = b":TRZSZ:TRANSFER:";
const MAX_TRIGGER_TAIL: usize = 256;
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_DATA_CHUNK_SIZE: usize = 10 * 1024 * 1024;
const DEFAULT_PROTOCOL_TIMEOUT_SECS: u64 = 100;
const FLIP_TRZSZ_VERSION: &str = "1.1.8";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrzszMode {
    /// Server sends files -> client downloads (`S`)
    Download,
    /// Server receives files -> client uploads files (`R`)
    Upload,
    /// Server receives directories/files -> client uploads directories & files (`D`)
    UploadDir,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrzszTrigger {
    pub mode: TrzszMode,
    pub version: String,
    pub unique_id: String,
    pub remote_is_windows: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrzszTransferRequest {
    pub request_id: String,
    pub session_id: String,
    pub mode: TrzszMode,
    pub unique_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrzszProgressEvent {
    pub session_id: String,
    pub request_id: String,
    pub mode: TrzszMode,
    /// `"picking"` | `"transferring"` | `"done"` | `"cancelled"` | `"error"`
    pub state: String,
    pub file_index: usize,
    pub total_files: usize,
    pub file_name: String,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub message: Option<String>,
}

/// Lightweight streaming trigger detector attached to each terminal session.
/// Scans incoming bytes in O(N) with a small overlap window to catch split triggers
/// and deduplicates `unique_id` values so terminal replay never re-fires transfers.
#[derive(Default)]
pub struct TrzszDetector {
    tail: Vec<u8>,
    seen_unique_ids: HashSet<String>,
}

impl TrzszDetector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed raw terminal output bytes and return a newly detected `trzsz` trigger
    /// along with any trailing bytes in `chunk` that arrived immediately after the trigger line.
    ///
    /// Hot path is allocation-free: scans `chunk` directly and uses a stack-allocated overlap
    /// buffer to catch markers split across the `tail`/`chunk` boundary.
    pub fn feed(&mut self, chunk: &[u8]) -> Option<(TrzszTrigger, Vec<u8>)> {
        if chunk.is_empty() {
            return None;
        }

        // Fast path 1: check `chunk` directly (zero copy).
        let in_chunk = detect_trigger_with_end(chunk);
        if let Some((trigger, end_idx)) = in_chunk {
            let trailing = if end_idx < chunk.len() {
                chunk[end_idx..].to_vec()
            } else {
                Vec::new()
            };
            self.tail.clear();
            return self.dedup_trigger(trigger, trailing);
        }

        // Fast path 2: check boundary overlap using a fixed stack buffer (zero heap alloc).
        if !self.tail.is_empty() {
            let tail_len = self.tail.len().min(MAX_TRIGGER_TAIL);
            let tail_slice = &self.tail[self.tail.len() - tail_len..];
            let chunk_prefix_len = chunk.len().min(MAX_TRIGGER_TAIL);
            let mut overlap = [0u8; MAX_TRIGGER_TAIL * 2];
            overlap[..tail_len].copy_from_slice(tail_slice);
            overlap[tail_len..tail_len + chunk_prefix_len]
                .copy_from_slice(&chunk[..chunk_prefix_len]);
            let total_overlap = tail_len + chunk_prefix_len;

            if let Some((trigger, end_idx)) = detect_trigger_with_end(&overlap[..total_overlap]) {
                let trailing = if end_idx >= tail_len {
                    let chunk_end = end_idx - tail_len;
                    if chunk_end < chunk.len() {
                        chunk[chunk_end..].to_vec()
                    } else {
                        Vec::new()
                    }
                } else {
                    let mut v = Vec::with_capacity((tail_len - end_idx) + chunk.len());
                    v.extend_from_slice(&tail_slice[end_idx..]);
                    v.extend_from_slice(chunk);
                    v
                };
                self.tail.clear();
                return self.dedup_trigger(trigger, trailing);
            }
        }

        // Update reusable tail buffer in-place (zero allocation once warmed to MAX_TRIGGER_TAIL).
        if chunk.len() >= MAX_TRIGGER_TAIL {
            self.tail.clear();
            self.tail
                .extend_from_slice(&chunk[chunk.len() - MAX_TRIGGER_TAIL..]);
        } else {
            let new_total = self.tail.len() + chunk.len();
            if new_total > MAX_TRIGGER_TAIL {
                let drop_n = new_total - MAX_TRIGGER_TAIL;
                let keep_n = self.tail.len().saturating_sub(drop_n);
                if keep_n > 0 {
                    self.tail.copy_within(drop_n.., 0);
                }
                self.tail.truncate(keep_n);
            }
            self.tail.extend_from_slice(chunk);
        }
        None
    }

    fn dedup_trigger(
        &mut self,
        trigger: TrzszTrigger,
        trailing: Vec<u8>,
    ) -> Option<(TrzszTrigger, Vec<u8>)> {
        if !trigger.unique_id.is_empty() && trigger.unique_id != ":0" && trigger.unique_id != ":1" {
            if !self.seen_unique_ids.insert(trigger.unique_id.clone()) {
                return None;
            }
            if self.seen_unique_ids.len() > 256 {
                self.seen_unique_ids.clear();
                self.seen_unique_ids.insert(trigger.unique_id.clone());
            }
        }
        Some((trigger, trailing))
    }
}

fn find_subslice_last(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 || haystack.len() < nlen {
        return None;
    }
    let first = needle[0];
    let last = needle[nlen - 1];
    let mut i = haystack.len() - nlen;
    loop {
        if haystack[i] == first
            && haystack[i + nlen - 1] == last
            && &haystack[i..i + nlen] == needle
        {
            return Some(i);
        }
        if i == 0 {
            return None;
        }
        i -= 1;
    }
}

/// Detect a complete `::TRZSZ:TRANSFER:<S|R|D>:<version>[:<unique_id>]\n` trigger line.
pub fn detect_trigger_in_bytes(buf: &[u8]) -> Option<TrzszTrigger> {
    detect_trigger_with_end(buf).map(|(t, _)| t)
}

fn detect_trigger_with_end(buf: &[u8]) -> Option<(TrzszTrigger, usize)> {
    let pos = find_subslice_last(buf, TRIGGER_MARKER)?;
    // Require the preceding `:` (`::TRZSZ:TRANSFER:`)
    if pos == 0 || buf[pos - 1] != b':' {
        return None;
    }
    let after_start = pos + TRIGGER_MARKER.len();
    let after = &buf[after_start..];
    // Wait until line terminator (`\n` or `\r`) arrives so unique_id isn't truncated mid-chunk
    let line_end = after.iter().position(|&b| b == b'\n' || b == b'\r')?;
    let line = std::str::from_utf8(&after[..line_end]).ok()?.trim();

    let mut parts = line.split(':');
    let mode_str = parts.next()?;
    let mode = match mode_str {
        "S" => TrzszMode::Download,
        "R" => TrzszMode::Upload,
        "D" => TrzszMode::UploadDir,
        _ => return None,
    };

    let version = parts.next()?.trim();
    if !is_semver_like(version) {
        return None;
    }

    let unique_raw = parts.next().unwrap_or("").trim();
    if !unique_raw.is_empty() && !unique_raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let unique_id = if unique_raw.is_empty() {
        String::new()
    } else {
        format!(":{unique_raw}")
    };
    let remote_is_windows =
        unique_id == ":1" || (unique_id.len() == 14 && unique_id.ends_with("10"));

    // Consume trailing `\r\n` or `\n`
    let mut next_idx = after_start + line_end + 1;
    if after[line_end] == b'\r' && next_idx < buf.len() && buf[next_idx] == b'\n' {
        next_idx += 1;
    }

    Some((
        TrzszTrigger {
            mode,
            version: version.to_string(),
            unique_id,
            remote_is_windows,
        },
        next_idx,
    ))
}

fn is_semver_like(s: &str) -> bool {
    let mut count = 0usize;
    for part in s.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count == 3
}

/// Encode bytes with RFC 1950 zlib + standard Base64 (exact match with `trzsz` `encodeBuffer`).
pub fn encode_buffer(data: &[u8]) -> FlipResult<String> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).map_err(|e| {
        FlipError::Io(std::io::Error::other(format!(
            "trzsz zlib encode failed: {e}"
        )))
    })?;
    let compressed = enc.finish().map_err(|e| {
        FlipError::Io(std::io::Error::other(format!(
            "trzsz zlib finish failed: {e}"
        )))
    })?;
    Ok(BASE64.encode(&compressed))
}

/// Decode Base64 + RFC 1950 zlib (exact match with `trzsz` `decodeBuffer`).
pub fn decode_buffer(encoded: &str) -> FlipResult<Vec<u8>> {
    let raw = BASE64
        .decode(encoded.trim().as_bytes())
        .map_err(|e| FlipError::InvalidArgument(format!("trzsz base64 decode failed: {e}")))?;
    let mut dec = ZlibDecoder::new(raw.as_slice());
    let mut out = Vec::new();
    let mut limited = (&mut dec).take((MAX_DATA_CHUNK_SIZE + 64 * 1024) as u64);
    limited
        .read_to_end(&mut out)
        .map_err(|e| FlipError::InvalidArgument(format!("trzsz zlib decode failed: {e}")))?;
    Ok(out)
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RemoteTransferConfig {
    #[serde(default)]
    #[allow(dead_code)]
    quiet: bool,
    #[serde(default)]
    binary: bool,
    #[serde(default)]
    directory: bool,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    bufsize: Option<usize>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    escape_chars: Vec<Vec<String>>,
    #[serde(default)]
    tmux_output_junk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DirectoryFileMetadata {
    path_id: usize,
    path_name: Vec<String>,
    is_dir: bool,
}

#[derive(Debug, Clone)]
pub struct UploadFileItem {
    pub path_id: usize,
    pub rel_path: Vec<String>,
    pub abs_path: PathBuf,
    pub is_dir: bool,
    pub size: u64,
}

fn parse_escape_byte(spec: &str) -> Option<u8> {
    if let Some(hex) = spec.strip_prefix("\\x").or_else(|| spec.strip_prefix("0x"))
        && let Ok(v) = u8::from_str_radix(hex, 16)
    {
        return Some(v);
    }
    match spec {
        "\\n" => return Some(b'\n'),
        "\\r" => return Some(b'\r'),
        "\\t" => return Some(b'\t'),
        "\\\\" => return Some(b'\\'),
        _ => {}
    }
    let mut chars = spec.chars();
    let ch = chars.next()?;
    if chars.next().is_none() && (ch as u32) <= 0xFF {
        return Some(ch as u8);
    }
    None
}

fn parse_escape_codes(escape_chars: &[Vec<String>]) -> Vec<[u8; 3]> {
    let mut out = Vec::new();
    for pair in escape_chars {
        if pair.len() != 2 {
            continue;
        }
        let Some(orig) = parse_escape_byte(&pair[0]) else {
            continue;
        };
        let esc_chars: Vec<char> = pair[1].chars().collect();
        if esc_chars.len() == 2 && (esc_chars[0] as u32) <= 0xFF && (esc_chars[1] as u32) <= 0xFF {
            out.push([orig, esc_chars[0] as u8, esc_chars[1] as u8]);
        }
    }
    out
}

pub fn escape_binary_data(data: &[u8], codes: &[[u8; 3]]) -> Vec<u8> {
    if codes.is_empty() {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(data.len() + data.len() / 16);
    for &b in data {
        if let Some(entry) = codes.iter().find(|c| c[0] == b) {
            out.push(entry[1]);
            out.push(entry[2]);
        } else {
            out.push(b);
        }
    }
    out
}

pub fn unescape_binary_data(data: &[u8], codes: &[[u8; 3]]) -> Vec<u8> {
    if codes.is_empty() {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if i + 1 < data.len()
            && let Some(entry) = codes
                .iter()
                .find(|c| c[1] == data[i] && c[2] == data[i + 1])
        {
            out.push(entry[0]);
            i += 2;
            continue;
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

/// Strictly validate untrusted file/directory components from a remote server.
pub fn validate_path_component(component: &str) -> FlipResult<()> {
    if component.is_empty() || component == "." || component == ".." {
        return Err(FlipError::InvalidArgument(format!(
            "unsafe trzsz path component: '{component}'"
        )));
    }
    if component.contains('/') || component.contains('\\') || component.contains('\0') {
        return Err(FlipError::InvalidArgument(format!(
            "illegal separator or NUL in trzsz path component: '{component}'"
        )));
    }
    if component.chars().any(|c| c.is_control()) {
        return Err(FlipError::InvalidArgument(
            "control character rejected in trzsz path component".into(),
        ));
    }
    Ok(())
}

/// Collect local files (and optionally recursive directories) selected by the user for upload.
pub fn collect_upload_entries(
    paths: &[PathBuf],
    allow_directory: bool,
) -> FlipResult<Vec<UploadFileItem>> {
    let mut items = Vec::new();
    for (path_id, root) in paths.iter().enumerate() {
        let meta = fs::symlink_metadata(root).map_err(|e| {
            FlipError::NotFound(format!("cannot access upload path {}: {e}", root.display()))
        })?;
        if meta.file_type().is_symlink() {
            // Resolve symlink target only for explicit top-level user pick
            let target_meta = fs::metadata(root).map_err(|e| {
                FlipError::NotFound(format!(
                    "cannot read symlink target {}: {e}",
                    root.display()
                ))
            })?;
            if target_meta.is_dir() && !allow_directory {
                return Err(FlipError::InvalidArgument(format!(
                    "directory upload requires `trz -d`: {}",
                    root.display()
                )));
            }
            if target_meta.is_dir() {
                let name = root
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| FlipError::InvalidArgument("invalid directory name".into()))?
                    .to_string();
                collect_dir_recursive(path_id, root, vec![name], &mut items, 0)?;
            } else {
                let name = root
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| FlipError::InvalidArgument("invalid file name".into()))?
                    .to_string();
                items.push(UploadFileItem {
                    path_id,
                    rel_path: vec![name],
                    abs_path: root.clone(),
                    is_dir: false,
                    size: target_meta.len(),
                });
            }
            continue;
        }

        let name = root
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| FlipError::InvalidArgument("invalid file name".into()))?
            .to_string();

        if meta.is_dir() {
            if !allow_directory {
                return Err(FlipError::InvalidArgument(format!(
                    "directory upload requires `trz -d`: {}",
                    root.display()
                )));
            }
            collect_dir_recursive(path_id, root, vec![name], &mut items, 0)?;
        } else if meta.is_file() {
            items.push(UploadFileItem {
                path_id,
                rel_path: vec![name],
                abs_path: root.clone(),
                is_dir: false,
                size: meta.len(),
            });
        }
    }
    Ok(items)
}

fn collect_dir_recursive(
    path_id: usize,
    dir: &Path,
    rel_path: Vec<String>,
    out: &mut Vec<UploadFileItem>,
    depth: usize,
) -> FlipResult<()> {
    if depth > 64 {
        return Err(FlipError::InvalidArgument(
            "directory nesting exceeds maximum depth (64)".into(),
        ));
    }
    out.push(UploadFileItem {
        path_id,
        rel_path: rel_path.clone(),
        abs_path: dir.to_path_buf(),
        is_dir: true,
        size: 0,
    });
    let mut entries: Vec<fs::DirEntry> = fs::read_dir(dir)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        // Never follow symlinks inside directories (prevents escape / infinite recursion)
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        let mut child_rel = rel_path.clone();
        child_rel.push(name);
        if meta.is_dir() {
            collect_dir_recursive(path_id, &p, child_rel, out, depth + 1)?;
        } else if meta.is_file() {
            out.push(UploadFileItem {
                path_id,
                rel_path: child_rel,
                abs_path: p,
                is_dir: false,
                size: meta.len(),
            });
        }
    }
    Ok(())
}

fn path_entry_exists(path: &Path) -> FlipResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(FlipError::Io(e)),
    }
}

/// Remote overwrite requests never authorize replacing local entries, even dangling symlinks.
fn resolve_unique_name(base_dir: &Path, name: &str) -> FlipResult<String> {
    validate_path_component(name)?;
    if !path_entry_exists(&base_dir.join(name))? {
        return Ok(name.to_string());
    }
    for idx in 1..10_000 {
        let candidate = format!("{name}.{idx}");
        if !path_entry_exists(&base_dir.join(&candidate))? {
            return Ok(candidate);
        }
    }
    Err(FlipError::Storage(format!(
        "could not allocate unique filename for '{name}'"
    )))
}

fn symlink_write_denied(path: &Path) -> FlipError {
    FlipError::PolicyDenied {
        code: "TRZSZ_SYMLINK_WRITE_DENIED".into(),
        stage: "trzsz".into(),
        message: format!(
            "Refusing to write download through local symlink: {}",
            path.display()
        ),
    }
}

/// Walk each relative component under `base_dir` with `fs::symlink_metadata`,
/// rejecting any symlink component and creating missing parent directories one-by-one.
fn prepare_safe_download_path(
    base_dir: &Path,
    rel_components: &[String],
    is_dir: bool,
) -> FlipResult<PathBuf> {
    if rel_components.is_empty() {
        return Err(FlipError::InvalidArgument(
            "empty trzsz download path".into(),
        ));
    }

    let dir_count = if is_dir {
        rel_components.len()
    } else {
        rel_components.len() - 1
    };

    let mut current = base_dir.to_path_buf();
    for comp in &rel_components[..dir_count] {
        validate_path_component(comp)?;
        current.push(comp);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(symlink_write_denied(&current));
                }
                if !meta.is_dir() {
                    return Err(FlipError::Storage(format!(
                        "cannot create directory over non-directory path: {}",
                        current.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)?;
            }
            Err(e) => return Err(FlipError::Io(e)),
        }
    }

    if !is_dir {
        let leaf = &rel_components[rel_components.len() - 1];
        validate_path_component(leaf)?;
        current.push(leaf);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(symlink_write_denied(&current));
                }
                return Err(FlipError::Storage(format!(
                    "refusing to overwrite existing download target: {}",
                    current.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(FlipError::Io(e)),
        }
    }

    Ok(current)
}

/// Atomically create a brand-new regular file without following symlinks.
fn open_new_download_file(path: &Path) -> FlipResult<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return symlink_write_denied(path);
        }
        FlipError::Io(e)
    })
}

struct LineBuffer {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    buf: VecDeque<u8>,
    cancel: Arc<AtomicBool>,
}

impl LineBuffer {
    fn new(rx: mpsc::UnboundedReceiver<Vec<u8>>, cancel: Arc<AtomicBool>) -> Self {
        Self {
            rx,
            buf: VecDeque::new(),
            cancel,
        }
    }

    async fn read_more(&mut self, timeout: Duration) -> FlipResult<()> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(FlipError::Cancelled("trzsz transfer cancelled".into()));
        }
        let chunk = tokio::time::timeout(timeout, self.rx.recv())
            .await
            .map_err(|_| FlipError::Cancelled("trzsz receive timed out".into()))?
            .ok_or_else(|| FlipError::Cancelled("trzsz channel closed".into()))?;
        self.buf.extend(chunk);
        Ok(())
    }

    async fn read_line(&mut self, timeout: Duration) -> FlipResult<String> {
        let mut line = Vec::new();
        loop {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(FlipError::Cancelled("trzsz transfer cancelled".into()));
            }
            if let Some(b) = self.buf.pop_front() {
                if b == b'\n' {
                    return Ok(String::from_utf8_lossy(&line).to_string());
                }
                if line.len() >= MAX_LINE_BYTES {
                    return Err(FlipError::InvalidArgument(
                        "trzsz protocol line exceeds 16 MiB limit".into(),
                    ));
                }
                line.push(b);
            } else {
                self.read_more(timeout).await?;
            }
        }
    }

    async fn read_exact(&mut self, len: usize, timeout: Duration) -> FlipResult<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(FlipError::Cancelled("trzsz transfer cancelled".into()));
            }
            if let Some(b) = self.buf.pop_front() {
                out.push(b);
            } else {
                self.read_more(timeout).await?;
            }
        }
        Ok(out)
    }
}

/// Strip ANSI CSI/OSC escape junk that tmux may interleave into protocol lines.
fn strip_ansi_sequences(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            i += 1;
            if i < bytes.len() && bytes[i] == b'[' {
                i += 1;
                while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            } else if i < bytes.len() && bytes[i] == b']' {
                i += 1;
                while i < bytes.len() && bytes[i] != 0x07 {
                    if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == 0x07 {
                    i += 1;
                }
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub struct TrzszClient<W, P>
where
    W: FnMut(Vec<u8>) -> FlipResult<()>,
    P: FnMut(TrzszProgressEvent),
{
    session_id: String,
    request_id: String,
    mode: TrzszMode,
    buf: LineBuffer,
    writer: W,
    progress: P,
    protocol_newline: String,
    tmux_output_junk: bool,
    timeout: Duration,
    last_progress_emit: Option<Instant>,
}

impl<W, P> TrzszClient<W, P>
where
    W: FnMut(Vec<u8>) -> FlipResult<()>,
    P: FnMut(TrzszProgressEvent),
{
    pub fn new(
        session_id: String,
        request_id: String,
        mode: TrzszMode,
        rx: mpsc::UnboundedReceiver<Vec<u8>>,
        cancel: Arc<AtomicBool>,
        remote_is_windows: bool,
        writer: W,
        progress: P,
    ) -> Self {
        Self {
            session_id,
            request_id,
            mode,
            buf: LineBuffer::new(rx, cancel),
            writer,
            progress,
            protocol_newline: if remote_is_windows {
                "!\n".to_string()
            } else {
                "\n".to_string()
            },
            tmux_output_junk: false,
            timeout: Duration::from_secs(DEFAULT_PROTOCOL_TIMEOUT_SECS),
            last_progress_emit: None,
        }
    }

    fn emit_progress(
        &mut self,
        state: &str,
        file_index: usize,
        total_files: usize,
        file_name: &str,
        bytes_done: u64,
        bytes_total: u64,
        message: Option<String>,
    ) {
        // Throttle mid-file transferring ticks to <= ~16 Hz while always emitting start/end/state changes.
        if state == "transferring"
            && bytes_done > 0
            && bytes_done < bytes_total
            && let Some(prev) = self.last_progress_emit
            && prev.elapsed() < Duration::from_millis(60)
        {
            return;
        }
        self.last_progress_emit = Some(Instant::now());
        (self.progress)(TrzszProgressEvent {
            session_id: self.session_id.clone(),
            request_id: self.request_id.clone(),
            mode: self.mode,
            state: state.to_string(),
            file_index,
            total_files,
            file_name: file_name.to_string(),
            bytes_done,
            bytes_total,
            message,
        });
    }

    fn send_line(&mut self, typ: &str, val: &str) -> FlipResult<()> {
        let frame = format!("#{typ}:{val}{}", self.protocol_newline);
        (self.writer)(frame.into_bytes())
    }

    fn send_integer(&mut self, typ: &str, val: u64) -> FlipResult<()> {
        self.send_line(typ, &val.to_string())
    }

    fn send_string(&mut self, typ: &str, s: &str) -> FlipResult<()> {
        let enc = encode_buffer(s.as_bytes())?;
        self.send_line(typ, &enc)
    }

    fn send_binary(&mut self, typ: &str, data: &[u8]) -> FlipResult<()> {
        let enc = encode_buffer(data)?;
        self.send_line(typ, &enc)
    }

    async fn recv_line(&mut self, expect_type: &str, may_have_junk: bool) -> FlipResult<String> {
        // Real SSH PTYs and tmux panes may emit blank lines or pure ANSI control lines before `#TYPE:`.
        // Skip up to 64 junk/empty lines until a `#`-framed protocol line arrives.
        let marker = format!("#{expect_type}:");
        for _ in 0..64 {
            let mut line = self.buf.read_line(self.timeout).await?;
            if self.tmux_output_junk || may_have_junk {
                while line.ends_with('\r') {
                    line.pop();
                    let next = self.buf.read_line(self.timeout).await?;
                    line.push_str(&next);
                }
            }
            let cleaned = strip_ansi_sequences(line.trim_end_matches('\r'));
            let trimmed = cleaned.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(idx) = cleaned.rfind(&marker) {
                return Ok(cleaned[idx..].trim_end_matches('\r').to_string());
            }
            if let Some(idx) = cleaned.rfind('#') {
                return Ok(cleaned[idx..].trim_end_matches('\r').to_string());
            }
            // If we didn't see `#` at all and junk/echo is possible, skip stray control/blank output
            continue;
        }
        Err(FlipError::InvalidArgument(format!(
            "exceeded stray output lines waiting for trzsz frame '#{expect_type}:'"
        )))
    }

    async fn recv_check(&mut self, expect_type: &str, may_have_junk: bool) -> FlipResult<String> {
        let line = self.recv_line(expect_type, may_have_junk).await?;
        let Some(colon) = line.find(':') else {
            return Err(FlipError::InvalidArgument(format!(
                "malformed trzsz frame (missing colon): {line}"
            )));
        };
        if !line.starts_with('#') || colon < 2 {
            return Err(FlipError::InvalidArgument(format!(
                "malformed trzsz frame header: {line}"
            )));
        }
        let typ = &line[1..colon];
        let payload = &line[colon + 1..];
        if typ != expect_type {
            if matches!(typ, "FAIL" | "fail" | "EXIT") {
                let decoded = decode_buffer(payload)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_else(|| payload.to_string());
                return Err(FlipError::Storage(format!("remote trzsz {typ}: {decoded}")));
            }
            return Err(FlipError::InvalidArgument(format!(
                "unexpected trzsz frame '{typ}' (expected '{expect_type}')"
            )));
        }
        Ok(payload.to_string())
    }

    async fn recv_integer(&mut self, expect_type: &str, may_have_junk: bool) -> FlipResult<u64> {
        let raw = self.recv_check(expect_type, may_have_junk).await?;
        raw.trim()
            .parse::<u64>()
            .map_err(|_| FlipError::InvalidArgument(format!("invalid trzsz integer: {raw}")))
    }

    async fn check_integer(&mut self, expected: u64) -> FlipResult<()> {
        let got = self.recv_integer("SUCC", false).await?;
        if got != expected {
            return Err(FlipError::Storage(format!(
                "trzsz integer mismatch: got {got}, expected {expected}"
            )));
        }
        Ok(())
    }

    async fn recv_string(&mut self, expect_type: &str, may_have_junk: bool) -> FlipResult<String> {
        let b64 = self.recv_check(expect_type, may_have_junk).await?;
        let bytes = decode_buffer(&b64)?;
        String::from_utf8(bytes)
            .map_err(|e| FlipError::InvalidArgument(format!("trzsz UTF-8 decode error: {e}")))
    }

    async fn recv_binary(&mut self, expect_type: &str, may_have_junk: bool) -> FlipResult<Vec<u8>> {
        let b64 = self.recv_check(expect_type, may_have_junk).await?;
        decode_buffer(&b64)
    }

    async fn send_action(&mut self, confirm: bool, remote_is_windows: bool) -> FlipResult<()> {
        let mut obj = serde_json::json!({
            "lang": "rs",
            "confirm": confirm,
            "version": FLIP_TRZSZ_VERSION,
            "support_dir": true,
        });
        if remote_is_windows {
            obj["binary"] = serde_json::Value::Bool(false);
            obj["newline"] = serde_json::Value::String("!\n".into());
        }
        self.send_string("ACT", &obj.to_string())
    }

    async fn recv_config(&mut self) -> FlipResult<RemoteTransferConfig> {
        let raw = self.recv_string("CFG", true).await?;
        let cfg: RemoteTransferConfig = serde_json::from_str(&raw)
            .map_err(|e| FlipError::InvalidArgument(format!("invalid trzsz CFG JSON: {e}")))?;
        self.tmux_output_junk = cfg.tmux_output_junk;
        if let Some(t) = cfg.timeout
            && t > 0
        {
            self.timeout = Duration::from_secs(t);
        }
        Ok(cfg)
    }

    fn send_data_chunk(
        &mut self,
        chunk: &[u8],
        binary: bool,
        escape_codes: &[[u8; 3]],
    ) -> FlipResult<()> {
        if !binary {
            return self.send_binary("DATA", chunk);
        }
        let escaped = escape_binary_data(chunk, escape_codes);
        let header = format!("#DATA:{}\n", escaped.len());
        (self.writer)(header.into_bytes())?;
        (self.writer)(escaped)
    }

    async fn recv_data_chunk(
        &mut self,
        binary: bool,
        escape_codes: &[[u8; 3]],
    ) -> FlipResult<Vec<u8>> {
        if !binary {
            return self.recv_binary("DATA", false).await;
        }
        let len = self.recv_integer("DATA", false).await? as usize;
        if len > MAX_DATA_CHUNK_SIZE * 2 {
            return Err(FlipError::InvalidArgument(format!(
                "trzsz binary chunk size exceeds cap: {len}"
            )));
        }
        let raw = self.buf.read_exact(len, self.timeout).await?;
        Ok(unescape_binary_data(&raw, escape_codes))
    }

    pub async fn send_cancel(&mut self, remote_is_windows: bool) -> FlipResult<()> {
        let _ = self.send_action(false, remote_is_windows).await;
        self.drain_trailing_junk(Duration::from_millis(120)).await;
        self.emit_progress(
            "cancelled",
            0,
            0,
            "",
            0,
            0,
            Some("Transfer cancelled".into()),
        );
        Ok(())
    }

    /// Quietly drain any stray remote protocol frames after abort/error so they don't flash on screen.
    pub async fn drain_trailing_junk(&mut self, quiet_window: Duration) {
        let deadline = Instant::now() + Duration::from_millis(600);
        while Instant::now() < deadline {
            let wait = quiet_window.min(deadline.saturating_duration_since(Instant::now()));
            match tokio::time::timeout(wait, self.buf.rx.recv()).await {
                Ok(Some(_)) => continue,
                _ => break,
            }
        }
    }

    /// Execute an upload (`trz` / `trz -d`) for the user-selected local files/directories.
    pub async fn run_upload(
        &mut self,
        selected_paths: &[PathBuf],
        remote_is_windows: bool,
    ) -> FlipResult<Vec<String>> {
        if selected_paths.is_empty() {
            self.send_cancel(remote_is_windows).await?;
            return Ok(Vec::new());
        }

        let allow_dir = self.mode == TrzszMode::UploadDir;
        let items = collect_upload_entries(selected_paths, allow_dir)?;
        if items.is_empty() {
            self.send_cancel(remote_is_windows).await?;
            return Ok(Vec::new());
        }

        self.send_action(true, remote_is_windows).await?;
        let cfg = self.recv_config().await?;
        let escape_codes = parse_escape_codes(&cfg.escape_chars);
        let max_buf = cfg
            .bufsize
            .unwrap_or(MAX_DATA_CHUNK_SIZE)
            .clamp(1024, MAX_DATA_CHUNK_SIZE);

        // Enforce duplicate-name check when overwrite=true
        if cfg.overwrite {
            let mut seen = HashSet::new();
            for it in &items {
                let key = it.rel_path.join("/");
                if !seen.insert(key.clone()) {
                    let msg = format!("Duplicate upload file name: {key}");
                    let _ = self.send_string("fail", &msg);
                    return Err(FlipError::InvalidArgument(msg));
                }
            }
        }

        let total = items.len();
        self.send_integer("NUM", total as u64)?;
        self.check_integer(total as u64).await?;

        let mut uploaded_names = Vec::new();
        for (idx, item) in items.iter().enumerate() {
            let display_name = item.rel_path.last().cloned().unwrap_or_default();
            if cfg.directory {
                let meta = DirectoryFileMetadata {
                    path_id: item.path_id,
                    path_name: item.rel_path.clone(),
                    is_dir: item.is_dir,
                };
                self.send_string("NAME", &serde_json::to_string(&meta).unwrap_or_default())?;
            } else {
                self.send_string("NAME", &display_name)?;
            }
            let remote_name = self.recv_string("SUCC", false).await?;
            if !uploaded_names.contains(&remote_name) {
                uploaded_names.push(remote_name);
            }

            if item.is_dir {
                self.emit_progress("transferring", idx + 1, total, &display_name, 0, 0, None);
                continue;
            }

            self.send_integer("SIZE", item.size)?;
            self.check_integer(item.size).await?;

            let mut file = File::open(&item.abs_path)?;
            let mut sent: u64 = 0;
            let mut chunk_size: usize = 1024;
            let mut hasher = md5::Context::new();
            self.emit_progress(
                "transferring",
                idx + 1,
                total,
                &display_name,
                0,
                item.size,
                None,
            );

            while sent < item.size {
                let started = Instant::now();
                let want = ((item.size - sent) as usize).min(chunk_size);
                let mut buf = vec![0u8; want];
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                buf.truncate(n);
                self.send_data_chunk(&buf, cfg.binary, &escape_codes)?;
                hasher.consume(&buf);
                self.check_integer(n as u64).await?;
                sent += n as u64;

                self.emit_progress(
                    "transferring",
                    idx + 1,
                    total,
                    &display_name,
                    sent,
                    item.size,
                    None,
                );

                let elapsed_ms = started.elapsed().as_millis();
                if n == chunk_size && elapsed_ms < 500 && chunk_size < max_buf {
                    chunk_size = (chunk_size * 2).min(max_buf);
                } else if elapsed_ms >= 2000 && chunk_size > 1024 {
                    chunk_size = 1024;
                }
            }

            let digest: [u8; 16] = hasher.finalize().into();
            self.send_binary("MD5", &digest)?;
            let remote_md5 = self.recv_binary("SUCC", false).await?;
            if remote_md5.as_slice() != digest.as_slice() {
                let msg = format!("MD5 mismatch uploading '{display_name}'");
                let _ = self.send_string("fail", &msg);
                return Err(FlipError::Storage(msg));
            }
        }

        let summary = format!("Received {}", uploaded_names.join(", "));
        self.send_string("EXIT", &summary)?;
        self.emit_progress("done", total, total, "", 0, 0, Some(summary));
        Ok(uploaded_names)
    }

    /// Execute a download (`tsz`) into the user-selected local directory.
    pub async fn run_download(
        &mut self,
        save_dir: &Path,
        remote_is_windows: bool,
    ) -> FlipResult<Vec<String>> {
        if !save_dir.is_dir() {
            self.send_cancel(remote_is_windows).await?;
            return Err(FlipError::NotFound(format!(
                "download directory does not exist: {}",
                save_dir.display()
            )));
        }
        // Canonicalize `save_dir` once so symlinked parent directories (e.g. macOS `/tmp` -> `/private/tmp`)
        // work normally while every relative child component under `canonical_save_dir` is checked for symlinks.
        let canonical_save_dir = match fs::canonicalize(save_dir) {
            Ok(p) => p,
            Err(e) => {
                self.send_cancel(remote_is_windows).await?;
                return Err(FlipError::NotFound(format!(
                    "cannot resolve download directory {}: {e}",
                    save_dir.display()
                )));
            }
        };

        self.send_action(true, remote_is_windows).await?;
        let cfg = self.recv_config().await?;
        let escape_codes = parse_escape_codes(&cfg.escape_chars);

        let total = self.recv_integer("NUM", false).await? as usize;
        self.send_integer("SUCC", total as u64)?;

        let mut saved_names = Vec::new();
        let mut dir_root_map: HashMap<usize, String> = HashMap::new();

        for idx in 0..total {
            let raw_name = self.recv_string("NAME", false).await?;
            let (rel_components, display_name, ack_name, is_dir) = if cfg.directory {
                let meta: DirectoryFileMetadata = serde_json::from_str(&raw_name).map_err(|e| {
                    FlipError::InvalidArgument(format!("invalid trzsz directory metadata: {e}"))
                })?;
                if meta.path_name.is_empty() {
                    return Err(FlipError::InvalidArgument(
                        "empty trzsz directory path_name".into(),
                    ));
                }
                for seg in &meta.path_name {
                    validate_path_component(seg)?;
                }
                let root_local = if let Some(existing) = dir_root_map.get(&meta.path_id) {
                    existing.clone()
                } else {
                    let unique = resolve_unique_name(&canonical_save_dir, &meta.path_name[0])?;
                    dir_root_map.insert(meta.path_id, unique.clone());
                    unique
                };
                let mut rel = Vec::with_capacity(meta.path_name.len());
                rel.push(root_local.clone());
                rel.extend(meta.path_name.iter().skip(1).cloned());
                let disp = meta.path_name.last().cloned().unwrap_or_default();
                (rel, disp, root_local, meta.is_dir)
            } else {
                let local_name = resolve_unique_name(&canonical_save_dir, &raw_name)?;
                (vec![local_name.clone()], raw_name, local_name, false)
            };

            let local_path =
                prepare_safe_download_path(&canonical_save_dir, &rel_components, is_dir)?;

            if is_dir {
                self.send_string("SUCC", &ack_name)?;
                if !saved_names.contains(&ack_name) {
                    saved_names.push(ack_name);
                }
                self.emit_progress("transferring", idx + 1, total, &display_name, 0, 0, None);
                continue;
            }

            let mut file = open_new_download_file(&local_path)?;
            self.send_string("SUCC", &ack_name)?;
            if !saved_names.contains(&ack_name) {
                saved_names.push(ack_name);
            }

            let size = self.recv_integer("SIZE", false).await?;
            self.send_integer("SUCC", size)?;

            let mut received: u64 = 0;
            let mut hasher = md5::Context::new();
            self.emit_progress("transferring", idx + 1, total, &display_name, 0, size, None);

            while received < size {
                let chunk = self.recv_data_chunk(cfg.binary, &escape_codes).await?;
                file.write_all(&chunk)?;
                hasher.consume(&chunk);
                received += chunk.len() as u64;
                self.send_integer("SUCC", chunk.len() as u64)?;
                self.emit_progress(
                    "transferring",
                    idx + 1,
                    total,
                    &display_name,
                    received,
                    size,
                    None,
                );
            }
            file.flush()?;
            drop(file);

            let digest: [u8; 16] = hasher.finalize().into();
            let expected_md5 = self.recv_binary("MD5", false).await?;
            if expected_md5.as_slice() != digest.as_slice() {
                if fs::symlink_metadata(&local_path).is_ok_and(|m| m.is_file()) {
                    let _ = fs::remove_file(&local_path);
                }
                let msg = format!("MD5 verification failed for '{display_name}'");
                let _ = self.send_string("fail", &msg);
                return Err(FlipError::Storage(msg));
            }
            self.send_binary("SUCC", &digest)?;
        }

        let summary = format!("Saved {} to {}", saved_names.join(", "), save_dir.display());
        self.send_string("EXIT", &summary)?;
        self.emit_progress("done", total, total, "", 0, 0, Some(summary));
        Ok(saved_names)
    }

    pub async fn send_client_error(&mut self, err: &str) {
        let _ = self.send_string("fail", err);
        self.drain_trailing_junk(Duration::from_millis(120)).await;
        self.emit_progress("error", 0, 0, "", 0, 0, Some(err.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::new_uuid_v7;

    #[test]
    fn detector_handles_split_chunks_modes_windows_flag_and_unique_id_dedup() {
        let mut det = TrzszDetector::new();
        assert!(det.feed(b"regular shell output\r\n::TRZSZ:TRAN").is_none());
        let (t, trailing) = det
            .feed(b"SFER:S:1.1.8:1700000000123\n#EXTRA")
            .expect("should detect split trigger");
        assert_eq!(t.mode, TrzszMode::Download);
        assert_eq!(t.version, "1.1.8");
        assert_eq!(t.unique_id, ":1700000000123");
        assert!(!t.remote_is_windows);
        assert_eq!(trailing, b"#EXTRA");

        // Same unique_id replayed in scrollback must be ignored
        assert!(
            det.feed(b"::TRZSZ:TRANSFER:S:1.1.8:1700000000123\n")
                .is_none()
        );

        // Windows marker (`:1` or 14-char ending in `10`)
        let (w, _) = det
            .feed(b"::TRZSZ:TRANSFER:D:1.1.8:1700000000110\n")
            .expect("should detect upload_dir trigger");
        assert_eq!(w.mode, TrzszMode::UploadDir);
        assert!(w.remote_is_windows);
    }

    #[test]
    fn path_validation_blocks_traversal_and_separators() {
        assert!(validate_path_component("report.txt").is_ok());
        assert!(validate_path_component("..").is_err());
        assert!(validate_path_component(".").is_err());
        assert!(validate_path_component("../etc/passwd").is_err());
        assert!(validate_path_component("sub/file").is_err());
        assert!(validate_path_component("a\\b").is_err());
        assert!(validate_path_component("bad\0name").is_err());
    }

    #[test]
    fn escape_binary_roundtrip_preserves_all_bytes() {
        let codes = parse_escape_codes(&[
            vec!["\u{ee}".into(), "\u{ee}\u{ee}".into()],
            vec!["\u{03}".into(), "\u{ee}A".into()],
            vec!["\n".into(), "\u{ee}B".into()],
        ]);
        let original: Vec<u8> = (0u8..=255u8).collect();
        let escaped = escape_binary_data(&original, &codes);
        assert!(!escaped.contains(&0x03));
        assert!(!escaped.contains(&b'\n'));
        assert_eq!(unescape_binary_data(&escaped, &codes), original);
    }

    #[tokio::test]
    async fn full_upload_and_download_roundtrip_base64_and_binary_modes() {
        let root = std::env::temp_dir().join(format!("flip-trzsz-test-{}", new_uuid_v7()));
        let src_dir = root.join("src");
        let dst_dir = root.join("dst");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();

        let src_file = src_dir.join("payload.bin");
        let payload: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
        fs::write(&src_file, &payload).unwrap();

        // 1. Upload roundtrip against mock remote `trz` server (base64 mode)
        let (s2c_tx, s2c_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (c2s_tx, c2s_rx) = mpsc::unbounded_channel::<Vec<u8>>();

        let server = tokio::spawn(async move {
            let mut srv_buf = LineBuffer::new(c2s_rx, Arc::new(AtomicBool::new(false)));
            let act_line = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            assert!(act_line.starts_with("#ACT:"));
            let act: serde_json::Value =
                serde_json::from_slice(&decode_buffer(&act_line[5..]).unwrap()).unwrap();
            assert_eq!(act["confirm"], true);

            // Send stray blank & ANSI control lines before CFG to verify resilient PTY parsing
            s2c_tx.send(b"\r\n\x1b[?25l\r\n".to_vec()).unwrap();
            // Send CFG
            let cfg = serde_json::json!({ "lang": "py", "binary": false, "bufsize": 16384 });
            s2c_tx
                .send(
                    format!(
                        "#CFG:{}\n",
                        encode_buffer(cfg.to_string().as_bytes()).unwrap()
                    )
                    .into_bytes(),
                )
                .unwrap();

            // Receive NUM -> SUCC
            let num_line = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            assert_eq!(num_line, "#NUM:1");
            s2c_tx.send(b"#SUCC:1\n".to_vec()).unwrap();

            // Receive NAME -> SUCC
            let name_line = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            let fname = String::from_utf8(decode_buffer(&name_line[6..]).unwrap()).unwrap();
            assert_eq!(fname, "payload.bin");
            s2c_tx
                .send(format!("#SUCC:{}\n", encode_buffer(fname.as_bytes()).unwrap()).into_bytes())
                .unwrap();

            // Receive SIZE -> SUCC
            let size_line = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            let total_sz: usize = size_line[6..].parse().unwrap();
            s2c_tx
                .send(format!("#SUCC:{total_sz}\n").into_bytes())
                .unwrap();

            // Receive DATA chunks -> SUCC
            let mut got = Vec::new();
            while got.len() < total_sz {
                let dline = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
                let chunk = decode_buffer(&dline[6..]).unwrap();
                let clen = chunk.len();
                got.extend_from_slice(&chunk);
                s2c_tx.send(format!("#SUCC:{clen}\n").into_bytes()).unwrap();
            }

            // Receive MD5 -> SUCC
            let md5_line = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            let got_md5 = decode_buffer(&md5_line[5..]).unwrap();
            let expected_md5: [u8; 16] = md5::compute(&got).into();
            assert_eq!(got_md5.as_slice(), expected_md5.as_slice());
            s2c_tx
                .send(format!("#SUCC:{}\n", encode_buffer(&got_md5).unwrap()).into_bytes())
                .unwrap();

            // Receive EXIT
            let exit_line = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            assert!(exit_line.starts_with("#EXIT:"));
            got
        });

        let mut progress_states = Vec::new();
        let mut client = TrzszClient::new(
            "sess-1".into(),
            "req-1".into(),
            TrzszMode::Upload,
            s2c_rx,
            Arc::new(AtomicBool::new(false)),
            false,
            move |bytes| {
                c2s_tx
                    .send(bytes)
                    .map_err(|e| FlipError::Storage(e.to_string()))
            },
            |ev| progress_states.push(ev.state),
        );
        let uploaded = client.run_upload(&[src_file], false).await.unwrap();
        assert_eq!(uploaded, vec!["payload.bin"]);
        let server_bytes = server.await.unwrap();
        assert_eq!(server_bytes, payload);
        assert!(progress_states.contains(&"done".to_string()));

        // 2. Download roundtrip against mock remote `tsz` server (binary escape mode + non-overwrite)
        fs::write(dst_dir.join("dl.bin"), b"existing").unwrap(); // trigger `.1` auto-rename
        let (s2c_tx2, s2c_rx2) = mpsc::unbounded_channel::<Vec<u8>>();
        let (c2s_tx2, c2s_rx2) = mpsc::unbounded_channel::<Vec<u8>>();
        let dl_payload = payload.clone();

        let server2 = tokio::spawn(async move {
            let mut srv_buf = LineBuffer::new(c2s_rx2, Arc::new(AtomicBool::new(false)));
            let act_line = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            assert!(act_line.starts_with("#ACT:"));

            let esc = vec![vec!["\u{ee}".to_string(), "\u{ee}\u{ee}".to_string()]];
            let codes = parse_escape_codes(&esc);
            let cfg = serde_json::json!({
                "lang": "py",
                "binary": true,
                "overwrite": false,
                "escape_chars": esc,
            });
            s2c_tx2
                .send(
                    format!(
                        "#CFG:{}\n",
                        encode_buffer(cfg.to_string().as_bytes()).unwrap()
                    )
                    .into_bytes(),
                )
                .unwrap();

            s2c_tx2.send(b"#NUM:1\n".to_vec()).unwrap();
            assert_eq!(
                srv_buf.read_line(Duration::from_secs(5)).await.unwrap(),
                "#SUCC:1"
            );

            s2c_tx2
                .send(format!("#NAME:{}\n", encode_buffer(b"dl.bin").unwrap()).into_bytes())
                .unwrap();
            let ack_name_line = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            let ack_name = String::from_utf8(decode_buffer(&ack_name_line[6..]).unwrap()).unwrap();
            assert_eq!(ack_name, "dl.bin.1");

            s2c_tx2
                .send(format!("#SIZE:{}\n", dl_payload.len()).into_bytes())
                .unwrap();
            assert_eq!(
                srv_buf.read_line(Duration::from_secs(5)).await.unwrap(),
                format!("#SUCC:{}", dl_payload.len())
            );

            for chunk in dl_payload.chunks(10000) {
                let escaped = escape_binary_data(chunk, &codes);
                s2c_tx2
                    .send(format!("#DATA:{}\n", escaped.len()).into_bytes())
                    .unwrap();
                s2c_tx2.send(escaped).unwrap();
                assert_eq!(
                    srv_buf.read_line(Duration::from_secs(5)).await.unwrap(),
                    format!("#SUCC:{}", chunk.len())
                );
            }

            let digest: [u8; 16] = md5::compute(&dl_payload).into();
            s2c_tx2
                .send(format!("#MD5:{}\n", encode_buffer(&digest).unwrap()).into_bytes())
                .unwrap();
            let md5_ack = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            assert_eq!(
                decode_buffer(&md5_ack[6..]).unwrap().as_slice(),
                digest.as_slice()
            );

            let exit_line = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            assert!(exit_line.starts_with("#EXIT:"));
        });

        let mut client2 = TrzszClient::new(
            "sess-2".into(),
            "req-2".into(),
            TrzszMode::Download,
            s2c_rx2,
            Arc::new(AtomicBool::new(false)),
            false,
            move |bytes| {
                c2s_tx2
                    .send(bytes)
                    .map_err(|e| FlipError::Storage(e.to_string()))
            },
            |_| {},
        );
        let saved = client2.run_download(&dst_dir, false).await.unwrap();
        assert_eq!(saved, vec!["dl.bin.1"]);
        server2.await.unwrap();
        assert_eq!(fs::read(dst_dir.join("dl.bin.1")).unwrap(), payload);
        assert_eq!(fs::read(dst_dir.join("dl.bin")).unwrap(), b"existing");

        let _ = fs::remove_dir_all(&root);
    }

    async fn run_mock_download(
        save_dir: &Path,
        overwrite: bool,
        file_name: &str,
        payload: &[u8],
    ) -> FlipResult<Vec<String>> {
        let (s2c_tx, s2c_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (c2s_tx, c2s_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let file_name_owned = file_name.to_string();
        let payload_owned = payload.to_vec();

        let server = tokio::spawn(async move {
            let mut srv_buf = LineBuffer::new(c2s_rx, Arc::new(AtomicBool::new(false)));
            let act_line = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            assert!(act_line.starts_with("#ACT:"));

            let cfg = serde_json::json!({
                "lang": "py",
                "binary": false,
                "directory": false,
                "overwrite": overwrite,
            });
            s2c_tx
                .send(
                    format!(
                        "#CFG:{}\n",
                        encode_buffer(cfg.to_string().as_bytes()).unwrap()
                    )
                    .into_bytes(),
                )
                .unwrap();

            s2c_tx.send(b"#NUM:1\n".to_vec()).unwrap();
            assert_eq!(
                srv_buf.read_line(Duration::from_secs(5)).await.unwrap(),
                "#SUCC:1"
            );

            s2c_tx
                .send(
                    format!(
                        "#NAME:{}\n",
                        encode_buffer(file_name_owned.as_bytes()).unwrap()
                    )
                    .into_bytes(),
                )
                .unwrap();
            let ack_line = match srv_buf.read_line(Duration::from_secs(5)).await {
                Ok(line) => line,
                Err(_) => return,
            };
            if !ack_line.starts_with("#SUCC:") {
                return;
            }

            s2c_tx
                .send(format!("#SIZE:{}\n", payload_owned.len()).into_bytes())
                .unwrap();
            if srv_buf.read_line(Duration::from_secs(5)).await.is_err() {
                return;
            }

            if !payload_owned.is_empty() {
                s2c_tx
                    .send(
                        format!("#DATA:{}\n", encode_buffer(&payload_owned).unwrap()).into_bytes(),
                    )
                    .unwrap();
                if srv_buf.read_line(Duration::from_secs(5)).await.is_err() {
                    return;
                }
            }

            let digest: [u8; 16] = md5::compute(&payload_owned).into();
            s2c_tx
                .send(format!("#MD5:{}\n", encode_buffer(&digest).unwrap()).into_bytes())
                .unwrap();
            let _ = srv_buf.read_line(Duration::from_secs(5)).await;
            let _ = srv_buf.read_line(Duration::from_secs(5)).await;
        });

        let mut client = TrzszClient::new(
            "sess-dl".into(),
            "req-dl".into(),
            TrzszMode::Download,
            s2c_rx,
            Arc::new(AtomicBool::new(false)),
            false,
            move |bytes| {
                c2s_tx
                    .send(bytes)
                    .map_err(|e| FlipError::Storage(e.to_string()))
            },
            |_| {},
        );
        let result = client.run_download(save_dir, false).await;
        drop(client);
        let _ = server.await;
        result
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn download_rejects_symlinks_and_ignores_remote_overwrite() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("flip-trzsz-symlink-{}", new_uuid_v7()));
        let save_dir = root.join("save");
        let outside_dir = root.join("outside");
        fs::create_dir_all(&save_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        // 1. Dangling symlink with overwrite: false must not create target outside save_dir
        symlink(
            outside_dir.join("dangling_target.txt"),
            save_dir.join("dangling_link"),
        )
        .unwrap();
        let saved_dangling = run_mock_download(
            &save_dir,
            false,
            "dangling_link",
            b"FLIP_TRZSZ_DANGLING_MARKER",
        )
        .await
        .unwrap();
        assert!(!outside_dir.join("dangling_target.txt").exists());
        assert_eq!(saved_dangling, vec!["dangling_link.1"]);
        assert_eq!(
            fs::read(save_dir.join("dangling_link.1")).unwrap(),
            b"FLIP_TRZSZ_DANGLING_MARKER"
        );
        assert!(
            fs::symlink_metadata(save_dir.join("dangling_link"))
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // 2. Existing symlink with overwrite: true must not overwrite outside target
        fs::write(
            outside_dir.join("existing_target.txt"),
            "ORIGINAL_SAFE_CONTENT",
        )
        .unwrap();
        symlink(
            outside_dir.join("existing_target.txt"),
            save_dir.join("existing_link"),
        )
        .unwrap();
        let saved_existing_link = run_mock_download(
            &save_dir,
            true,
            "existing_link",
            b"FLIP_TRZSZ_SYMLINK_OVERWRITE_MARKER",
        )
        .await
        .unwrap();
        assert_eq!(
            fs::read_to_string(outside_dir.join("existing_target.txt")).unwrap(),
            "ORIGINAL_SAFE_CONTENT"
        );
        assert_eq!(saved_existing_link, vec!["existing_link.1"]);
        assert_eq!(
            fs::read(save_dir.join("existing_link.1")).unwrap(),
            b"FLIP_TRZSZ_SYMLINK_OVERWRITE_MARKER"
        );

        // 3. Colliding regular file with overwrite: true must preserve original local file
        fs::write(save_dir.join("existing_file.txt"), "ORIGINAL_LOCAL_FILE").unwrap();
        let saved_regular = run_mock_download(
            &save_dir,
            true,
            "existing_file.txt",
            b"FLIP_TRZSZ_OVERWRITE_MARKER",
        )
        .await
        .unwrap();
        assert_eq!(
            fs::read_to_string(save_dir.join("existing_file.txt")).unwrap(),
            "ORIGINAL_LOCAL_FILE"
        );
        assert_eq!(saved_regular, vec!["existing_file.txt.1"]);
        assert_eq!(
            fs::read(save_dir.join("existing_file.txt.1")).unwrap(),
            b"FLIP_TRZSZ_OVERWRITE_MARKER"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn download_directory_mode_blocks_intermediate_symlink_and_nested_overwrite() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("flip-trzsz-dir-symlink-{}", new_uuid_v7()));
        let save_dir = root.join("save");
        let outside_dir = root.join("outside");
        fs::create_dir_all(&save_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        // Case A: intermediate symlink created inside downloaded directory root
        let (s2c_tx, s2c_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (c2s_tx, c2s_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let save_dir_clone = save_dir.clone();
        let outside_dir_clone = outside_dir.clone();

        let server = tokio::spawn(async move {
            let mut srv_buf = LineBuffer::new(c2s_rx, Arc::new(AtomicBool::new(false)));
            let act_line = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            assert!(act_line.starts_with("#ACT:"));

            let cfg = serde_json::json!({
                "lang": "py",
                "binary": false,
                "directory": true,
                "overwrite": true,
            });
            s2c_tx
                .send(
                    format!(
                        "#CFG:{}\n",
                        encode_buffer(cfg.to_string().as_bytes()).unwrap()
                    )
                    .into_bytes(),
                )
                .unwrap();

            s2c_tx.send(b"#NUM:2\n".to_vec()).unwrap();
            assert_eq!(
                srv_buf.read_line(Duration::from_secs(5)).await.unwrap(),
                "#SUCC:2"
            );

            // Entry 1: create root dir `pkg`
            let dir_meta = serde_json::json!({
                "path_id": 0,
                "path_name": ["pkg"],
                "is_dir": true,
            });
            s2c_tx
                .send(
                    format!(
                        "#NAME:{}\n",
                        encode_buffer(dir_meta.to_string().as_bytes()).unwrap()
                    )
                    .into_bytes(),
                )
                .unwrap();
            let ack1 = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            assert!(ack1.starts_with("#SUCC:"));

            // Place an intermediate symlink `pkg/sub -> outside_dir`
            symlink(&outside_dir_clone, save_dir_clone.join("pkg").join("sub")).unwrap();

            // Entry 2: attempt to write `pkg/sub/escape.txt` through the symlink
            let file_meta = serde_json::json!({
                "path_id": 0,
                "path_name": ["pkg", "sub", "escape.txt"],
                "is_dir": false,
            });
            s2c_tx
                .send(
                    format!(
                        "#NAME:{}\n",
                        encode_buffer(file_meta.to_string().as_bytes()).unwrap()
                    )
                    .into_bytes(),
                )
                .unwrap();
            let _ = srv_buf.read_line(Duration::from_secs(5)).await;
        });

        let mut client = TrzszClient::new(
            "sess-dir-sym".into(),
            "req-dir-sym".into(),
            TrzszMode::Download,
            s2c_rx,
            Arc::new(AtomicBool::new(false)),
            false,
            move |bytes| {
                c2s_tx
                    .send(bytes)
                    .map_err(|e| FlipError::Storage(e.to_string()))
            },
            |_| {},
        );
        let err = client.run_download(&save_dir, false).await.unwrap_err();
        drop(client);
        let _ = server.await;
        assert!(
            matches!(
                err,
                FlipError::PolicyDenied { ref code, .. } if code == "TRZSZ_SYMLINK_WRITE_DENIED"
            ),
            "expected TRZSZ_SYMLINK_WRITE_DENIED, got {err:?}"
        );
        assert!(!outside_dir.join("escape.txt").exists());

        // Case B: duplicate nested file path inside root_local must not overwrite earlier file
        let (s2c_tx2, s2c_rx2) = mpsc::unbounded_channel::<Vec<u8>>();
        let (c2s_tx2, c2s_rx2) = mpsc::unbounded_channel::<Vec<u8>>();
        let server2 = tokio::spawn(async move {
            let mut srv_buf = LineBuffer::new(c2s_rx2, Arc::new(AtomicBool::new(false)));
            let _ = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();

            let cfg = serde_json::json!({
                "lang": "py",
                "binary": false,
                "directory": true,
                "overwrite": true,
            });
            s2c_tx2
                .send(
                    format!(
                        "#CFG:{}\n",
                        encode_buffer(cfg.to_string().as_bytes()).unwrap()
                    )
                    .into_bytes(),
                )
                .unwrap();
            s2c_tx2.send(b"#NUM:3\n".to_vec()).unwrap();
            let _ = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();

            let dir_meta = serde_json::json!({
                "path_id": 0,
                "path_name": ["bundle"],
                "is_dir": true,
            });
            s2c_tx2
                .send(
                    format!(
                        "#NAME:{}\n",
                        encode_buffer(dir_meta.to_string().as_bytes()).unwrap()
                    )
                    .into_bytes(),
                )
                .unwrap();
            let _ = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();

            let file_meta = serde_json::json!({
                "path_id": 0,
                "path_name": ["bundle", "dup.txt"],
                "is_dir": false,
            });
            let first = b"FIRST_CONTENT";
            s2c_tx2
                .send(
                    format!(
                        "#NAME:{}\n",
                        encode_buffer(file_meta.to_string().as_bytes()).unwrap()
                    )
                    .into_bytes(),
                )
                .unwrap();
            let _ = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            s2c_tx2
                .send(format!("#SIZE:{}\n", first.len()).into_bytes())
                .unwrap();
            let _ = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            s2c_tx2
                .send(format!("#DATA:{}\n", encode_buffer(first).unwrap()).into_bytes())
                .unwrap();
            let _ = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();
            let digest: [u8; 16] = md5::compute(first).into();
            s2c_tx2
                .send(format!("#MD5:{}\n", encode_buffer(&digest).unwrap()).into_bytes())
                .unwrap();
            let _ = srv_buf.read_line(Duration::from_secs(5)).await.unwrap();

            // Send colliding second file with same nested path
            s2c_tx2
                .send(
                    format!(
                        "#NAME:{}\n",
                        encode_buffer(file_meta.to_string().as_bytes()).unwrap()
                    )
                    .into_bytes(),
                )
                .unwrap();
            let _ = srv_buf.read_line(Duration::from_secs(5)).await;
        });

        let mut client2 = TrzszClient::new(
            "sess-dir-dup".into(),
            "req-dir-dup".into(),
            TrzszMode::Download,
            s2c_rx2,
            Arc::new(AtomicBool::new(false)),
            false,
            move |bytes| {
                c2s_tx2
                    .send(bytes)
                    .map_err(|e| FlipError::Storage(e.to_string()))
            },
            |_| {},
        );
        let err2 = client2.run_download(&save_dir, false).await.unwrap_err();
        drop(client2);
        let _ = server2.await;
        assert!(
            matches!(err2, FlipError::Storage(_)),
            "expected Storage error on nested collision, got {err2:?}"
        );
        assert_eq!(
            fs::read_to_string(save_dir.join("bundle").join("dup.txt")).unwrap(),
            "FIRST_CONTENT"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn download_succeeds_when_save_dir_has_symlinked_parent() {
        use std::os::unix::fs::symlink;

        let root =
            std::env::temp_dir().join(format!("flip-trzsz-symlink-parent-{}", new_uuid_v7()));
        let real_parent = root.join("real_parent");
        let real_save = real_parent.join("downloads");
        fs::create_dir_all(&real_save).unwrap();
        let link_parent = root.join("link_parent");
        symlink(&real_parent, &link_parent).unwrap();

        let symlinked_save_dir = link_parent.join("downloads");
        let saved = run_mock_download(&symlinked_save_dir, false, "ok.txt", b"SAFE_PAYLOAD")
            .await
            .unwrap();
        assert_eq!(saved, vec!["ok.txt"]);
        assert_eq!(fs::read(real_save.join("ok.txt")).unwrap(), b"SAFE_PAYLOAD");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detector_zero_alloc_fast_path_catches_split_trigger_and_preserves_trailing() {
        let mut det = TrzszDetector::new();
        assert!(det.feed(&vec![b'x'; 8192]).is_none());
        assert!(det.feed(b"prefix ::TRZSZ:TRAN").is_none());
        let (trig, trailing) = det
            .feed(b"SFER:S:1.1.8:123456\n#ACT:hello")
            .expect("split trigger must be detected across chunk boundary");
        assert_eq!(trig.mode, TrzszMode::Download);
        assert_eq!(trig.version, "1.1.8");
        assert_eq!(trig.unique_id, ":123456");
        assert_eq!(trailing, b"#ACT:hello");
        // Duplicate unique_id is suppressed
        assert!(det.feed(b"::TRZSZ:TRANSFER:S:1.1.8:123456\n").is_none());
    }
}
