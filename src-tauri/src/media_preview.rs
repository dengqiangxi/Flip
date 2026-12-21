use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use flip_core::session::MediaPreviewKind;
use flip_core::store::new_uuid_v7;
use tauri::http::{Method, Request, Response, StatusCode, header};

const MAX_PREVIEW_ENTRIES: usize = 3;
const MAX_PREVIEW_TOTAL_BYTES: usize = 100 * 1024 * 1024;
const PREVIEW_TTL: Duration = Duration::from_secs(600);

#[derive(Clone)]
pub struct MediaPreviewEntry {
    pub owner_window: String,
    pub bytes: Arc<Vec<u8>>,
    pub mime_type: String,
    pub created_at: Instant,
}

#[derive(Default)]
pub struct MediaPreviewStore {
    entries: Mutex<HashMap<String, MediaPreviewEntry>>,
}

impl MediaPreviewStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_entries(&self) -> std::sync::MutexGuard<'_, HashMap<String, MediaPreviewEntry>> {
        self.entries.lock().unwrap_or_else(|e| {
            tracing::error!("recovered poisoned media preview store mutex");
            e.into_inner()
        })
    }

    fn purge_expired_and_enforce_caps(
        map: &mut HashMap<String, MediaPreviewEntry>,
        incoming_bytes: usize,
    ) {
        let now = Instant::now();
        map.retain(|_, entry| now.duration_since(entry.created_at) < PREVIEW_TTL);

        loop {
            let total_bytes: usize = map.values().map(|e| e.bytes.len()).sum();
            let over_count = map.len() >= MAX_PREVIEW_ENTRIES;
            let over_mem = !map.is_empty()
                && total_bytes.saturating_add(incoming_bytes) > MAX_PREVIEW_TOTAL_BYTES;
            if !over_count && !over_mem {
                break;
            }
            let oldest_key = map
                .iter()
                .min_by_key(|(_, entry)| entry.created_at)
                .map(|(k, _)| k.clone());
            let Some(key) = oldest_key else {
                break;
            };
            map.remove(&key);
        }
    }

    pub fn insert_owned(
        &self,
        owner_window: &str,
        file_name: &str,
        media_kind: MediaPreviewKind,
        mime_type: String,
        bytes: Vec<u8>,
    ) -> (String, String) {
        let token = format!(
            "{}{}",
            new_uuid_v7().replace('-', ""),
            new_uuid_v7().replace('-', "")
        );
        let url = build_preview_url(&token, file_name, media_kind);
        let arc_bytes = Arc::new(bytes);
        let mut map = self.lock_entries();
        Self::purge_expired_and_enforce_caps(&mut map, arc_bytes.len());
        map.insert(
            token.clone(),
            MediaPreviewEntry {
                owner_window: owner_window.to_string(),
                bytes: arc_bytes,
                mime_type,
                created_at: Instant::now(),
            },
        );
        (token, url)
    }

    pub fn get(&self, token: &str, requester_window: Option<&str>) -> Option<MediaPreviewEntry> {
        let mut map = self.lock_entries();
        let entry = map.get(token)?;
        if entry.created_at.elapsed() >= PREVIEW_TTL {
            map.remove(token);
            return None;
        }
        if let Some(win) = requester_window
            && entry.owner_window != win
        {
            return None;
        }
        Some(entry.clone())
    }

    pub fn release_owned(&self, token: &str, owner_window: &str) {
        let mut map = self.lock_entries();
        if map
            .get(token)
            .is_some_and(|entry| entry.owner_window == owner_window)
        {
            map.remove(token);
        }
    }

    pub fn release_for_window(&self, window_label: &str) {
        self.lock_entries()
            .retain(|_, entry| entry.owner_window != window_label);
    }

    pub fn clear(&self) {
        self.lock_entries().clear();
    }
}

fn safe_url_file_name(file_name: &str, media_kind: MediaPreviewKind) -> String {
    let ext = std::path::Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| {
            s.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_lowercase()
        })
        .filter(|s| !s.is_empty());
    match (media_kind, ext.as_deref()) {
        (MediaPreviewKind::Pdf, _) => "document.pdf".into(),
        (MediaPreviewKind::Image, Some(e)) => format!("preview.{e}"),
        (MediaPreviewKind::Image, None) => "preview.bin".into(),
    }
}

pub fn build_preview_url(token: &str, file_name: &str, media_kind: MediaPreviewKind) -> String {
    let tail = safe_url_file_name(file_name, media_kind);
    #[cfg(target_os = "windows")]
    {
        format!("http://flip-preview.localhost/{token}/{tail}")
    }
    #[cfg(not(target_os = "windows"))]
    {
        format!("flip-preview://localhost/{token}/{tail}")
    }
}

fn parse_single_byte_range(header_val: &str, total: usize) -> Option<Result<(usize, usize), ()>> {
    let (unit, spec) = header_val.trim().split_once('=')?;
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return None;
    }
    let spec = spec.trim();
    // Reject multi-range specs gracefully by serving full response (None)
    if spec.contains(',') {
        return None;
    }
    let (start_str, end_str) = spec.split_once('-')?;
    if total == 0 {
        return Some(Err(()));
    }
    if start_str.trim().is_empty() {
        // Suffix range: bytes=-N
        let suffix: usize = end_str.trim().parse().ok()?;
        if suffix == 0 {
            return Some(Err(()));
        }
        let start = total.saturating_sub(suffix);
        return Some(Ok((start, total - 1)));
    }
    let start: usize = start_str.trim().parse().ok()?;
    if start >= total {
        return Some(Err(()));
    }
    let end = if end_str.trim().is_empty() {
        total - 1
    } else {
        let parsed: usize = end_str.trim().parse().ok()?;
        if parsed < start {
            return Some(Err(()));
        }
        parsed.min(total - 1)
    };
    Some(Ok((start, end)))
}

fn plain_status_response(status: StatusCode, body: &'static [u8]) -> Response<Vec<u8>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .body(body.to_vec())
        .unwrap_or_else(|_| Response::new(Vec::new()))
}

pub fn handle_media_preview_request(
    store: &MediaPreviewStore,
    request: &Request<Vec<u8>>,
    requester_window: Option<&str>,
) -> Response<Vec<u8>> {
    let method = request.method();
    if *method != Method::GET && *method != Method::HEAD {
        return plain_status_response(StatusCode::METHOD_NOT_ALLOWED, b"Method Not Allowed");
    }

    let path = request.uri().path().trim_start_matches('/');
    let token = path.split('/').next().unwrap_or("");
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return plain_status_response(StatusCode::NOT_FOUND, b"Not Found");
    }

    let Some(entry) = store.get(token, requester_window) else {
        return plain_status_response(StatusCode::NOT_FOUND, b"Preview expired or not found");
    };

    let total = entry.bytes.len();
    let is_head = *method == Method::HEAD;

    let range_header = request
        .headers()
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok());

    let (status, slice, content_range) = if let Some(raw_range) = range_header {
        match parse_single_byte_range(raw_range, total) {
            Some(Ok((start, end))) => (
                StatusCode::PARTIAL_CONTENT,
                &entry.bytes[start..=end],
                Some(format!("bytes {start}-{end}/{total}")),
            ),
            Some(Err(())) => {
                return Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(header::CONTENT_RANGE, format!("bytes */{total}"))
                    .header(header::CONTENT_LENGTH, "0")
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(Vec::new())
                    .unwrap_or_else(|_| Response::new(Vec::new()));
            }
            None => (StatusCode::OK, entry.bytes.as_slice(), None),
        }
    } else {
        (StatusCode::OK, entry.bytes.as_slice(), None)
    };

    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, entry.mime_type.as_str())
        .header(header::CONTENT_DISPOSITION, "inline")
        .header(header::CONTENT_LENGTH, slice.len().to_string())
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CACHE_CONTROL, "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .header("Cross-Origin-Resource-Policy", "cross-origin");

    if let Some(cr) = content_range {
        builder = builder.header(header::CONTENT_RANGE, cr);
    }
    if entry.mime_type == "image/svg+xml" {
        builder = builder.header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; sandbox",
        );
    }

    let body = if is_head { Vec::new() } else { slice.to_vec() };
    builder
        .body(body)
        .unwrap_or_else(|_| plain_status_response(StatusCode::INTERNAL_SERVER_ERROR, b"Error"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_preview_protocol_serves_pdf_images_ranges_and_svg_csp() {
        let store = MediaPreviewStore::new();
        let pdf_bytes = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n".to_vec();
        let (pdf_token, pdf_url) = store.insert_owned(
            "main",
            "架构文档.pdf",
            MediaPreviewKind::Pdf,
            "application/pdf".into(),
            pdf_bytes.clone(),
        );
        assert!(pdf_url.ends_with("/document.pdf"));

        // 1. Full GET from owner window succeeds with exact Content-Length
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("flip-preview://localhost/{pdf_token}/document.pdf"))
            .body(Vec::new())
            .unwrap();
        let resp = handle_media_preview_request(&store, &req, Some("main"));
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/pdf"
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_DISPOSITION).unwrap(),
            "inline"
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_LENGTH).unwrap(),
            &pdf_bytes.len().to_string()
        );
        assert_eq!(resp.body(), &pdf_bytes);

        // 1b. Cross-window access & cross-window release are denied
        assert_eq!(
            handle_media_preview_request(&store, &req, Some("win-2")).status(),
            StatusCode::NOT_FOUND
        );
        store.release_owned(&pdf_token, "win-2");
        assert_eq!(
            handle_media_preview_request(&store, &req, Some("main")).status(),
            StatusCode::OK
        );

        // 2. HTTP Range 206 (case-insensitive unit)
        let range_req = Request::builder()
            .method(Method::GET)
            .uri(format!("flip-preview://localhost/{pdf_token}/document.pdf"))
            .header(header::RANGE, "Bytes=0-7")
            .body(Vec::new())
            .unwrap();
        let range_resp = handle_media_preview_request(&store, &range_req, Some("main"));
        assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(range_resp.body(), &pdf_bytes[0..=7]);
        assert_eq!(
            range_resp.headers().get(header::CONTENT_LENGTH).unwrap(),
            "8"
        );
        assert_eq!(
            range_resp.headers().get(header::CONTENT_RANGE).unwrap(),
            &format!("bytes 0-7/{}", pdf_bytes.len())
        );

        // 3. Invalid Range -> 416
        let bad_range = Request::builder()
            .method(Method::GET)
            .uri(format!("flip-preview://localhost/{pdf_token}/document.pdf"))
            .header(header::RANGE, "bytes=99999-")
            .body(Vec::new())
            .unwrap();
        assert_eq!(
            handle_media_preview_request(&store, &bad_range, Some("main")).status(),
            StatusCode::RANGE_NOT_SATISFIABLE
        );

        // 4. SVG response includes strict CSP sandbox
        let (svg_token, _) = store.insert_owned(
            "main",
            "logo.svg",
            MediaPreviewKind::Image,
            "image/svg+xml".into(),
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>".to_vec(),
        );
        let svg_req = Request::builder()
            .method(Method::GET)
            .uri(format!("flip-preview://localhost/{svg_token}/preview.svg"))
            .body(Vec::new())
            .unwrap();
        let svg_resp = handle_media_preview_request(&store, &svg_req, Some("main"));
        assert_eq!(svg_resp.status(), StatusCode::OK);
        assert!(
            svg_resp
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("default-src 'none'") && v.contains("sandbox"))
        );

        // 5. Window destroy releases entries cleanly
        store.release_for_window("main");
        assert_eq!(
            handle_media_preview_request(&store, &req, Some("main")).status(),
            StatusCode::NOT_FOUND
        );
    }
}
