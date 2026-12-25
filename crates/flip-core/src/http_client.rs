use std::sync::OnceLock;
use std::time::Duration;

use reqwest::redirect::Policy;
use reqwest::{Client, Response};

use crate::error::{FlipError, FlipResult};

fn user_agent() -> String {
    format!("flip/{}", env!("CARGO_PKG_VERSION"))
}

fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "[::1]"
    )
}

/// Strictly non-redirecting HTTPS/HTTP client for AI providers and remote MCP servers.
/// Never follows HTTP 3xx redirects so bearer tokens / API keys can never be forwarded
/// to an untrusted host or downgraded from HTTPS to plaintext HTTP.
pub fn strict_no_redirect_client() -> FlipResult<&'static Client> {
    static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
    match CLIENT.get_or_init(|| {
        Client::builder()
            .user_agent(user_agent())
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(90))
            .build()
            .map_err(|e| e.to_string())
    }) {
        Ok(c) => Ok(c),
        Err(e) => Err(FlipError::Storage(format!(
            "failed to initialize HTTP/TLS client: {e}"
        ))),
    }
}

/// Strictly non-redirecting client with `.no_proxy()` for loopback endpoints
/// (local Ollama, local MCP Streamable HTTP, and integration test mocks) so ambient
/// `HTTP_PROXY`/`ALL_PROXY` environment variables never intercept localhost traffic.
pub fn strict_no_redirect_loopback_client() -> FlipResult<&'static Client> {
    static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
    match CLIENT.get_or_init(|| {
        Client::builder()
            .user_agent(user_agent())
            .redirect(Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .pool_idle_timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| e.to_string())
    }) {
        Ok(c) => Ok(c),
        Err(e) => Err(FlipError::Storage(format!(
            "failed to initialize loopback HTTP client: {e}"
        ))),
    }
}

/// Choose the appropriate no-redirect client based on whether `url` targets loopback.
pub fn client_for_url(url: &str) -> FlipResult<&'static Client> {
    if crate::mcp::is_strict_loopback_http_url(url) {
        strict_no_redirect_loopback_client()
    } else {
        strict_no_redirect_client()
    }
}

/// Updater HTTP client that permits up to 5 redirects strictly over `https://`
/// (rejecting any HTTPS → HTTP downgrade or non-HTTPS scheme redirect).
pub fn https_redirect_updater_client() -> FlipResult<&'static Client> {
    static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
    match CLIENT.get_or_init(|| {
        let policy = Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many redirects (max 5)");
            }
            if attempt.url().scheme() != "https" {
                return attempt.error("refusing non-HTTPS redirect for update download");
            }
            attempt.follow()
        });
        Client::builder()
            .user_agent(user_agent())
            .redirect(policy)
            .connect_timeout(Duration::from_secs(15))
            .pool_idle_timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| e.to_string())
    }) {
        Ok(c) => Ok(c),
        Err(e) => Err(FlipError::Storage(format!(
            "failed to initialize updater HTTP client: {e}"
        ))),
    }
}

/// Updater client for loopback HTTP endpoints (tests/local mirrors), bypassing proxies
/// and permitting redirects only to `https://` or loopback `http://`.
pub fn loopback_updater_client() -> FlipResult<&'static Client> {
    static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
    match CLIENT.get_or_init(|| {
        let policy = Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many redirects (max 5)");
            }
            let scheme = attempt.url().scheme();
            let host_ok = attempt.url().host_str().is_some_and(is_loopback_host);
            if scheme == "https" || (scheme == "http" && host_ok) {
                attempt.follow()
            } else {
                attempt.error("refusing non-HTTPS external redirect for update download")
            }
        });
        Client::builder()
            .user_agent(user_agent())
            .redirect(policy)
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| e.to_string())
    }) {
        Ok(c) => Ok(c),
        Err(e) => Err(FlipError::Storage(format!(
            "failed to initialize loopback updater HTTP client: {e}"
        ))),
    }
}

/// Read an HTTP response body into memory with a strict byte ceiling so a misbehaving
/// endpoint cannot OOM Flip.
pub async fn read_response_bytes_bounded(
    mut resp: Response,
    max_bytes: usize,
    label: &str,
) -> FlipResult<Vec<u8>> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(FlipError::Storage(format!(
            "{label} response exceeded {max_bytes} bytes safety limit"
        )));
    }
    let cap = resp
        .content_length()
        .map(|n| (n as usize).min(max_bytes).min(1024 * 1024))
        .unwrap_or(4096);
    let mut out = Vec::with_capacity(cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| FlipError::Storage(format!("{label} stream read failed: {e}")))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(FlipError::Storage(format!(
                "{label} response exceeded {max_bytes} bytes safety limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// A parsed Server-Sent Events (SSE) frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
    pub id: Option<String>,
}

/// Incremental, chunk-safe multi-line SSE (`text/event-stream`) parser compliant with
/// the WHATWG EventSource spec (handles `\r\n` / `\n`, split chunks, multi-line `data:`,
/// comments, and trailing flush).
#[derive(Default)]
pub struct SseParser {
    line_buf: Vec<u8>,
    event_type: Option<String>,
    data_lines: Vec<String>,
    last_id: Option<String>,
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed raw bytes from an HTTP chunk and emit any completed `SseEvent`s.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        let mut events = Vec::new();
        for &b in chunk {
            if b == b'\n' {
                if self.line_buf.last() == Some(&b'\r') {
                    self.line_buf.pop();
                }
                let line = String::from_utf8_lossy(&self.line_buf).into_owned();
                self.line_buf.clear();
                if let Some(ev) = self.process_line(&line) {
                    events.push(ev);
                }
            } else {
                self.line_buf.push(b);
            }
        }
        events
    }

    /// Flush any buffered final line/event when the HTTP stream reaches EOF.
    pub fn finish(&mut self) -> Vec<SseEvent> {
        let mut events = Vec::new();
        if !self.line_buf.is_empty() {
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            let line = String::from_utf8_lossy(&self.line_buf).into_owned();
            self.line_buf.clear();
            if let Some(ev) = self.process_line(&line) {
                events.push(ev);
            }
        }
        if let Some(ev) = self.flush_event() {
            events.push(ev);
        }
        events
    }

    fn process_line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            return self.flush_event();
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.event_type = Some(value.to_string()),
            "data" => self.data_lines.push(value.to_string()),
            "id" => {
                if !value.contains('\0') {
                    self.last_id = Some(value.to_string());
                }
            }
            _ => {}
        }
        None
    }

    fn flush_event(&mut self) -> Option<SseEvent> {
        if self.data_lines.is_empty() {
            self.event_type = None;
            return None;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        let event = self.event_type.take();
        let id = self.last_id.clone();
        Some(SseEvent { event, data, id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parser_handles_split_chunks_crlf_and_multiline_data() {
        let mut parser = SseParser::new();
        let mut out = Vec::new();
        out.extend(parser.push(b": keepalive\r\nevent: message\r\nda"));
        assert!(out.is_empty());
        out.extend(parser.push(b"ta: {\"a\":1}\r\ndata: {\"b\":2}\r\n\r\n"));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].event.as_deref(), Some("message"));
        assert_eq!(out[0].data, "{\"a\":1}\n{\"b\":2}");

        out.extend(parser.push(b"id: 42\ndata: [DONE]"));
        assert_eq!(out.len(), 1);
        out.extend(parser.finish());
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].id.as_deref(), Some("42"));
        assert_eq!(out[1].data, "[DONE]");
    }
}
