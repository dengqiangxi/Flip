use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use data_encoding::BASE64;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::{TcpStream, lookup_host};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Notify;

use crate::error::{FlipError, FlipResult};
use crate::ssh::types::redact_sensitive;
use crate::store::entities::{ProxyConfig, ProxyType};

const MAX_PROXY_CMD_STDERR_BYTES: usize = 4096;

/// Unified SSH transport stream supporting direct TCP, HTTP/SOCKS proxy tunnels,
/// OpenSSH-style `ProxyCommand` child process stdio pipes, and in-memory jump-host direct channels.
pub enum SshTransportStream {
    Tcp(TcpStream),
    ProxyCommand(ProxyCommandStream),
    DirectChannel(russh::ChannelStream<russh::client::Msg>),
}

impl SshTransportStream {
    /// Returns captured stderr output & completion notifier when backed by a `ProxyCommand` process.
    pub fn stderr_tail_handle(&self) -> Option<(Arc<Mutex<String>>, Arc<Notify>)> {
        match self {
            SshTransportStream::Tcp(_) | SshTransportStream::DirectChannel(_) => None,
            SshTransportStream::ProxyCommand(pc) => {
                Some((Arc::clone(&pc.stderr_tail), Arc::clone(&pc.stderr_done)))
            }
        }
    }
}

impl AsyncRead for SshTransportStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            SshTransportStream::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            SshTransportStream::ProxyCommand(pc) => Pin::new(pc).poll_read(cx, buf),
            SshTransportStream::DirectChannel(ch) => Pin::new(ch).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for SshTransportStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            SshTransportStream::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            SshTransportStream::ProxyCommand(pc) => Pin::new(pc).poll_write(cx, buf),
            SshTransportStream::DirectChannel(ch) => Pin::new(ch).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            SshTransportStream::Tcp(s) => Pin::new(s).poll_flush(cx),
            SshTransportStream::ProxyCommand(pc) => Pin::new(pc).poll_flush(cx),
            SshTransportStream::DirectChannel(ch) => Pin::new(ch).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            SshTransportStream::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            SshTransportStream::ProxyCommand(pc) => Pin::new(pc).poll_shutdown(cx),
            SshTransportStream::DirectChannel(ch) => Pin::new(ch).poll_shutdown(cx),
        }
    }
}

/// Async stdio stream wrapping a `ProxyCommand` child process with `kill_on_drop(true)`
/// and bounded background stderr draining to prevent pipe deadlocks.
pub struct ProxyCommandStream {
    _child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    stderr_tail: Arc<Mutex<String>>,
    stderr_done: Arc<Notify>,
}

impl ProxyCommandStream {
    pub fn stderr_summary(&self) -> String {
        self.stderr_tail.lock().unwrap().trim().to_string()
    }
}

impl AsyncRead for ProxyCommandStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxyCommandStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

fn validate_proxy_token(val: &str, label: &str) -> FlipResult<()> {
    if val.is_empty() {
        return Err(FlipError::InvalidArgument(format!(
            "ProxyCommand expansion failed: empty {label}"
        )));
    }
    // Reject shell metacharacters, whitespace, quotes, and control chars in `%h` / `%r`
    // to prevent command injection via untrusted hostnames or usernames.
    if !val.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']' | b'@' | b'+')
    }) {
        return Err(FlipError::InvalidArgument(format!(
            "ProxyCommand expansion rejected unsafe characters in {label}: {val}"
        )));
    }
    Ok(())
}

/// Expand OpenSSH `ProxyCommand` tokens: `%h` (target host), `%p` (target port),
/// `%r` (remote username), and `%%` (literal `%`).
pub fn expand_proxy_command(
    template: &str,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
) -> FlipResult<String> {
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return Err(FlipError::InvalidArgument(
            "ProxyCommand cannot be empty".into(),
        ));
    }
    if trimmed.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
        return Err(FlipError::InvalidArgument(
            "ProxyCommand must be a single-line command without control characters".into(),
        ));
    }

    let mut out = String::with_capacity(trimmed.len() + 32);
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            match chars.next() {
                Some('h') => {
                    validate_proxy_token(target_host, "target host (%h)")?;
                    out.push_str(target_host);
                }
                Some('p') => {
                    out.push_str(&target_port.to_string());
                }
                Some('r') => {
                    let user = username
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            FlipError::InvalidArgument(
                                "ProxyCommand uses %r but SSH username is not set".into(),
                            )
                        })?;
                    validate_proxy_token(user, "username (%r)")?;
                    out.push_str(user);
                }
                Some('%') => out.push('%'),
                Some(other) => {
                    out.push('%');
                    out.push(other);
                }
                None => out.push('%'),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn build_enriched_path() -> String {
    let current = std::env::var("PATH").unwrap_or_default();
    let mut parts: Vec<String> = current
        .split(':')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    for extra in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"] {
        if !parts.iter().any(|p| p == extra) {
            parts.push(extra.to_string());
        }
    }
    parts.join(":")
}

/// Spawn an OpenSSH `ProxyCommand` child process (`sh -c <expanded>`) and return its stdio stream.
pub async fn spawn_proxy_command(
    template: &str,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
) -> FlipResult<ProxyCommandStream> {
    let expanded = expand_proxy_command(template, target_host, target_port, username)?;

    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(&expanded)
        .env("PATH", build_enriched_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|e| FlipError::SshNetwork {
        stage: "proxy_tunnel".into(),
        message: format!("failed to spawn ProxyCommand: {e}"),
    })?;

    let stdin = child.stdin.take().ok_or_else(|| FlipError::SshNetwork {
        stage: "proxy_tunnel".into(),
        message: "ProxyCommand stdin pipe unavailable".into(),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| FlipError::SshNetwork {
        stage: "proxy_tunnel".into(),
        message: "ProxyCommand stdout pipe unavailable".into(),
    })?;
    let stderr = child.stderr.take();
    let stderr_tail = Arc::new(Mutex::new(String::new()));
    let stderr_done = Arc::new(Notify::new());

    if let Some(mut err_pipe) = stderr {
        let tail_ref = Arc::clone(&stderr_tail);
        let done_ref = Arc::clone(&stderr_done);
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let mut collected = Vec::new();
            loop {
                match err_pipe.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if collected.len() < MAX_PROXY_CMD_STDERR_BYTES {
                            let take = n.min(MAX_PROXY_CMD_STDERR_BYTES - collected.len());
                            collected.extend_from_slice(&buf[..take]);
                            let text = redact_sensitive(&String::from_utf8_lossy(&collected));
                            *tail_ref.lock().unwrap() = text;
                        }
                    }
                    Err(_) => break,
                }
            }
            done_ref.notify_waiters();
        });
    } else {
        stderr_done.notify_waiters();
    }

    // Brief yield to catch immediate command-not-found / syntax errors before SSH handshake
    tokio::time::sleep(Duration::from_millis(25)).await;
    if let Ok(Some(status)) = child.try_wait()
        && !status.success()
    {
        let _ = tokio::time::timeout(Duration::from_millis(80), stderr_done.notified()).await;
        let err_msg = stderr_tail.lock().unwrap().trim().to_string();
        let detail = if err_msg.is_empty() {
            format!("ProxyCommand exited immediately with {status}")
        } else {
            format!("ProxyCommand exited with {status}: {err_msg}")
        };
        return Err(FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: detail,
        });
    }

    Ok(ProxyCommandStream {
        _child: child,
        stdin,
        stdout,
        stderr_tail,
        stderr_done,
    })
}

/// Establish the underlying SSH transport stream:
/// 1. When `proxy_command` is set (and not `"none"`), spawns the `ProxyCommand` child process.
/// 2. Otherwise falls back to direct TCP or HTTP/SOCKS5/SOCKS4 proxy tunneling.
pub async fn connect_transport(
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    proxy_command: Option<&str>,
    proxy: Option<&ProxyConfig>,
    proxy_password: Option<&str>,
    timeout: Duration,
) -> FlipResult<SshTransportStream> {
    if let Some(cmd) = proxy_command
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
    {
        let pc = tokio::time::timeout(
            timeout,
            spawn_proxy_command(cmd, target_host, target_port, username),
        )
        .await
        .map_err(|_| FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: "ProxyCommand startup timed out".into(),
        })??;
        return Ok(SshTransportStream::ProxyCommand(pc));
    }
    let tcp =
        connect_tcp_or_proxy(target_host, target_port, proxy, proxy_password, timeout).await?;
    Ok(SshTransportStream::Tcp(tcp))
}

/// Establish either a direct TCP connection or a pre-tunneled proxy stream
/// (HTTP CONNECT / SOCKS5 / SOCKS4) for `russh::client::connect_stream` (§6.9/E1.8).
/// All error messages are scrubbed so proxy credentials are never exposed (§7.6).
pub async fn connect_tcp_or_proxy(
    target_host: &str,
    target_port: u16,
    proxy: Option<&ProxyConfig>,
    proxy_password: Option<&str>,
    timeout: Duration,
) -> FlipResult<TcpStream> {
    match proxy {
        None => {
            let addr = format!("{target_host}:{target_port}");
            let stream = tokio::time::timeout(timeout, TcpStream::connect(&addr))
                .await
                .map_err(|_| FlipError::SshNetwork {
                    stage: "tcp_connecting".into(),
                    message: format!("TCP connect to {addr} timed out"),
                })?
                .map_err(|e| FlipError::SshNetwork {
                    stage: "tcp_connecting".into(),
                    message: format!("TCP connect to {addr} failed: {e}"),
                })?;
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
        Some(cfg) => {
            let auth = cfg
                .username
                .as_deref()
                .filter(|u| !u.is_empty())
                .map(|u| (u, proxy_password.unwrap_or("")));
            let proxy_addr = format!("{}:{}", cfg.host, cfg.port);

            let fut = async {
                match cfg.proxy_type {
                    ProxyType::Http => {
                        connect_via_http_proxy(&proxy_addr, target_host, target_port, auth).await
                    }
                    ProxyType::Socks5 => {
                        connect_via_socks5_proxy(&proxy_addr, target_host, target_port, auth).await
                    }
                    ProxyType::Socks4 => {
                        connect_via_socks4_proxy(&proxy_addr, target_host, target_port).await
                    }
                }
            };

            let stream =
                tokio::time::timeout(timeout, fut)
                    .await
                    .map_err(|_| FlipError::SshNetwork {
                        stage: "proxy_tunnel".into(),
                        message: format!("proxy tunnel via {proxy_addr} timed out"),
                    })??;
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
    }
}

fn validate_http_proxy_target_host(target_host: &str) -> FlipResult<()> {
    if target_host.is_empty()
        || target_host.contains('/')
        || target_host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(FlipError::InvalidArgument(
            "invalid HTTP proxy target host: contains whitespace, slash, or control characters"
                .into(),
        ));
    }
    Ok(())
}

async fn connect_via_http_proxy(
    proxy_addr: &str,
    target_host: &str,
    target_port: u16,
    auth: Option<(&str, &str)>,
) -> FlipResult<TcpStream> {
    validate_http_proxy_target_host(target_host)?;
    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("failed to connect to HTTP proxy {proxy_addr}: {e}"),
        })?;
    let mut req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n"
    );
    if let Some((user, pass)) = auth {
        let cred = BASE64.encode(format!("{user}:{pass}").as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("HTTP proxy write failed: {e}"),
        })?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .await
        .map_err(|e| FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("HTTP proxy read failed: {e}"),
        })?;
    if !status_line.contains(" 200 ") {
        let code_summary = status_line.trim().chars().take(64).collect::<String>();
        return Err(FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("HTTP CONNECT rejected by proxy ({code_summary})"),
        });
    }
    loop {
        let mut hdr = String::new();
        reader
            .read_line(&mut hdr)
            .await
            .map_err(|e| FlipError::SshNetwork {
                stage: "proxy_tunnel".into(),
                message: format!("HTTP proxy header read failed: {e}"),
            })?;
        if hdr == "\r\n" || hdr.is_empty() {
            break;
        }
    }
    Ok(reader.into_inner())
}

async fn connect_via_socks5_proxy(
    proxy_addr: &str,
    target_host: &str,
    target_port: u16,
    auth: Option<(&str, &str)>,
) -> FlipResult<TcpStream> {
    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("failed to connect to SOCKS5 proxy {proxy_addr}: {e}"),
        })?;

    let greeting_req: &[u8] = if auth.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream
        .write_all(greeting_req)
        .await
        .map_err(|e| FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("SOCKS5 greeting failed: {e}"),
        })?;

    let mut greeting = [0u8; 2];
    stream
        .read_exact(&mut greeting)
        .await
        .map_err(|e| FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("SOCKS5 greeting response failed: {e}"),
        })?;
    if greeting[0] != 0x05 {
        return Err(FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("invalid SOCKS5 version: {}", greeting[0]),
        });
    }

    match greeting[1] {
        0x00 => {}
        0x02 => {
            let (u, p) = auth.ok_or_else(|| FlipError::SshNetwork {
                stage: "proxy_tunnel".into(),
                message: "SOCKS5 proxy requires authentication credentials".into(),
            })?;
            if u.len() > 255 || p.len() > 255 {
                return Err(FlipError::InvalidArgument(
                    "SOCKS5 username/password exceeds 255 bytes".into(),
                ));
            }
            let mut pkt = Vec::with_capacity(3 + u.len() + p.len());
            pkt.push(0x01);
            pkt.push(u.len() as u8);
            pkt.extend_from_slice(u.as_bytes());
            pkt.push(p.len() as u8);
            pkt.extend_from_slice(p.as_bytes());
            stream
                .write_all(&pkt)
                .await
                .map_err(|e| FlipError::SshNetwork {
                    stage: "proxy_tunnel".into(),
                    message: format!("SOCKS5 auth send failed: {e}"),
                })?;
            let mut resp = [0u8; 2];
            stream
                .read_exact(&mut resp)
                .await
                .map_err(|e| FlipError::SshNetwork {
                    stage: "proxy_tunnel".into(),
                    message: format!("SOCKS5 auth response failed: {e}"),
                })?;
            if resp[1] != 0x00 {
                return Err(FlipError::SshNetwork {
                    stage: "proxy_tunnel".into(),
                    message: "SOCKS5 proxy authentication rejected".into(),
                });
            }
        }
        other => {
            return Err(FlipError::SshNetwork {
                stage: "proxy_tunnel".into(),
                message: format!("unsupported SOCKS5 auth method: {other}"),
            });
        }
    }

    if target_host.len() > 255 {
        return Err(FlipError::InvalidArgument(
            "target hostname exceeds 255 bytes for SOCKS5".into(),
        ));
    }
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, target_host.len() as u8]);
    req.extend_from_slice(target_host.as_bytes());
    req.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&req)
        .await
        .map_err(|e| FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("SOCKS5 CONNECT write failed: {e}"),
        })?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("SOCKS5 CONNECT response failed: {e}"),
        })?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("SOCKS5 CONNECT rejected (reply code {})", hdr[1]),
        });
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        other => {
            return Err(FlipError::SshNetwork {
                stage: "proxy_tunnel".into(),
                message: format!("invalid SOCKS5 address type {other}"),
            });
        }
    }
    Ok(stream)
}

async fn connect_via_socks4_proxy(
    proxy_addr: &str,
    target_host: &str,
    target_port: u16,
) -> FlipResult<TcpStream> {
    let mut resolved_v4: Option<[u8; 4]> = None;
    for addr in
        lookup_host((target_host, target_port))
            .await
            .map_err(|e| FlipError::SshNetwork {
                stage: "resolving".into(),
                message: format!("DNS resolution for SOCKS4 target {target_host} failed: {e}"),
            })?
    {
        if let SocketAddr::V4(v4) = addr {
            resolved_v4 = Some(v4.ip().octets());
            break;
        }
    }
    let ip = resolved_v4.ok_or_else(|| FlipError::SshNetwork {
        stage: "resolving".into(),
        message: format!("SOCKS4 requires an IPv4 address for {target_host}"),
    })?;

    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("failed to connect to SOCKS4 proxy {proxy_addr}: {e}"),
        })?;

    let mut req = Vec::with_capacity(9);
    req.push(0x04);
    req.push(0x01); // CONNECT
    req.extend_from_slice(&target_port.to_be_bytes());
    req.extend_from_slice(&ip);
    req.push(0x00); // empty userid
    stream
        .write_all(&req)
        .await
        .map_err(|e| FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("SOCKS4 write failed: {e}"),
        })?;

    let mut resp = [0u8; 8];
    stream
        .read_exact(&mut resp)
        .await
        .map_err(|e| FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("SOCKS4 response failed: {e}"),
        })?;
    if resp[1] != 0x5a {
        return Err(FlipError::SshNetwork {
            stage: "proxy_tunnel".into(),
            message: format!("SOCKS4 CONNECT rejected (status {:#x})", resp[1]),
        });
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn expand_proxy_command_replaces_tokens_and_rejects_injection() {
        let out = expand_proxy_command(
            "cloudflared access ssh --hostname %h --port %p --user %r --literal %%",
            "prod-api.example.com",
            2222,
            Some("deploy"),
        )
        .unwrap();
        assert_eq!(
            out,
            "cloudflared access ssh --hostname prod-api.example.com --port 2222 --user deploy --literal %"
        );

        // Reject shell injection via host or user
        assert!(expand_proxy_command("nc %h %p", "evil;rm -rf /", 22, None).is_err());
        assert!(expand_proxy_command("nc %h %p", "ok.host", 22, Some("bad$(id)")).is_ok()); // %r unused
        assert!(expand_proxy_command("my-proxy %r@%h", "ok.host", 22, Some("bad$(id)")).is_err());
        assert!(expand_proxy_command("nc %h %p\necho pwned", "ok.host", 22, None).is_err());
    }

    #[tokio::test]
    async fn proxy_command_stream_tunnels_bytes_and_captures_stderr_on_failure() {
        // 1. Failing ProxyCommand captures stderr
        let bad =
            spawn_proxy_command("echo 'boom-proxy-err' >&2; exit 42", "127.0.0.1", 22, None).await;
        let err_text = match bad {
            Ok(_) => panic!("expected failing ProxyCommand to error"),
            Err(e) => e.to_string(),
        };
        assert!(err_text.contains("boom-proxy-err"), "got: {err_text}");

        // 2. Real TCP echo tunnel through ProxyCommand (`nc %h %p` or fallback python3)
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        });

        let template = "python3 -u -c \"import socket,sys,threading; s=socket.create_connection(('%h',%p)); t=threading.Thread(target=lambda: [s.sendall(d) for d in iter(lambda: sys.stdin.buffer.read(4096), b'')], daemon=True); t.start();\n\"";
        let _ = template; // single-line Python TCP relay (works with zero external nc flags difference)
        let relay = "python3 -u -c \"import socket,sys,selectors; s=socket.create_connection(('%h',%p)); sel=selectors.DefaultSelector(); sel.register(sys.stdin.buffer, selectors.EVENT_READ); sel.register(s, selectors.EVENT_READ); [ (s.sendall(d) if (d:=sys.stdin.buffer.read1(4096)) else sys.exit(0)) if k.fileobj is sys.stdin.buffer else (sys.stdout.buffer.write(d) or sys.stdout.buffer.flush() if (d:=s.recv(4096)) else sys.exit(0)) for _ in iter(int,1) for k,_ in sel.select() ]\"";

        let mut stream = connect_transport(
            "127.0.0.1",
            port,
            None,
            Some(relay),
            None,
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        stream.write_all(b"HELLO_PROXY_CMD").await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = [0u8; 15];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"HELLO_PROXY_CMD");

        drop(stream);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn http_proxy_connect_rejects_crlf_and_allows_valid_hosts() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted);
        let server_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                accepted_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
            }
        });

        let proxy_cfg = ProxyConfig {
            proxy_type: ProxyType::Http,
            host: "127.0.0.1".into(),
            port: proxy_port,
            username: None,
        };

        // CRLF, spaces, NUL, and slash in target_host must be rejected before connecting
        for bad_host in [
            "example.com:22 HTTP/1.1\r\nX-Injected-Marker: flip-crlf-ssh-proxy\r\nHost: example.com",
            "example.com\r\nX-Injected: 1",
            "example.com\n",
            "example.com\0",
            "example.com/path",
            "example.com host",
            "",
        ] {
            let res =
                connect_tcp_or_proxy(bad_host, 22, Some(&proxy_cfg), None, Duration::from_secs(3))
                    .await;
            assert!(
                matches!(res, Err(FlipError::InvalidArgument(_))),
                "expected InvalidArgument for target_host={bad_host:?}"
            );
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "malicious target_host must be rejected before connecting to HTTP proxy"
        );

        // Valid DNS and bracketed IPv6 targets still connect cleanly
        for good_host in ["example.com", "127.0.0.1", "[::1]", "[2001:db8::1]"] {
            let res = connect_tcp_or_proxy(
                good_host,
                22,
                Some(&proxy_cfg),
                None,
                Duration::from_secs(3),
            )
            .await;
            assert!(
                res.is_ok(),
                "expected valid target_host={good_host:?} to succeed"
            );
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 4);
        server_task.abort();
    }
}
