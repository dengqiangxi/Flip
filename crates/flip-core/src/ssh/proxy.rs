use std::net::SocketAddr;
use std::time::Duration;

use data_encoding::BASE64;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, lookup_host};

use crate::error::{FlipError, FlipResult};
use crate::store::entities::{ProxyConfig, ProxyType};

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

            let stream = tokio::time::timeout(timeout, fut)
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

async fn connect_via_http_proxy(
    proxy_addr: &str,
    target_host: &str,
    target_port: u16,
    auth: Option<(&str, &str)>,
) -> FlipResult<TcpStream> {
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
            stream.write_all(&pkt).await.map_err(|e| FlipError::SshNetwork {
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
    stream.write_all(&req).await.map_err(|e| FlipError::SshNetwork {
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
    for addr in lookup_host((target_host, target_port))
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
    stream.write_all(&req).await.map_err(|e| FlipError::SshNetwork {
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
