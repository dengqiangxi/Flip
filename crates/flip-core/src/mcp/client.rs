use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, ClientCapabilities, ClientConfig, Implementation};
use rmcp::transport::child_process::{TokioChildProcess, process_wrap::tokio::CommandWrap};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::error::{FlipError, FlipResult};
use crate::mcp::store::McpServerInput;
use crate::store::{McpServerRecord, Store};

pub const MAX_EXTERNAL_TOOL_RESULT_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalMcpToolSummary {
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalMcpToolFull {
    pub server_id: String,
    pub server_name: String,
    pub tool_name: String,
    pub description: Option<String>,
    pub input_schema: serde_json::Value,
    pub read_only_hint: Option<bool>,
    pub destructive_hint: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalMcpToolListResult {
    pub tools: Vec<ExternalMcpToolFull>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalMcpToolCallResult {
    pub server_id: String,
    pub server_name: String,
    pub tool_name: String,
    pub is_error: bool,
    pub output_text: String,
    pub truncated: bool,
    #[serde(default)]
    pub redacted: bool,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerHealthReport {
    pub server_id: String,
    pub server_name: String,
    pub transport: String,
    pub ok: bool,
    pub remote_server_name: Option<String>,
    pub remote_server_version: Option<String>,
    pub tools: Vec<ExternalMcpToolSummary>,
    pub latency_ms: u64,
    pub error: Option<String>,
}

/// Resolve `${secret:NAME}` placeholders using the DEK-encrypted `secrets` table in memory ONLY (§6.16B).
pub fn resolve_secret_placeholders(store: &Store, raw: &str) -> FlipResult<Zeroizing<String>> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("${secret:") {
        out.push_str(&rest[..start]);
        let after = &rest[start + "${secret:".len()..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return Ok(Zeroizing::new(out));
        };
        let name = after[..end].trim();
        let val_bytes = store.get_secret(name)?.ok_or_else(|| {
            FlipError::NotFound(format!("referenced secret '${{secret:{name}}}' not found in vault"))
        })?;
        let val_str = String::from_utf8(val_bytes.to_vec())
            .map_err(|_| FlipError::Crypto(format!("secret '{name}' is not valid UTF-8")))?;
        out.push_str(&val_str);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(Zeroizing::new(out))
}

/// Run an MCP health check (`initialize` -> `tools/list`) against a configured external MCP server (§6.16B).
/// Uses official `rmcp 3.15` `TokioChildProcess` for stdio servers and loopback HTTP JSON-RPC for local Streamable HTTP.
pub async fn health_check_mcp_server(
    store: &Store,
    server_id: &str,
) -> FlipResult<McpServerHealthReport> {
    let server = store
        .list_mcp_servers()?
        .into_iter()
        .find(|s| s.id == server_id)
        .ok_or_else(|| FlipError::NotFound(format!("MCP server not found: {server_id}")))?;

    let started = Instant::now();
    let res = match server.transport.as_str() {
        "stdio" => health_check_stdio(store, &server).await,
        "streamable_http" => health_check_streamable_http(store, &server).await,
        other => Err(FlipError::InvalidArgument(format!(
            "unsupported transport '{other}'"
        ))),
    };

    let latency_ms = started.elapsed().as_millis() as u64;
    match res {
        Ok((rname, rver, tools)) => Ok(McpServerHealthReport {
            server_id: server.id,
            server_name: server.name,
            transport: server.transport,
            ok: true,
            remote_server_name: rname,
            remote_server_version: rver,
            tools,
            latency_ms,
            error: None,
        }),
        Err(e) => Ok(McpServerHealthReport {
            server_id: server.id,
            server_name: server.name,
            transport: server.transport,
            ok: false,
            remote_server_name: None,
            remote_server_version: None,
            tools: Vec::new(),
            latency_ms,
            error: Some(e.to_string()),
        }),
    }
}

async fn health_check_stdio(
    store: &Store,
    server: &McpServerRecord,
) -> FlipResult<(Option<String>, Option<String>, Vec<ExternalMcpToolSummary>)> {
    let cmd_str = server
        .command
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| FlipError::InvalidArgument("stdio server missing command".into()))?;
    let args: Vec<String> = server
        .args_json
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default();
    let env_refs: BTreeMap<String, String> = server
        .env_refs_json
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default();

    let mut resolved_env: Vec<(String, Zeroizing<String>)> = Vec::new();
    for (k, v) in env_refs {
        let rv = resolve_secret_placeholders(store, &v)?;
        resolved_env.push((k, rv));
    }

    let cmd_owned = cmd_str.to_string();
    let cmd = CommandWrap::with_new(&cmd_owned, move |c| {
        c.args(&args);
        for (k, v) in &resolved_env {
            c.env(k, v.as_str());
        }
    });

    let transport = TokioChildProcess::new(cmd)
        .map_err(|e| FlipError::Io(std::io::Error::other(format!("spawn stdio MCP server failed: {e}"))))?;

    let client_cfg = ClientConfig::new(
        ClientCapabilities::default(),
        Implementation::new("flip", env!("CARGO_PKG_VERSION")),
    );

    let running = tokio::time::timeout(Duration::from_secs(12), client_cfg.serve(transport))
        .await
        .map_err(|_| FlipError::Cancelled("MCP stdio initialize timed out (12s)".into()))?
        .map_err(|e| FlipError::Storage(format!("MCP stdio initialize failed: {e}")))?;

    let peer_info = running.peer_info();
    let rname = peer_info
        .as_ref()
        .and_then(|p| p.server_info.as_ref())
        .map(|s| s.name.clone());
    let rver = peer_info
        .as_ref()
        .and_then(|p| p.server_info.as_ref())
        .map(|s| s.version.clone());

    let tools_res = tokio::time::timeout(Duration::from_secs(10), running.list_tools(None))
        .await
        .map_err(|_| FlipError::Cancelled("MCP stdio tools/list timed out (10s)".into()))?
        .map_err(|e| FlipError::Storage(format!("MCP stdio tools/list failed: {e}")))?;

    let tools = tools_res
        .tools
        .into_iter()
        .map(|t| ExternalMcpToolSummary {
            name: t.name.to_string(),
            description: t.description.map(|d| d.to_string()),
        })
        .collect();

    let _ = running.cancel().await;
    Ok((rname, rver, tools))
}

fn validate_http_request_path(path: &str) -> FlipResult<()> {
    if !path.starts_with('/')
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || path
            .chars()
            .any(|c| c.is_whitespace() || c.is_ascii_control() || c.is_control())
    {
        return Err(FlipError::InvalidArgument(
            "invalid HTTP request path: contains whitespace or control characters".into(),
        ));
    }
    Ok(())
}

fn validate_http_header_value(field_name: &str, value: &str) -> FlipResult<()> {
    if value.bytes().any(|b| b < 0x20 || b == 0x7f)
        || value
            .chars()
            .any(|c| c.is_ascii_control() || c.is_control())
    {
        return Err(FlipError::InvalidArgument(format!(
            "invalid HTTP {field_name} header value: contains control characters or line breaks"
        )));
    }
    Ok(())
}

fn parse_loopback_streamable_http_url(url: &str) -> FlipResult<(&str, &'static str, u16, &str)> {
    if !crate::mcp::is_strict_loopback_http_url(url) {
        return Err(FlipError::InvalidArgument(
            "streamable_http MCP tool calls require loopback http://127.0.0.1 / localhost / [::1] URLs"
                .into(),
        ));
    }
    let trimmed = url.trim();
    let rest = &trimmed["http://".len()..];
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    validate_http_header_value("Host", authority)?;
    validate_http_request_path(path)?;
    let (connect_host, port) = if let Some(after_v6) = authority.strip_prefix("[::1]") {
        let p = if let Some(ps) = after_v6.strip_prefix(':') {
            ps.parse::<u16>().map_err(|_| {
                FlipError::InvalidArgument(format!("invalid port in loopback URL '{trimmed}'"))
            })?
        } else {
            80u16
        };
        ("::1", p)
    } else if let Some((_, ps)) = authority.split_once(':') {
        let p = ps.parse::<u16>().map_err(|_| {
            FlipError::InvalidArgument(format!("invalid port in loopback URL '{trimmed}'"))
        })?;
        ("127.0.0.1", p)
    } else {
        ("127.0.0.1", 80u16)
    };
    Ok((authority, connect_host, port, path))
}

async fn health_check_streamable_http(
    store: &Store,
    server: &McpServerRecord,
) -> FlipResult<(Option<String>, Option<String>, Vec<ExternalMcpToolSummary>)> {
    let raw_url = server
        .url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| FlipError::InvalidArgument("streamable_http server missing url".into()))?;
    if raw_url
        .chars()
        .any(|c| c.is_ascii_control() || c.is_control())
    {
        return Err(FlipError::InvalidArgument(
            "streamable_http server url must not contain control characters or line breaks".into(),
        ));
    }
    let url = raw_url.trim();

    let auth_header = if let Some(ref aref) = server.auth_ref {
        let resolved = resolve_secret_placeholders(store, aref)?;
        validate_http_header_value("Authorization", resolved.as_str())?;
        Some(resolved)
    } else {
        None
    };

    // Strictly validate loopback http://127.0.0.1[:port][/...], http://localhost[:port][/...], or http://[::1][:port][/...]
    if crate::mcp::is_strict_loopback_http_url(url) {
        let (authority, connect_host, port, path) = parse_loopback_streamable_http_url(url)?;

        let post_rpc = |payload: serde_json::Value| {
            let auth_c = auth_header.as_ref().map(|z| z.as_str().to_string());
            let path_owned = path.to_string();
            let host_hdr = authority.to_string();
            async move {
                validate_http_request_path(&path_owned)?;
                validate_http_header_value("Host", &host_hdr)?;
                if let Some(ref ah) = auth_c {
                    validate_http_header_value("Authorization", ah)?;
                }
                let mut stream = tokio::time::timeout(
                    Duration::from_secs(5),
                    TcpStream::connect((connect_host, port)),
                )
                .await
                .map_err(|_| FlipError::Cancelled("HTTP MCP connect timed out".into()))??;

                let body = serde_json::to_vec(&payload).unwrap_or_default();
                let mut req = format!(
                    "POST {path_owned} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                if let Some(ah) = auth_c {
                    let val = if ah.to_ascii_lowercase().starts_with("bearer ") {
                        ah
                    } else {
                        format!("Bearer {ah}")
                    };
                    req.push_str(&format!("Authorization: {val}\r\n"));
                }
                req.push_str("\r\n");
                stream.write_all(req.as_bytes()).await?;
                stream.write_all(&body).await?;
                stream.flush().await?;

                // Bounded 10s read + 2 MiB cap so a misbehaving HTTP endpoint cannot hang or OOM flip
                const MAX_RESP_BYTES: usize = 2 * 1024 * 1024;
                let mut resp = Vec::with_capacity(4096);
                let mut chunk = [0u8; 4096];
                tokio::time::timeout(Duration::from_secs(10), async {
                    loop {
                        let n = stream.read(&mut chunk).await?;
                        if n == 0 {
                            break;
                        }
                        if resp.len().saturating_add(n) > MAX_RESP_BYTES {
                            return Err(std::io::Error::other(
                                "HTTP MCP health-check response exceeded 2 MiB limit",
                            ));
                        }
                        resp.extend_from_slice(&chunk[..n]);
                    }
                    Ok::<(), std::io::Error>(())
                })
                .await
                .map_err(|_| FlipError::Cancelled("HTTP MCP response read timed out (10s)".into()))??;

                let split = resp
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .ok_or_else(|| FlipError::Storage("malformed HTTP response".into()))?;
                let head = String::from_utf8_lossy(&resp[..split]);
                let status_code: u16 = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                if !(200..300).contains(&status_code) {
                    return Err(FlipError::Storage(format!(
                        "HTTP MCP endpoint returned HTTP {status_code}"
                    )));
                }
                let val: serde_json::Value = serde_json::from_slice(&resp[split + 4..])
                    .map_err(|e| FlipError::Storage(format!("invalid MCP HTTP JSON: {e}")))?;
                if let Some(err_obj) = val.get("error") {
                    let emsg = err_obj
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("JSON-RPC error");
                    return Err(FlipError::Storage(format!("MCP JSON-RPC error: {emsg}")));
                }
                Ok::<serde_json::Value, FlipError>(val)
            }
        };

        let init_resp = post_rpc(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "flip", "version": env!("CARGO_PKG_VERSION") }
            }
        }))
        .await?;
        let rname = init_resp
            .pointer("/result/serverInfo/name")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let rver = init_resp
            .pointer("/result/serverInfo/version")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let list_resp = post_rpc(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }))
        .await?;
        let tools_arr = list_resp
            .pointer("/result/tools")
            .and_then(|v| v.as_array())
            .or_else(|| list_resp.pointer("/result").and_then(|v| v.as_array()));
        let mut tools = Vec::new();
        if let Some(arr) = tools_arr {
            for t in arr {
                if let Some(n) = t.get("name").and_then(|v| v.as_str()) {
                    tools.push(ExternalMcpToolSummary {
                        name: n.to_string(),
                        description: t
                            .get("description")
                            .and_then(|v| v.as_str())
                            .map(str::to_string),
                    });
                }
            }
        }
        return Ok((rname, rver, tools));
    }

    Err(FlipError::InvalidArgument(
        "remote HTTPS Streamable HTTP health check requires TLS client (loopback HTTP supported directly; HTTPS servers can be saved for V2 AI client)"
            .into(),
    ))
}

/// Export configured `mcp_servers` as Claude Desktop / Cursor compatible `mcpServers` JSON (secret refs ONLY, zero plaintext!).
pub fn export_mcp_servers_json(store: &Store) -> FlipResult<String> {
    let servers = store.list_mcp_servers()?;
    let mut map = serde_json::Map::new();
    for s in servers {
        let mut entry = serde_json::Map::new();
        if s.transport == "stdio" {
            if let Some(cmd) = s.command {
                entry.insert("command".into(), serde_json::Value::String(cmd));
            }
            if let Some(args_j) = s.args_json
                && let Ok(args_v) = serde_json::from_str::<serde_json::Value>(&args_j)
            {
                entry.insert("args".into(), args_v);
            }
            if let Some(env_j) = s.env_refs_json
                && let Ok(env_v) = serde_json::from_str::<serde_json::Value>(&env_j)
            {
                entry.insert("env".into(), env_v);
            }
        } else {
            entry.insert("transport".into(), serde_json::Value::String(s.transport));
            if let Some(u) = s.url {
                entry.insert("url".into(), serde_json::Value::String(u));
            }
            if let Some(aref) = s.auth_ref {
                entry.insert("authRef".into(), serde_json::Value::String(aref));
            }
        }
        map.insert(s.name, serde_json::Value::Object(entry));
    }
    let root = serde_json::json!({ "mcpServers": map });
    serde_json::to_string_pretty(&root).map_err(|e| FlipError::Storage(e.to_string()))
}

/// Import Claude Desktop / Cursor `{"mcpServers": {...}}` JSON into `mcp_servers` table (§6.16B).
/// Preserves `${secret:NAME}` references; warns if any raw env value looks like a plaintext secret!
pub fn import_mcp_servers_json(store: &Store, raw_json: &str) -> FlipResult<(usize, Vec<String>)> {
    let val: serde_json::Value = serde_json::from_str(raw_json)
        .map_err(|e| FlipError::InvalidArgument(format!("invalid mcpServers JSON: {e}")))?;
    let servers_obj = val
        .get("mcpServers")
        .or_else(|| val.get("servers"))
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            FlipError::InvalidArgument("JSON must contain an 'mcpServers' or 'servers' object".into())
        })?;

    let mut count = 0usize;
    let mut warnings = Vec::new();
    for (name, cfg) in servers_obj {
        let Some(obj) = cfg.as_object() else {
            continue;
        };
        let url = obj
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let command = obj
            .get("command")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let transport = if url.is_some() {
            "streamable_http".to_string()
        } else {
            "stdio".to_string()
        };
        let args: Vec<String> = obj
            .get("args")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let mut env_refs = BTreeMap::new();
        if let Some(env_obj) = obj.get("env").and_then(|v| v.as_object()) {
            for (k, v) in env_obj {
                if let Some(vs) = v.as_str() {
                    let upper = k.to_ascii_uppercase();
                    if !vs.starts_with("${secret:")
                        && (upper.contains("KEY")
                            || upper.contains("TOKEN")
                            || upper.contains("SECRET")
                            || upper.contains("PASS"))
                    {
                        warnings.push(format!(
                            "Server '{name}' env '{k}' was NOT stored as plaintext; replaced with '${{secret:{k}}}' — save its value in Vault Secrets."
                        ));
                        env_refs.insert(k.clone(), format!("${{secret:{k}}}"));
                    } else {
                        env_refs.insert(k.clone(), vs.to_string());
                    }
                }
            }
        }
        let auth_ref = obj
            .get("authRef")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        store.save_mcp_server(&McpServerInput {
            id: None,
            name: name.clone(),
            transport,
            command,
            args,
            env_refs,
            url,
            auth_ref,
            enabled: false,
        })?;
        count += 1;
    }

    Ok((count, warnings))
}

fn extract_mcp_result_text(val: &serde_json::Value) -> (String, bool) {
    let is_err = val
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut parts: Vec<String> = Vec::new();
    if let Some(arr) = val.get("content").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(txt) = item.get("text").and_then(|v| v.as_str()) {
                parts.push(txt.to_string());
            } else if let Some(uri) = item.pointer("/resource/uri").and_then(|v| v.as_str()) {
                let body = item
                    .pointer("/resource/text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                parts.push(format!("[resource: {uri}]\n{body}"));
            } else {
                parts.push(item.to_string());
            }
        }
    }
    if parts.is_empty()
        && let Some(sc) = val.get("structuredContent")
        && !sc.is_null()
    {
        parts.push(serde_json::to_string_pretty(sc).unwrap_or_else(|_| sc.to_string()));
    }
    if parts.is_empty() {
        parts.push(serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string()));
    }
    (parts.join("\n"), is_err)
}

async fn post_loopback_streamable_http_rpc(
    url: &str,
    auth_header: Option<&Zeroizing<String>>,
    session_id: Option<&str>,
    payload: serde_json::Value,
    timeout_secs: u64,
) -> FlipResult<(serde_json::Value, Option<String>)> {
    let (authority, connect_host, port, path) = parse_loopback_streamable_http_url(url)?;
    if let Some(ah) = auth_header {
        validate_http_header_value("Authorization", ah.as_str())?;
    }

    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect((connect_host, port)),
    )
    .await
    .map_err(|_| FlipError::Cancelled("HTTP MCP connect timed out".into()))??;

    let body = serde_json::to_vec(&payload).unwrap_or_default();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(sid) = session_id
        && !sid.trim().is_empty()
        && validate_http_header_value("Mcp-Session-Id", sid).is_ok()
    {
        req.push_str(&format!("Mcp-Session-Id: {}\r\n", sid.trim()));
    }
    if let Some(ah) = auth_header {
        let raw = ah.as_str();
        let val = if raw.to_ascii_lowercase().starts_with("bearer ") {
            raw.to_string()
        } else {
            format!("Bearer {raw}")
        };
        req.push_str(&format!("Authorization: {val}\r\n"));
    }
    req.push_str("\r\n");
    let mut frame = req.into_bytes();
    frame.extend_from_slice(&body);
    stream.write_all(&frame).await?;
    stream.flush().await?;

    const MAX_RESP_BYTES: usize = 2 * 1024 * 1024;
    let mut resp = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(timeout_secs), async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if resp.len().saturating_add(n) > MAX_RESP_BYTES {
                return Err(std::io::Error::other(
                    "HTTP MCP response exceeded 2 MiB limit",
                ));
            }
            resp.extend_from_slice(&chunk[..n]);
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| {
        FlipError::Cancelled(format!(
            "HTTP MCP response read timed out ({timeout_secs}s)"
        ))
    })??;

    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| FlipError::Storage("malformed HTTP response".into()))?;
    let head = String::from_utf8_lossy(&resp[..split]);
    let resp_session_id = head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.eq_ignore_ascii_case("mcp-session-id") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        None
    });
    let status_code: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(FlipError::Storage(format!(
            "HTTP MCP endpoint returned HTTP {status_code}"
        )));
    }
    let body_slice = &resp[split + 4..];
    let val: serde_json::Value = match serde_json::from_slice(body_slice) {
        Ok(v) => v,
        Err(first_err) => {
            // Streamable HTTP servers may return `text/event-stream` (`data: {...}\n\n`).
            let text = String::from_utf8_lossy(body_slice);
            let sse_json = text
                .lines()
                .rev()
                .filter_map(|l| l.strip_prefix("data:").map(str::trim))
                .find_map(|d| serde_json::from_str::<serde_json::Value>(d).ok());
            sse_json.ok_or_else(|| FlipError::Storage(format!("invalid MCP HTTP JSON: {first_err}")))?
        }
    };
    if let Some(err_obj) = val.get("error") {
        let emsg = err_obj
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("JSON-RPC error");
        return Err(FlipError::Storage(format!("MCP JSON-RPC error: {emsg}")));
    }
    Ok((val, resp_session_id))
}

async fn connect_stdio_server(
    store: &Store,
    server: &McpServerRecord,
) -> FlipResult<rmcp::service::RunningService<rmcp::RoleClient, ClientConfig>> {
    let cmd_str = server
        .command
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| FlipError::InvalidArgument("stdio server missing command".into()))?;
    let args: Vec<String> = server
        .args_json
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default();
    let env_refs: BTreeMap<String, String> = server
        .env_refs_json
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default();

    let mut resolved_env: Vec<(String, Zeroizing<String>)> = Vec::new();
    for (k, v) in env_refs {
        let rv = resolve_secret_placeholders(store, &v)?;
        resolved_env.push((k, rv));
    }

    let cmd_owned = cmd_str.to_string();
    let cmd = CommandWrap::with_new(&cmd_owned, move |c| {
        c.args(&args);
        for (k, v) in &resolved_env {
            c.env(k, v.as_str());
        }
    });

    let transport = TokioChildProcess::new(cmd).map_err(|e| {
        FlipError::Io(std::io::Error::other(format!(
            "spawn stdio MCP server failed: {e}"
        )))
    })?;

    let client_cfg = ClientConfig::new(
        ClientCapabilities::default(),
        Implementation::new("flip", env!("CARGO_PKG_VERSION")),
    );

    tokio::time::timeout(Duration::from_secs(12), client_cfg.serve(transport))
        .await
        .map_err(|_| FlipError::Cancelled("MCP stdio initialize timed out (12s)".into()))?
        .map_err(|e| FlipError::Storage(format!("MCP stdio initialize failed: {e}")))
}

async fn list_tools_for_server(
    store: &Store,
    server: &McpServerRecord,
) -> FlipResult<Vec<ExternalMcpToolFull>> {
    match server.transport.as_str() {
        "stdio" => {
            let running = connect_stdio_server(store, server).await?;
            let tools_res = tokio::time::timeout(Duration::from_secs(10), running.list_tools(None))
                .await
                .map_err(|_| FlipError::Cancelled("MCP stdio tools/list timed out (10s)".into()))?
                .map_err(|e| FlipError::Storage(format!("MCP stdio tools/list failed: {e}")))?;
            let tools = tools_res
                .tools
                .into_iter()
                .map(|t| ExternalMcpToolFull {
                    server_id: server.id.clone(),
                    server_name: server.name.clone(),
                    tool_name: t.name.to_string(),
                    description: t.description.map(|d| d.to_string()),
                    input_schema: serde_json::Value::Object((*t.input_schema).clone()),
                    read_only_hint: t.annotations.as_ref().and_then(|a| a.read_only_hint),
                    destructive_hint: t.annotations.as_ref().and_then(|a| a.destructive_hint),
                })
                .collect();
            let _ = running.cancel().await;
            Ok(tools)
        }
        "streamable_http" => {
            let url = server
                .url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    FlipError::InvalidArgument("streamable_http server missing url".into())
                })?;
            let auth_header = if let Some(ref aref) = server.auth_ref {
                Some(resolve_secret_placeholders(store, aref)?)
            } else {
                None
            };
            let (_, mcp_sid) = post_loopback_streamable_http_rpc(
                url,
                auth_header.as_ref(),
                None,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": { "name": "flip", "version": env!("CARGO_PKG_VERSION") }
                    }
                }),
                10,
            )
            .await?;
            let (list_resp, _) = post_loopback_streamable_http_rpc(
                url,
                auth_header.as_ref(),
                mcp_sid.as_deref(),
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/list",
                    "params": {}
                }),
                10,
            )
            .await?;
            let tools_arr = list_resp
                .pointer("/result/tools")
                .and_then(|v| v.as_array())
                .or_else(|| list_resp.pointer("/result").and_then(|v| v.as_array()));
            let mut tools = Vec::new();
            if let Some(arr) = tools_arr {
                for t in arr {
                    if let Some(n) = t.get("name").and_then(|v| v.as_str()) {
                        tools.push(ExternalMcpToolFull {
                            server_id: server.id.clone(),
                            server_name: server.name.clone(),
                            tool_name: n.to_string(),
                            description: t
                                .get("description")
                                .and_then(|v| v.as_str())
                                .map(str::to_string),
                            input_schema: t
                                .get("inputSchema")
                                .cloned()
                                .unwrap_or_else(|| serde_json::json!({"type": "object"})),
                            read_only_hint: t
                                .pointer("/annotations/readOnlyHint")
                                .and_then(|v| v.as_bool()),
                            destructive_hint: t
                                .pointer("/annotations/destructiveHint")
                                .and_then(|v| v.as_bool()),
                        });
                    }
                }
            }
            Ok(tools)
        }
        other => Err(FlipError::InvalidArgument(format!(
            "unsupported MCP transport '{other}'"
        ))),
    }
}

/// Discover tools exposed by all currently enabled external MCP servers.
/// Per-server failures are returned in `errors` rather than aborting other servers.
pub async fn list_enabled_external_mcp_tools(store: &Store) -> FlipResult<ExternalMcpToolListResult> {
    let enabled_servers: Vec<McpServerRecord> = store
        .list_mcp_servers()?
        .into_iter()
        .filter(|s| s.enabled)
        .collect();

    let mut tools = Vec::new();
    let mut errors = Vec::new();
    for server in enabled_servers {
        match list_tools_for_server(store, &server).await {
            Ok(mut server_tools) => tools.append(&mut server_tools),
            Err(err) => errors.push(format!("{}: {}", server.name, err)),
        }
    }
    Ok(ExternalMcpToolListResult { tools, errors })
}

/// Execute a single tool on an enabled external MCP server with bounded timeout and output size.
/// Callers MUST obtain explicit human confirmation before invoking this function.
pub async fn call_external_mcp_tool(
    store: &Store,
    server_id: &str,
    tool_name: &str,
    arguments: serde_json::Value,
) -> FlipResult<ExternalMcpToolCallResult> {
    let tool_trimmed = tool_name.trim();
    if tool_trimmed.is_empty() {
        return Err(FlipError::InvalidArgument("tool_name must not be empty".into()));
    }
    let server = store
        .list_mcp_servers()?
        .into_iter()
        .find(|s| s.id == server_id)
        .ok_or_else(|| FlipError::NotFound(format!("MCP server not found: {server_id}")))?;
    if !server.enabled {
        return Err(FlipError::Constraint(format!(
            "MCP server '{}' is disabled; enable it in Settings -> MCP first",
            server.name
        )));
    }

    let args_obj = match arguments {
        serde_json::Value::Object(map) => map,
        serde_json::Value::Null => serde_json::Map::new(),
        _ => {
            return Err(FlipError::InvalidArgument(
                "MCP tool arguments must be a JSON object".into(),
            ));
        }
    };

    let started = Instant::now();
    let (raw_text, is_error) = match server.transport.as_str() {
        "stdio" => {
            let running = connect_stdio_server(store, &server).await?;
            let params = CallToolRequestParams::new(tool_trimmed.to_string())
                .with_arguments(args_obj);
            let res = tokio::time::timeout(Duration::from_secs(30), running.call_tool(params))
                .await
                .map_err(|_| FlipError::Cancelled("MCP stdio tools/call timed out (30s)".into()))?
                .map_err(|e| FlipError::Storage(format!("MCP stdio tools/call failed: {e}")))?;
            let _ = running.cancel().await;
            let as_val = serde_json::to_value(&res)
                .map_err(|e| FlipError::Storage(format!("serialize CallToolResult failed: {e}")))?;
            extract_mcp_result_text(&as_val)
        }
        "streamable_http" => {
            let url = server
                .url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    FlipError::InvalidArgument("streamable_http server missing url".into())
                })?;
            let auth_header = if let Some(ref aref) = server.auth_ref {
                Some(resolve_secret_placeholders(store, aref)?)
            } else {
                None
            };
            let (_, mcp_sid) = post_loopback_streamable_http_rpc(
                url,
                auth_header.as_ref(),
                None,
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": { "name": "flip", "version": env!("CARGO_PKG_VERSION") }
                    }
                }),
                10,
            )
            .await?;
            let (resp, _) = post_loopback_streamable_http_rpc(
                url,
                auth_header.as_ref(),
                mcp_sid.as_deref(),
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": tool_trimmed,
                        "arguments": serde_json::Value::Object(args_obj)
                    }
                }),
                30,
            )
            .await?;
            let result_val = resp.get("result").unwrap_or(&resp);
            extract_mcp_result_text(result_val)
        }
        other => {
            return Err(FlipError::InvalidArgument(format!(
                "unsupported MCP transport '{other}'"
            )));
        }
    };

    // Redact sensitive material BEFORE applying the 128 KiB byte truncation so multi-line
    // secrets (e.g. PEM private keys or tokens crossing the truncation boundary) are never sliced open.
    let redaction = crate::redact::redact_text(&raw_text, &[]);
    let (mut output_text, truncated) = crate::redact::truncate_preserving_redaction(
        &redaction.redacted_text,
        MAX_EXTERNAL_TOOL_RESULT_BYTES,
    );
    if truncated {
        output_text.push_str("…[truncated]");
    }
    Ok(ExternalMcpToolCallResult {
        server_id: server.id,
        server_name: server.name,
        tool_name: tool_trimmed.to_string(),
        is_error,
        output_text,
        truncated,
        redacted: redaction.had_secrets,
        latency_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    fn test_store() -> (Store, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("flip-mcp-client-test-{}", uuid::Uuid::now_v7()));
        let paths = crate::paths::FlipPaths::from_data_dir(dir.clone());
        let store = Store::open(
            &paths,
            Arc::new(crate::keychain::InMemoryKeychain::default()),
        )
        .expect("open temp store");
        (store, dir)
    }

    fn make_record(url: Option<String>, auth_ref: Option<String>) -> McpServerRecord {
        McpServerRecord {
            id: "srv-test".into(),
            name: "test-http".into(),
            transport: "streamable_http".into(),
            command: None,
            args_json: None,
            env_refs_json: None,
            url,
            auth_ref,
            enabled: true,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn save_mcp_server_rejects_crlf_in_urls_and_auth_ref() {
        let (store, dir) = test_store();

        let bad_loopback = McpServerInput {
            id: None,
            name: "bad-loopback".into(),
            transport: "streamable_http".into(),
            command: None,
            args: vec![],
            env_refs: BTreeMap::new(),
            url: Some(
                "http://127.0.0.1:9999/mcp HTTP/1.1\r\nX-Injected-Marker: flip-crlf-mcp-url\r\nX-Trail: "
                    .into(),
            ),
            auth_ref: None,
            enabled: true,
        };
        assert!(matches!(
            store.save_mcp_server(&bad_loopback),
            Err(FlipError::InvalidArgument(_))
        ));

        let bad_https = McpServerInput {
            id: None,
            name: "bad-https".into(),
            transport: "streamable_http".into(),
            command: None,
            args: vec![],
            env_refs: BTreeMap::new(),
            url: Some("https://mcp.example.com/rpc\r\n".into()),
            auth_ref: None,
            enabled: true,
        };
        assert!(matches!(
            store.save_mcp_server(&bad_https),
            Err(FlipError::InvalidArgument(_))
        ));

        let bad_auth = McpServerInput {
            id: None,
            name: "bad-auth".into(),
            transport: "streamable_http".into(),
            command: None,
            args: vec![],
            env_refs: BTreeMap::new(),
            url: Some("http://127.0.0.1:9999/mcp".into()),
            auth_ref: Some("tok\r\nX-Injected-Marker: flip-crlf-mcp-auth".into()),
            enabled: true,
        };
        assert!(matches!(
            store.save_mcp_server(&bad_auth),
            Err(FlipError::InvalidArgument(_))
        ));

        // Valid loopback URL (percent-encoded path) and valid Bearer auth_ref succeed
        let good = McpServerInput {
            id: None,
            name: "good-loopback".into(),
            transport: "streamable_http".into(),
            command: None,
            args: vec![],
            env_refs: BTreeMap::new(),
            url: Some("http://[::1]:9999/mcp%20v1?mode=rpc".into()),
            auth_ref: Some("Bearer ${secret:MY_TOKEN}".into()),
            enabled: true,
        };
        assert!(store.save_mcp_server(&good).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn streamable_http_rejects_crlf_url_and_auth_before_connecting() {
        let (store, dir) = test_store();
        store
            .set_secret("NEWLINE_TOKEN", b"secret-token\r\nX-Injected-Marker: from-vault")
            .expect("store secret");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted);
        let server_task = tokio::spawn(async move {
            while let Ok((_sock, _)) = listener.accept().await {
                accepted_bg.fetch_add(1, Ordering::SeqCst);
            }
        });

        let bad_url = format!(
            "http://127.0.0.1:{port}/mcp HTTP/1.1\r\nX-Injected-Marker: flip-crlf-mcp-url\r\nX-Trail: "
        );
        let good_url = format!("http://127.0.0.1:{port}/mcp");

        // 1. health_check_streamable_http rejects CRLF URL path
        let rec_bad_url = make_record(Some(bad_url.clone()), None);
        assert!(matches!(
            health_check_streamable_http(&store, &rec_bad_url).await,
            Err(FlipError::InvalidArgument(_))
        ));

        // 2. health_check_streamable_http rejects CRLF auth_ref
        let rec_bad_auth = make_record(
            Some(good_url.clone()),
            Some("tok\r\nX-Injected-Marker: flip-crlf-mcp-auth".into()),
        );
        assert!(matches!(
            health_check_streamable_http(&store, &rec_bad_auth).await,
            Err(FlipError::InvalidArgument(_))
        ));

        // 3. health_check_streamable_http rejects resolved vault secret with CRLF
        let rec_bad_vault = make_record(
            Some(good_url.clone()),
            Some("Bearer ${secret:NEWLINE_TOKEN}".into()),
        );
        assert!(matches!(
            health_check_streamable_http(&store, &rec_bad_vault).await,
            Err(FlipError::InvalidArgument(_))
        ));

        // 4. post_loopback_streamable_http_rpc rejects CRLF URL path and CRLF auth header
        let payload = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
        assert!(matches!(
            post_loopback_streamable_http_rpc(&bad_url, None, None, payload.clone(), 5).await,
            Err(FlipError::InvalidArgument(_))
        ));
        let bad_auth_val = Zeroizing::new("tok\r\nX-Injected-Marker: flip-crlf-mcp-auth".into());
        assert!(matches!(
            post_loopback_streamable_http_rpc(
                &good_url,
                Some(&bad_auth_val),
                None,
                payload,
                5,
            )
            .await,
            Err(FlipError::InvalidArgument(_))
        ));

        tokio::time::sleep(Duration::from_millis(50)).await;
        server_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "malicious requests must fail closed before opening any TCP connection"
        );
    }

    #[tokio::test]
    async fn streamable_http_allows_valid_percent_encoded_path_and_bearer_token() {
        let (store, dir) = test_store();
        store
            .set_secret("GOOD_TOKEN", b"valid-token-123")
            .expect("store secret");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.starts_with("POST /mcp%20v1?mode=rpc HTTP/1.1\r\n"));
                assert!(req.contains("Authorization: Bearer valid-token-123\r\n"));
                let body = if req.contains("\"initialize\"") {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"mock","version":"1.0"}}}"#
                } else {
                    r#"{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"ping","description":"ok"}]}}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let rec = make_record(
            Some(format!("http://127.0.0.1:{port}/mcp%20v1?mode=rpc")),
            Some("Bearer ${secret:GOOD_TOKEN}".into()),
        );
        let (name, ver, tools) = health_check_streamable_http(&store, &rec)
            .await
            .expect("valid loopback MCP health check should succeed");
        assert_eq!(name.as_deref(), Some("mock"));
        assert_eq!(ver.as_deref(), Some("1.0"));
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "ping");

        server_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
