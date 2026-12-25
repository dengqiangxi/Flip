use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, ClientCapabilities, ClientConfig, Implementation};
use rmcp::transport::child_process::{TokioChildProcess, process_wrap::tokio::CommandWrap};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

use crate::error::{FlipError, FlipResult};
use crate::http_client::{SseParser, client_for_url, read_response_bytes_bounded};
use crate::mcp::store::McpServerInput;
use crate::store::{McpServerRecord, Store};

pub const MAX_EXTERNAL_TOOL_RESULT_BYTES: usize = 128 * 1024;
const MCP_POOL_IDLE_TTL: Duration = Duration::from_secs(300);
const MCP_TOOL_CACHE_TTL: Duration = Duration::from_secs(60);

type StdioRunningService = rmcp::service::RunningService<rmcp::RoleClient, ClientConfig>;

struct PooledStdioEntry {
    fingerprint: String,
    service: Arc<StdioRunningService>,
    last_used: Instant,
}

struct PooledHttpSessionEntry {
    fingerprint: String,
    session_id: Option<String>,
    last_used: Instant,
}

struct CachedToolListEntry {
    fingerprint: String,
    tools: Vec<ExternalMcpToolFull>,
    cached_at: Instant,
}

/// Long-lived connection & schema cache pool for external MCP servers (stdio + Streamable HTTP).
///
/// Reuses warm stdio child processes and HTTP `Mcp-Session-Id` handles across discovery and tool
/// calls (300s idle TTL, 60s tool-schema cache TTL) and cleans up all child processes on shutdown.
pub struct McpClientPool {
    stdio: AsyncMutex<HashMap<String, PooledStdioEntry>>,
    http_sessions: AsyncMutex<HashMap<String, PooledHttpSessionEntry>>,
    tool_cache: AsyncMutex<HashMap<String, CachedToolListEntry>>,
}

impl Default for McpClientPool {
    fn default() -> Self {
        Self::new()
    }
}

impl McpClientPool {
    pub fn new() -> Self {
        Self {
            stdio: AsyncMutex::new(HashMap::new()),
            http_sessions: AsyncMutex::new(HashMap::new()),
            tool_cache: AsyncMutex::new(HashMap::new()),
        }
    }

    pub async fn get_cached_tools(
        &self,
        server_id: &str,
        fingerprint: &str,
    ) -> Option<Vec<ExternalMcpToolFull>> {
        let mut cache = self.tool_cache.lock().await;
        if let Some(entry) = cache.get(server_id) {
            if entry.fingerprint == fingerprint && entry.cached_at.elapsed() < MCP_TOOL_CACHE_TTL {
                return Some(entry.tools.clone());
            }
            cache.remove(server_id);
        }
        None
    }

    pub async fn put_cached_tools(
        &self,
        server_id: &str,
        fingerprint: &str,
        tools: Vec<ExternalMcpToolFull>,
    ) {
        let mut cache = self.tool_cache.lock().await;
        cache.insert(
            server_id.to_string(),
            CachedToolListEntry {
                fingerprint: fingerprint.to_string(),
                tools,
                cached_at: Instant::now(),
            },
        );
    }

    pub async fn get_http_session_id(&self, server_id: &str, fingerprint: &str) -> Option<String> {
        let mut map = self.http_sessions.lock().await;
        if let Some(entry) = map.get_mut(server_id) {
            if entry.fingerprint == fingerprint && entry.last_used.elapsed() < MCP_POOL_IDLE_TTL {
                entry.last_used = Instant::now();
                return entry.session_id.clone();
            }
            map.remove(server_id);
        }
        None
    }

    pub async fn put_http_session_id(
        &self,
        server_id: &str,
        fingerprint: &str,
        session_id: Option<String>,
    ) {
        let mut map = self.http_sessions.lock().await;
        map.insert(
            server_id.to_string(),
            PooledHttpSessionEntry {
                fingerprint: fingerprint.to_string(),
                session_id,
                last_used: Instant::now(),
            },
        );
    }

    pub async fn get_or_connect_stdio(
        &self,
        server_id: &str,
        fingerprint: &str,
        cmd_str: &str,
        args: &[String],
        resolved_env: &[(String, Zeroizing<String>)],
    ) -> FlipResult<Arc<StdioRunningService>> {
        self.evict_expired().await;
        {
            let mut map = self.stdio.lock().await;
            if let Some(entry) = map.get_mut(server_id) {
                if entry.fingerprint == fingerprint
                    && entry.last_used.elapsed() < MCP_POOL_IDLE_TTL
                    && !entry.service.is_closed()
                {
                    entry.last_used = Instant::now();
                    return Ok(Arc::clone(&entry.service));
                }
                if let Some(old) = map.remove(server_id)
                    && let Ok(svc) = Arc::try_unwrap(old.service)
                {
                    let _ = svc.cancel().await;
                }
            }
        }

        let running = Arc::new(connect_stdio_server_raw(cmd_str, args, resolved_env).await?);
        let mut map = self.stdio.lock().await;
        map.insert(
            server_id.to_string(),
            PooledStdioEntry {
                fingerprint: fingerprint.to_string(),
                service: Arc::clone(&running),
                last_used: Instant::now(),
            },
        );
        Ok(running)
    }

    pub async fn invalidate_server(&self, server_id: &str) {
        self.tool_cache.lock().await.remove(server_id);
        self.http_sessions.lock().await.remove(server_id);
        let removed = self.stdio.lock().await.remove(server_id);
        if let Some(entry) = removed
            && let Ok(svc) = Arc::try_unwrap(entry.service)
        {
            let _ = tokio::time::timeout(Duration::from_secs(2), svc.cancel()).await;
        }
    }

    pub async fn evict_expired(&self) {
        let expired: Vec<PooledStdioEntry> = {
            let mut map = self.stdio.lock().await;
            let keys: Vec<String> = map
                .iter()
                .filter(|(_, e)| {
                    e.last_used.elapsed() >= MCP_POOL_IDLE_TTL || e.service.is_closed()
                })
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter().filter_map(|k| map.remove(&k)).collect()
        };
        for entry in expired {
            if let Ok(svc) = Arc::try_unwrap(entry.service) {
                let _ = tokio::time::timeout(Duration::from_secs(2), svc.cancel()).await;
            }
        }
        self.http_sessions
            .lock()
            .await
            .retain(|_, e| e.last_used.elapsed() < MCP_POOL_IDLE_TTL);
        self.tool_cache
            .lock()
            .await
            .retain(|_, e| e.cached_at.elapsed() < MCP_TOOL_CACHE_TTL);
    }

    pub async fn shutdown_all(&self) {
        self.tool_cache.lock().await.clear();
        self.http_sessions.lock().await.clear();
        let all: Vec<PooledStdioEntry> = self.stdio.lock().await.drain().map(|(_, v)| v).collect();
        for entry in all {
            if let Ok(svc) = Arc::try_unwrap(entry.service) {
                let _ = tokio::time::timeout(Duration::from_secs(2), svc.cancel()).await;
            }
        }
    }
}

pub fn shared_mcp_client_pool() -> &'static McpClientPool {
    static POOL: OnceLock<McpClientPool> = OnceLock::new();
    POOL.get_or_init(McpClientPool::new)
}

pub async fn shutdown_mcp_client_pool() {
    shared_mcp_client_pool().shutdown_all().await;
}

fn server_config_fingerprint(
    server: &McpServerRecord,
    resolved_secret_material: Option<&str>,
) -> String {
    let mut h = Sha256::new();
    h.update(server.transport.as_bytes());
    h.update(b"|");
    h.update(server.command.as_deref().unwrap_or("").as_bytes());
    h.update(b"|");
    h.update(server.args_json.as_deref().unwrap_or("").as_bytes());
    h.update(b"|");
    h.update(server.env_refs_json.as_deref().unwrap_or("").as_bytes());
    h.update(b"|");
    h.update(server.url.as_deref().unwrap_or("").as_bytes());
    h.update(b"|");
    h.update(server.auth_ref.as_deref().unwrap_or("").as_bytes());
    h.update(b"|");
    if let Some(sec) = resolved_secret_material {
        h.update(Sha256::digest(sec.as_bytes()));
    }
    data_encoding::HEXLOWER.encode(&h.finalize())
}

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
            FlipError::NotFound(format!(
                "referenced secret '${{secret:{name}}}' not found in vault"
            ))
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
    // Always invalidate stale pooled session / tool cache when explicitly health-checking.
    shared_mcp_client_pool().invalidate_server(&server.id).await;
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

    let transport = TokioChildProcess::new(cmd).map_err(|e| {
        FlipError::Io(std::io::Error::other(format!(
            "spawn stdio MCP server failed: {e}"
        )))
    })?;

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
    if !path.starts_with('/') || path.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(FlipError::InvalidArgument(
            "invalid HTTP request path: contains whitespace or control characters".into(),
        ));
    }
    Ok(())
}

fn validate_http_header_value(field_name: &str, value: &str) -> FlipResult<()> {
    if value.chars().any(char::is_control) {
        return Err(FlipError::InvalidArgument(format!(
            "invalid HTTP {field_name} header value: contains control characters or line breaks"
        )));
    }
    Ok(())
}

fn validate_streamable_http_url(url: &str) -> FlipResult<String> {
    if url.chars().any(char::is_control) {
        return Err(FlipError::InvalidArgument(
            "streamable_http server url must not contain control characters or line breaks".into(),
        ));
    }
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(FlipError::InvalidArgument(
            "streamable_http server missing url".into(),
        ));
    }
    let is_https = trimmed.starts_with("https://");
    let is_loopback_http = crate::mcp::is_strict_loopback_http_url(trimmed);
    if !is_https && !is_loopback_http {
        return Err(FlipError::InvalidArgument(
            "streamable_http MCP servers require https:// (or loopback http://127.0.0.1 / localhost / [::1])"
                .into(),
        ));
    }
    let rest = if is_https {
        &trimmed["https://".len()..]
    } else {
        &trimmed["http://".len()..]
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(FlipError::InvalidArgument(format!(
            "streamable_http URL missing host: '{trimmed}'"
        )));
    }
    validate_http_header_value("Host", authority)?;
    validate_http_request_path(path)?;
    Ok(trimmed.to_string())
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
    let url = validate_streamable_http_url(raw_url)?;

    let auth_header = if let Some(ref aref) = server.auth_ref {
        let resolved = resolve_secret_placeholders(store, aref)?;
        validate_http_header_value("Authorization", resolved.as_str())?;
        Some(resolved)
    } else {
        None
    };

    let (init_resp, mcp_sid) = post_streamable_http_rpc(
        &url,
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
    let rname = init_resp
        .pointer("/result/serverInfo/name")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let rver = init_resp
        .pointer("/result/serverInfo/version")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let (list_resp, _) = post_streamable_http_rpc(
        &url,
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

    let fp = server_config_fingerprint(server, auth_header.as_ref().map(|z| z.as_str()));
    shared_mcp_client_pool()
        .put_http_session_id(&server.id, &fp, mcp_sid)
        .await;

    Ok((rname, rver, tools))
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
            FlipError::InvalidArgument(
                "JSON must contain an 'mcpServers' or 'servers' object".into(),
            )
        })?;

    let mut count = 0usize;
    let mut warnings = Vec::new();
    for (name, cfg) in servers_obj {
        let Some(obj) = cfg.as_object() else {
            continue;
        };
        let url = obj.get("url").and_then(|v| v.as_str()).map(str::to_string);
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

fn parse_streamable_http_json_or_sse(body_slice: &[u8]) -> FlipResult<serde_json::Value> {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body_slice) {
        return Ok(v);
    }
    // Streamable HTTP servers may return multi-line `text/event-stream` (`data: ...\n\n`).
    let mut parser = SseParser::new();
    let mut events = parser.push(body_slice);
    events.extend(parser.finish());
    let sse_json = events
        .into_iter()
        .rev()
        .find_map(|ev| serde_json::from_str::<serde_json::Value>(ev.data.trim()).ok());
    sse_json.ok_or_else(|| {
        FlipError::Storage("invalid MCP HTTP response (neither JSON nor SSE JSON-RPC frame)".into())
    })
}

async fn post_streamable_http_rpc(
    url: &str,
    auth_header: Option<&Zeroizing<String>>,
    session_id: Option<&str>,
    payload: serde_json::Value,
    timeout_secs: u64,
) -> FlipResult<(serde_json::Value, Option<String>)> {
    let valid_url = validate_streamable_http_url(url)?;
    if let Some(ah) = auth_header {
        validate_http_header_value("Authorization", ah.as_str())?;
    }

    let client = client_for_url(&valid_url)?;
    let mut req = client
        .post(&valid_url)
        .timeout(Duration::from_secs(timeout_secs))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .json(&payload);

    if let Some(sid) = session_id
        && !sid.trim().is_empty()
        && validate_http_header_value("Mcp-Session-Id", sid).is_ok()
    {
        req = req.header("Mcp-Session-Id", sid.trim());
    }
    if let Some(ah) = auth_header {
        let raw = ah.as_str();
        let val = if raw.to_ascii_lowercase().starts_with("bearer ") {
            raw.to_string()
        } else {
            format!("Bearer {raw}")
        };
        req = req.header("Authorization", val);
    }

    let resp = tokio::time::timeout(Duration::from_secs(timeout_secs), req.send())
        .await
        .map_err(|_| FlipError::Cancelled(format!("HTTP MCP request timed out ({timeout_secs}s)")))?
        .map_err(|e| FlipError::Storage(format!("HTTP MCP request failed: {e}")))?;

    let status_code = resp.status().as_u16();
    let resp_session_id = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if !(200..300).contains(&status_code) {
        return Err(FlipError::Storage(format!(
            "HTTP MCP endpoint returned HTTP {status_code}"
        )));
    }

    const MAX_RESP_BYTES: usize = 2 * 1024 * 1024;
    let body = tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        read_response_bytes_bounded(resp, MAX_RESP_BYTES, "HTTP MCP"),
    )
    .await
    .map_err(|_| {
        FlipError::Cancelled(format!(
            "HTTP MCP response read timed out ({timeout_secs}s)"
        ))
    })??;

    let val = parse_streamable_http_json_or_sse(&body)?;
    if let Some(err_obj) = val.get("error") {
        let emsg = err_obj
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("JSON-RPC error");
        return Err(FlipError::Storage(format!("MCP JSON-RPC error: {emsg}")));
    }
    Ok((val, resp_session_id))
}

async fn connect_stdio_server_raw(
    cmd_str: &str,
    args: &[String],
    resolved_env: &[(String, Zeroizing<String>)],
) -> FlipResult<StdioRunningService> {
    let cmd_owned = cmd_str.to_string();
    let args_owned = args.to_vec();
    let env_owned: Vec<(String, String)> = resolved_env
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().to_string()))
        .collect();
    let cmd = CommandWrap::with_new(&cmd_owned, move |c| {
        c.args(&args_owned);
        for (k, v) in &env_owned {
            c.env(k, v);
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

enum PreparedServerTransport {
    Stdio {
        cmd: String,
        args: Vec<String>,
        env: Vec<(String, Zeroizing<String>)>,
        fingerprint: String,
    },
    StreamableHttp {
        url: String,
        auth_header: Option<Zeroizing<String>>,
        fingerprint: String,
    },
}

fn prepare_server_transport(
    store: &Store,
    server: &McpServerRecord,
) -> FlipResult<PreparedServerTransport> {
    match server.transport.as_str() {
        "stdio" => {
            let cmd = server
                .command
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| FlipError::InvalidArgument("stdio server missing command".into()))?
                .to_string();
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
            let mut env = Vec::new();
            let mut env_secret_concat = Zeroizing::new(String::new());
            for (k, v) in env_refs {
                let rv = resolve_secret_placeholders(store, &v)?;
                env_secret_concat.push_str(&k);
                env_secret_concat.push('=');
                env_secret_concat.push_str(rv.as_str());
                env_secret_concat.push('\n');
                env.push((k, rv));
            }
            let fingerprint = server_config_fingerprint(server, Some(env_secret_concat.as_str()));
            Ok(PreparedServerTransport::Stdio {
                cmd,
                args,
                env,
                fingerprint,
            })
        }
        "streamable_http" => {
            let raw_url = server
                .url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    FlipError::InvalidArgument("streamable_http server missing url".into())
                })?;
            let url = validate_streamable_http_url(raw_url)?;
            let auth_header = if let Some(ref aref) = server.auth_ref {
                let resolved = resolve_secret_placeholders(store, aref)?;
                validate_http_header_value("Authorization", resolved.as_str())?;
                Some(resolved)
            } else {
                None
            };
            let fingerprint =
                server_config_fingerprint(server, auth_header.as_ref().map(|z| z.as_str()));
            Ok(PreparedServerTransport::StreamableHttp {
                url,
                auth_header,
                fingerprint,
            })
        }
        other => Err(FlipError::InvalidArgument(format!(
            "unsupported MCP transport '{other}'"
        ))),
    }
}

async fn ensure_http_session_id(
    pool: &McpClientPool,
    server_id: &str,
    fingerprint: &str,
    url: &str,
    auth_header: Option<&Zeroizing<String>>,
) -> FlipResult<Option<String>> {
    if let Some(sid) = pool.get_http_session_id(server_id, fingerprint).await {
        return Ok(Some(sid));
    }
    let (_, mcp_sid) = post_streamable_http_rpc(
        url,
        auth_header,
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
    pool.put_http_session_id(server_id, fingerprint, mcp_sid.clone())
        .await;
    Ok(mcp_sid)
}

async fn list_tools_for_prepared(
    pool: &McpClientPool,
    server_id: &str,
    server_name: &str,
    prepared: PreparedServerTransport,
) -> FlipResult<Vec<ExternalMcpToolFull>> {
    match prepared {
        PreparedServerTransport::Stdio {
            cmd,
            args,
            env,
            fingerprint,
        } => {
            if let Some(cached) = pool.get_cached_tools(server_id, &fingerprint).await {
                return Ok(cached);
            }
            let running = pool
                .get_or_connect_stdio(server_id, &fingerprint, &cmd, &args, &env)
                .await?;
            let list_attempt =
                tokio::time::timeout(Duration::from_secs(10), running.list_tools(None))
                    .await
                    .map_err(|_| {
                        FlipError::Cancelled("MCP stdio tools/list timed out (10s)".into())
                    })?
                    .map_err(|e| FlipError::Storage(format!("MCP stdio tools/list failed: {e}")));
            let tools_res = match list_attempt {
                Ok(r) => r,
                Err(_) => {
                    // Retry once with a fresh process in case the pooled child exited.
                    pool.invalidate_server(server_id).await;
                    let fresh = pool
                        .get_or_connect_stdio(server_id, &fingerprint, &cmd, &args, &env)
                        .await?;
                    tokio::time::timeout(Duration::from_secs(10), fresh.list_tools(None))
                        .await
                        .map_err(|_| {
                            FlipError::Cancelled("MCP stdio tools/list timed out (10s)".into())
                        })?
                        .map_err(|e| {
                            FlipError::Storage(format!("MCP stdio tools/list failed: {e}"))
                        })?
                }
            };
            let tools: Vec<ExternalMcpToolFull> = tools_res
                .tools
                .into_iter()
                .map(|t| ExternalMcpToolFull {
                    server_id: server_id.to_string(),
                    server_name: server_name.to_string(),
                    tool_name: t.name.to_string(),
                    description: t.description.map(|d| d.to_string()),
                    input_schema: serde_json::Value::Object((*t.input_schema).clone()),
                    read_only_hint: t.annotations.as_ref().and_then(|a| a.read_only_hint),
                    destructive_hint: t.annotations.as_ref().and_then(|a| a.destructive_hint),
                })
                .collect();
            pool.put_cached_tools(server_id, &fingerprint, tools.clone())
                .await;
            Ok(tools)
        }
        PreparedServerTransport::StreamableHttp {
            url,
            auth_header,
            fingerprint,
        } => {
            if let Some(cached) = pool.get_cached_tools(server_id, &fingerprint).await {
                return Ok(cached);
            }
            let mcp_sid =
                ensure_http_session_id(pool, server_id, &fingerprint, &url, auth_header.as_ref())
                    .await?;
            let list_payload = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            });
            let (list_resp, next_sid) = match post_streamable_http_rpc(
                &url,
                auth_header.as_ref(),
                mcp_sid.as_deref(),
                list_payload.clone(),
                10,
            )
            .await
            {
                Ok(r) => r,
                Err(_) if mcp_sid.is_some() => {
                    // Pooled session may have expired on server: re-initialize once.
                    pool.invalidate_server(server_id).await;
                    let fresh_sid = ensure_http_session_id(
                        pool,
                        server_id,
                        &fingerprint,
                        &url,
                        auth_header.as_ref(),
                    )
                    .await?;
                    post_streamable_http_rpc(
                        &url,
                        auth_header.as_ref(),
                        fresh_sid.as_deref(),
                        list_payload,
                        10,
                    )
                    .await?
                }
                Err(e) => return Err(e),
            };
            if next_sid.is_some() {
                pool.put_http_session_id(server_id, &fingerprint, next_sid)
                    .await;
            }
            let tools_arr = list_resp
                .pointer("/result/tools")
                .and_then(|v| v.as_array())
                .or_else(|| list_resp.pointer("/result").and_then(|v| v.as_array()));
            let mut tools = Vec::new();
            if let Some(arr) = tools_arr {
                for t in arr {
                    if let Some(n) = t.get("name").and_then(|v| v.as_str()) {
                        tools.push(ExternalMcpToolFull {
                            server_id: server_id.to_string(),
                            server_name: server_name.to_string(),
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
            pool.put_cached_tools(server_id, &fingerprint, tools.clone())
                .await;
            Ok(tools)
        }
    }
}

/// Discover tools exposed by all currently enabled external MCP servers concurrently,
/// reusing warm pooled sessions and cached tool schemas.
/// Per-server failures are returned in `errors` rather than aborting other servers.
pub async fn list_enabled_external_mcp_tools(
    store: &Store,
) -> FlipResult<ExternalMcpToolListResult> {
    let enabled_servers: Vec<McpServerRecord> = store
        .list_mcp_servers()?
        .into_iter()
        .filter(|s| s.enabled)
        .collect();

    let mut tools = Vec::new();
    let mut errors = Vec::new();
    let mut set = tokio::task::JoinSet::new();

    for (idx, server) in enabled_servers.into_iter().enumerate() {
        let server_name = server.name.clone();
        let server_id = server.id.clone();
        match prepare_server_transport(store, &server) {
            Ok(prepared) => {
                set.spawn(async move {
                    let res = list_tools_for_prepared(
                        shared_mcp_client_pool(),
                        &server_id,
                        &server_name,
                        prepared,
                    )
                    .await;
                    (idx, server_name, res)
                });
            }
            Err(err) => {
                errors.push(format!("{server_name}: {err}"));
            }
        }
    }

    let mut ordered_results: Vec<(usize, String, FlipResult<Vec<ExternalMcpToolFull>>)> =
        Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            ordered_results.push(item);
        }
    }
    ordered_results.sort_by_key(|(idx, _, _)| *idx);
    for (_, server_name, res) in ordered_results {
        match res {
            Ok(mut server_tools) => tools.append(&mut server_tools),
            Err(err) => errors.push(format!("{server_name}: {err}")),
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
        return Err(FlipError::InvalidArgument(
            "tool_name must not be empty".into(),
        ));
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
    let pool = shared_mcp_client_pool();
    let prepared = prepare_server_transport(store, &server)?;
    let (raw_text, is_error) = match prepared {
        PreparedServerTransport::Stdio {
            cmd,
            args,
            env,
            fingerprint,
        } => {
            let running = pool
                .get_or_connect_stdio(&server.id, &fingerprint, &cmd, &args, &env)
                .await?;
            let params = CallToolRequestParams::new(tool_trimmed.to_string())
                .with_arguments(args_obj.clone());
            let first = tokio::time::timeout(Duration::from_secs(30), running.call_tool(params))
                .await
                .map_err(|_| FlipError::Cancelled("MCP stdio tools/call timed out (30s)".into()))?
                .map_err(|e| FlipError::Storage(format!("MCP stdio tools/call failed: {e}")));
            let res = match first {
                Ok(r) => r,
                Err(_) => {
                    pool.invalidate_server(&server.id).await;
                    let fresh = pool
                        .get_or_connect_stdio(&server.id, &fingerprint, &cmd, &args, &env)
                        .await?;
                    let retry_params = CallToolRequestParams::new(tool_trimmed.to_string())
                        .with_arguments(args_obj);
                    tokio::time::timeout(Duration::from_secs(30), fresh.call_tool(retry_params))
                        .await
                        .map_err(|_| {
                            FlipError::Cancelled("MCP stdio tools/call timed out (30s)".into())
                        })?
                        .map_err(|e| {
                            FlipError::Storage(format!("MCP stdio tools/call failed: {e}"))
                        })?
                }
            };
            let as_val = serde_json::to_value(&res)
                .map_err(|e| FlipError::Storage(format!("serialize CallToolResult failed: {e}")))?;
            extract_mcp_result_text(&as_val)
        }
        PreparedServerTransport::StreamableHttp {
            url,
            auth_header,
            fingerprint,
        } => {
            let mcp_sid =
                ensure_http_session_id(pool, &server.id, &fingerprint, &url, auth_header.as_ref())
                    .await?;
            let call_payload = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": tool_trimmed,
                    "arguments": serde_json::Value::Object(args_obj)
                }
            });
            let (resp, next_sid) = match post_streamable_http_rpc(
                &url,
                auth_header.as_ref(),
                mcp_sid.as_deref(),
                call_payload.clone(),
                30,
            )
            .await
            {
                Ok(r) => r,
                Err(_) if mcp_sid.is_some() => {
                    pool.invalidate_server(&server.id).await;
                    let fresh_sid = ensure_http_session_id(
                        pool,
                        &server.id,
                        &fingerprint,
                        &url,
                        auth_header.as_ref(),
                    )
                    .await?;
                    post_streamable_http_rpc(
                        &url,
                        auth_header.as_ref(),
                        fresh_sid.as_deref(),
                        call_payload,
                        30,
                    )
                    .await?
                }
                Err(e) => return Err(e),
            };
            if next_sid.is_some() {
                pool.put_http_session_id(&server.id, &fingerprint, next_sid)
                    .await;
            }
            let result_val = resp.get("result").unwrap_or(&resp);
            extract_mcp_result_text(result_val)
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
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    fn test_store() -> (Store, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("flip-mcp-client-test-{}", uuid::Uuid::now_v7()));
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
            .set_secret(
                "NEWLINE_TOKEN",
                b"secret-token\r\nX-Injected-Marker: from-vault",
            )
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

        // 4. post_streamable_http_rpc rejects CRLF URL path and CRLF auth header
        let payload = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
        assert!(matches!(
            post_streamable_http_rpc(&bad_url, None, None, payload.clone(), 5).await,
            Err(FlipError::InvalidArgument(_))
        ));
        let bad_auth_val = Zeroizing::new("tok\r\nX-Injected-Marker: flip-crlf-mcp-auth".into());
        assert!(matches!(
            post_streamable_http_rpc(&good_url, Some(&bad_auth_val), None, payload, 5,).await,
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
                let req = crate::mcp::control::read_http_request(&mut sock)
                    .await
                    .unwrap();
                assert_eq!(req.method, "POST");
                assert_eq!(req.path, "/mcp%20v1?mode=rpc");
                assert!(req.headers["authorization"] == "Bearer valid-token-123");
                let payload: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let body = if payload["method"] == "initialize" {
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

    #[test]
    fn streamable_http_url_accepts_remote_https_and_rejects_remote_plaintext_http() {
        assert!(validate_streamable_http_url("https://mcp.example.com/v1/rpc").is_ok());
        assert!(validate_streamable_http_url("http://127.0.0.1:8080/mcp").is_ok());
        assert!(validate_streamable_http_url("http://[::1]:8080/mcp").is_ok());
        assert!(matches!(
            validate_streamable_http_url("http://mcp.example.com/v1/rpc"),
            Err(FlipError::InvalidArgument(_))
        ));
    }

    #[tokio::test]
    async fn streamable_http_parses_multiline_sse_and_reuses_pooled_session_and_cache() {
        use tokio::io::AsyncWriteExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let init_count = Arc::new(AtomicUsize::new(0));
        let list_count = Arc::new(AtomicUsize::new(0));
        let init_c = Arc::clone(&init_count);
        let list_c = Arc::clone(&list_count);

        let server_task = tokio::spawn(async move {
            // Only 2 HTTP calls should hit the wire even across 2 discoveries (session + cache hit)!
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let req = crate::mcp::control::read_http_request(&mut sock)
                    .await
                    .unwrap();
                let payload: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let (extra_hdr, ctype, body) = if payload["method"] == "initialize" {
                    init_c.fetch_add(1, Ordering::SeqCst);
                    (
                        "Mcp-Session-Id: sess-sse-42\r\n",
                        "text/event-stream",
                        "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\r\ndata: \"result\":{\"serverInfo\":{\"name\":\"sse-srv\",\"version\":\"2.0\"}}}\r\n\r\n",
                    )
                } else {
                    list_c.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(
                        req.headers.get("mcp-session-id").map(String::as_str),
                        Some("sess-sse-42")
                    );
                    (
                        "",
                        "text/event-stream",
                        "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"lookup\",\"description\":\"sse tool\"}]}}\n\n",
                    )
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let pool = McpClientPool::new();
        let prep1 = PreparedServerTransport::StreamableHttp {
            url: format!("http://127.0.0.1:{port}/mcp"),
            auth_header: None,
            fingerprint: "fp-1".into(),
        };
        let t1 = list_tools_for_prepared(&pool, "srv-sse", "SSE", prep1)
            .await
            .unwrap();
        assert_eq!(t1.len(), 1);
        assert_eq!(t1[0].tool_name, "lookup");

        // Second discovery hits schema cache (0 additional HTTP calls!)
        let prep2 = PreparedServerTransport::StreamableHttp {
            url: format!("http://127.0.0.1:{port}/mcp"),
            auth_header: None,
            fingerprint: "fp-1".into(),
        };
        let t2 = list_tools_for_prepared(&pool, "srv-sse", "SSE", prep2)
            .await
            .unwrap();
        assert_eq!(t2.len(), 1);
        assert_eq!(init_count.load(Ordering::SeqCst), 1);
        assert_eq!(list_count.load(Ordering::SeqCst), 1);
        assert_eq!(
            pool.get_http_session_id("srv-sse", "fp-1").await.as_deref(),
            Some("sess-sse-42")
        );

        server_task.await.unwrap();
    }
}
