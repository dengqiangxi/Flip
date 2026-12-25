use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, GetPromptRequestParams,
    GetPromptResponse, GetPromptResult, InitializeRequestParams, InitializeResult,
    ListPromptsResult, ListResourcesResult, ListToolsResult, PaginatedRequestParams, Prompt,
    PromptArgument, PromptMessage, ReadResourceRequestParams, ReadResourceResponse,
    ReadResourceResult, Resource, ResourceContents, Role, ServerCapabilities, ServerConfig, Tool,
    ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ErrorData as McpError, ServerHandler, ServiceExt};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::error::{FlipError, FlipResult};
use crate::mcp::control::{
    McpControlRpcRequest, McpControlRpcResponse, McpPromptRendered, McpPromptSpec, McpResourceSpec,
    McpToolSpec, read_http_request, write_http_json_response,
};
use crate::mcp::{
    ControlFile, McpCallerIdentity, build_http_client_identity, ct_eq,
    resolve_stdio_client_identity, validate_loopback_http_headers,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlHealthResponse {
    pub ok: bool,
    pub pid: u32,
    pub version: String,
    pub server_enabled: bool,
    pub port: Option<u16>,
}

/// Low-level loopback HTTP/1.1 client for the thin `flip mcp serve` proxy to talk to flip core (`control.json`).
async fn loopback_http_request(
    port: u16,
    token: &str,
    method: &str,
    path: &str,
    body_opt: Option<&[u8]>,
) -> FlipResult<(u16, Vec<u8>)> {
    let addr = format!("127.0.0.1:{port}");
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr))
        .await
        .map_err(|_| {
            FlipError::NotFound("FLIP_NOT_RUNNING: control port connect timed out".into())
        })?
        .map_err(|e| {
            FlipError::NotFound(format!(
                "FLIP_NOT_RUNNING: cannot connect to flip control port {port} ({e})"
            ))
        })?;

    let body = body_opt.unwrap_or(&[]);
    let req_head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req_head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    let read_timeout = if path == "/v1/health" {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(660)
    };
    let mut resp = Vec::with_capacity(4096);
    tokio::time::timeout(read_timeout, stream.read_to_end(&mut resp))
        .await
        .map_err(|_| FlipError::Cancelled("flip control RPC response timed out".into()))??;

    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            FlipError::Storage("malformed HTTP response from flip control server".into())
        })?;
    let head = String::from_utf8_lossy(&resp[..split]);
    let status_code: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    Ok((status_code, resp[split + 4..].to_vec()))
}

/// Verify `control.json` by running an authenticated `/v1/health` handshake (blocks stale port reuse, §6.16A).
pub async fn probe_running_control(
    data_dir: &Path,
) -> FlipResult<(ControlFile, ControlHealthResponse)> {
    let ctrl = ControlFile::read_from(data_dir)?;
    let (status, body) =
        loopback_http_request(ctrl.port, &ctrl.token, "GET", "/v1/health", None).await?;
    if status != 200 {
        return Err(FlipError::NotFound(format!(
            "FLIP_NOT_RUNNING: control handshake failed (HTTP {status}) — stale control.json?"
        )));
    }
    let health: ControlHealthResponse = serde_json::from_slice(&body)
        .map_err(|e| FlipError::Storage(format!("invalid control health JSON: {e}")))?;
    if !health.ok {
        return Err(FlipError::NotFound(
            "FLIP_NOT_RUNNING: health check returned ok=false".into(),
        ));
    }
    Ok((ctrl, health))
}

async fn forward_control_rpc(
    data_dir: &Path,
    req: &McpControlRpcRequest,
) -> FlipResult<McpControlRpcResponse> {
    let (ctrl, _health) = probe_running_control(data_dir).await?;
    let body = serde_json::to_vec(req)
        .map_err(|e| FlipError::Storage(format!("serialize RPC request failed: {e}")))?;
    let (status, resp_bytes) =
        loopback_http_request(ctrl.port, &ctrl.token, "POST", "/v1/mcp/rpc", Some(&body)).await?;
    if status != 200 {
        return Ok(McpControlRpcResponse::err(
            format!("HTTP_{status}"),
            String::from_utf8_lossy(&resp_bytes).into_owned(),
        ));
    }
    serde_json::from_slice(&resp_bytes)
        .map_err(|e| FlipError::Storage(format!("invalid RPC response JSON: {e}")))
}

// =============================================================================
// Official rmcp 3.15 ServerHandler (`flip mcp serve --stdio`)
// =============================================================================

#[derive(Clone)]
pub struct FlipMcpProxy {
    data_dir: PathBuf,
    caller: Arc<Mutex<McpCallerIdentity>>,
}

impl FlipMcpProxy {
    pub fn new_stdio(data_dir: PathBuf) -> Self {
        let initial = resolve_stdio_client_identity("stdio-client", "");
        Self {
            data_dir,
            caller: Arc::new(Mutex::new(initial)),
        }
    }

    fn current_caller(&self) -> McpCallerIdentity {
        self.caller.lock().unwrap().clone()
    }
}

impl ServerHandler for FlipMcpProxy {
    fn get_info(&self) -> ServerConfig {
        let caps = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .enable_prompts()
            .build();
        ServerConfig::new(caps)
            .with_server_info(rmcp::model::Implementation::new(
                "flip",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "flip local-first terminal & SSH MCP server. Credentials are never exposed. For single-host config edits prefer sftp_patch_file (backup=true). For cluster / multi-host group workflows: use open_group_split to connect and tile hosts side-by-side (auto-paginated into readable split tabs), get_group_stats for concurrent CPU/memory/disk health summaries, broadcast_command for concurrent cluster checks or canary/serial rollouts with automatic output-group diffing, and broadcast_sftp_patch for cluster-wide config patches with unified Diff approval, .bak backup, canary rollout, and verifyCommand auto-rollback.",
            )
    }

    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, McpError> {
        let updated =
            resolve_stdio_client_identity(&request.client_info.name, &request.client_info.version);
        *self.caller.lock().unwrap() = updated;
        context.peer.set_peer_info(request.clone());
        self.negotiate_initialize(&request)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let rpc = McpControlRpcRequest {
            caller: self.current_caller(),
            method: "tools/list".into(),
            params: serde_json::json!({}),
        };
        let resp = forward_control_rpc(&self.data_dir, &rpc)
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        if !resp.ok {
            return Err(McpError::internal_error(
                format!(
                    "{}: {}",
                    resp.error_code.as_deref().unwrap_or("MCP_ERROR"),
                    resp.error_message.as_deref().unwrap_or("tools/list failed")
                ),
                None,
            ));
        }
        let specs: Vec<McpToolSpec> = serde_json::from_value(resp.result.unwrap_or_default())
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        let tools: Vec<Tool> = specs
            .into_iter()
            .map(|s| {
                let schema_obj = s.input_schema.as_object().cloned().unwrap_or_default();
                let mut tool = Tool::new(s.name, s.description, Arc::new(schema_obj));
                tool.annotations = Some(
                    ToolAnnotations::new()
                        .read_only(s.read_only)
                        .destructive(s.destructive),
                );
                tool
            })
            .collect();

        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let rpc = McpControlRpcRequest {
            caller: self.current_caller(),
            method: "tools/call".into(),
            params: serde_json::json!({
                "name": request.name,
                "arguments": request.arguments.unwrap_or_default()
            }),
        };
        let resp = match forward_control_rpc(&self.data_dir, &rpc).await {
            Ok(r) => r,
            Err(e) => {
                let err_json = serde_json::json!({
                    "code": "FLIP_NOT_RUNNING",
                    "message": e.to_string()
                });
                return Ok(
                    CallToolResult::error(vec![ContentBlock::text(err_json.to_string())]).into(),
                );
            }
        };

        if resp.ok {
            let text = serde_json::to_string_pretty(&resp.result.unwrap_or_default())
                .unwrap_or_else(|_| "{}".into());
            Ok(CallToolResult::success(vec![ContentBlock::text(text)]).into())
        } else {
            let err_json = serde_json::json!({
                "code": resp.error_code.unwrap_or_else(|| "MCP_ERROR".into()),
                "message": resp.error_message.unwrap_or_else(|| "tool call failed".into())
            });
            Ok(CallToolResult::error(vec![ContentBlock::text(err_json.to_string())]).into())
        }
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let rpc = McpControlRpcRequest {
            caller: self.current_caller(),
            method: "resources/list".into(),
            params: serde_json::json!({}),
        };
        let resp = forward_control_rpc(&self.data_dir, &rpc)
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        if !resp.ok {
            return Err(McpError::internal_error(
                resp.error_message
                    .unwrap_or_else(|| "resources/list failed".into()),
                None,
            ));
        }
        let specs: Vec<McpResourceSpec> =
            serde_json::from_value(resp.result.unwrap_or_default())
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        let resources: Vec<Resource> = specs
            .into_iter()
            .map(|s| {
                Resource::new(s.uri, s.name)
                    .with_description(s.description)
                    .with_mime_type(s.mime_type)
            })
            .collect();
        Ok(ListResourcesResult::with_all_items(resources))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let rpc = McpControlRpcRequest {
            caller: self.current_caller(),
            method: "resources/read".into(),
            params: serde_json::json!({ "uri": request.uri }),
        };
        let resp = forward_control_rpc(&self.data_dir, &rpc)
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        if !resp.ok {
            return Err(McpError::invalid_params(
                format!(
                    "{}: {}",
                    resp.error_code.as_deref().unwrap_or("MCP_ERROR"),
                    resp.error_message
                        .as_deref()
                        .unwrap_or("resources/read failed")
                ),
                None,
            ));
        }
        let val = resp.result.unwrap_or_default();
        let uri = val
            .get("uri")
            .and_then(|v| v.as_str())
            .unwrap_or(&request.uri)
            .to_string();
        let text = val
            .get("text")
            .and_then(|v| v.as_str())
            .unwrap_or("{}")
            .to_string();
        let mime = val
            .get("mimeType")
            .and_then(|v| v.as_str())
            .unwrap_or("application/json")
            .to_string();
        Ok(
            ReadResourceResult::new(vec![ResourceContents::text(text, uri).with_mime_type(mime)])
                .into(),
        )
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        let rpc = McpControlRpcRequest {
            caller: self.current_caller(),
            method: "prompts/list".into(),
            params: serde_json::json!({}),
        };
        let resp = forward_control_rpc(&self.data_dir, &rpc)
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        if !resp.ok {
            return Err(McpError::internal_error(
                resp.error_message
                    .unwrap_or_else(|| "prompts/list failed".into()),
                None,
            ));
        }
        let specs: Vec<McpPromptSpec> = serde_json::from_value(resp.result.unwrap_or_default())
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        let prompts: Vec<Prompt> = specs
            .into_iter()
            .map(|p| {
                let args: Vec<PromptArgument> = p
                    .arguments
                    .into_iter()
                    .map(|a| {
                        PromptArgument::new(a.name)
                            .with_description(a.description)
                            .with_required(a.required)
                    })
                    .collect();
                Prompt::new(p.name, Some(p.description), Some(args))
            })
            .collect();
        Ok(ListPromptsResult::with_all_items(prompts))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        let rpc = McpControlRpcRequest {
            caller: self.current_caller(),
            method: "prompts/get".into(),
            params: serde_json::json!({
                "name": request.name,
                "arguments": request.arguments.unwrap_or_default(),
            }),
        };
        let resp = forward_control_rpc(&self.data_dir, &rpc)
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        if !resp.ok {
            return Err(McpError::invalid_params(
                format!(
                    "{}: {}",
                    resp.error_code.as_deref().unwrap_or("MCP_ERROR"),
                    resp.error_message
                        .as_deref()
                        .unwrap_or("prompts/get failed")
                ),
                None,
            ));
        }
        let rendered: McpPromptRendered =
            serde_json::from_value(resp.result.unwrap_or_default())
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        Ok(GetPromptResult::new(vec![PromptMessage::new_text(
            Role::User,
            rendered.user_message,
        )])
        .with_description(rendered.description)
        .into())
    }
}

/// Run `flip mcp serve --stdio` using official `rmcp 3.15` stdio transport (logs strictly stderr, stdout pure JSON-RPC).
pub async fn run_mcp_stdio_proxy(data_dir: PathBuf) -> FlipResult<()> {
    let handler = FlipMcpProxy::new_stdio(data_dir);
    let service = handler
        .serve(rmcp::transport::io::stdio())
        .await
        .map_err(|e| FlipError::Storage(format!("rmcp stdio serve init failed: {e}")))?;
    let _ = service.waiting().await;
    Ok(())
}

/// Run optional loopback HTTP JSON-RPC bridge (`flip mcp serve --http 127.0.0.1:<port>`, §6.16A).
/// Strictly rejects non-loopback bind addresses (`0.0.0.0`, LAN IPs), validates `Host`/`Origin` + constant-time Bearer token!
pub async fn run_mcp_http_proxy(data_dir: PathBuf, bind_addr: &str) -> FlipResult<()> {
    let addr: SocketAddr = bind_addr.parse().map_err(|e| {
        FlipError::InvalidArgument(format!("invalid --http bind address '{bind_addr}': {e}"))
    })?;
    if !addr.ip().is_loopback() {
        return Err(FlipError::InvalidArgument(format!(
            "refusing to bind MCP HTTP server on non-loopback address '{bind_addr}'; only 127.0.0.1 / [::1] allowed"
        )));
    }
    let (_ctrl, _health) = probe_running_control(&data_dir).await?;
    let listener = TcpListener::bind(addr).await?;
    eprintln!("flip MCP loopback HTTP server listening on http://{addr}");

    loop {
        let (mut stream, _) = listener.accept().await?;
        let data_dir_c = data_dir.clone();
        tokio::spawn(async move {
            let Ok(req) = read_http_request(&mut stream).await else {
                return;
            };
            if let Err(e) = validate_loopback_http_headers(
                req.headers.get("host").map(String::as_str),
                req.headers.get("origin").map(String::as_str),
            ) {
                let body = serde_json::to_vec(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32003, "message": e.to_string() }
                }))
                .unwrap_or_default();
                let _ = write_http_json_response(&mut stream, 403, "Forbidden", &body).await;
                return;
            }
            // Read current control.json token on each request so flip restarts rotate the token cleanly
            let expected_token = match ControlFile::read_from(&data_dir_c) {
                Ok(cf) => cf.token,
                Err(_) => {
                    let body = serde_json::to_vec(&serde_json::json!({
                        "jsonrpc": "2.0",
                        "error": { "code": -32000, "message": "FLIP_NOT_RUNNING" }
                    }))
                    .unwrap_or_default();
                    let _ =
                        write_http_json_response(&mut stream, 503, "Service Unavailable", &body)
                            .await;
                    return;
                }
            };
            let auth_ok = req
                .headers
                .get("authorization")
                .and_then(|v| {
                    v.strip_prefix("Bearer ")
                        .or_else(|| v.strip_prefix("bearer "))
                })
                .is_some_and(|tok| ct_eq(tok.trim().as_bytes(), expected_token.as_bytes()));
            if !auth_ok {
                let body = serde_json::to_vec(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32001, "message": "Unauthorized Bearer token" }
                }))
                .unwrap_or_default();
                let _ = write_http_json_response(&mut stream, 401, "Unauthorized", &body).await;
                return;
            }

            let rpc_val: serde_json::Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    let body = serde_json::to_vec(&serde_json::json!({
                        "jsonrpc": "2.0",
                        "error": { "code": -32700, "message": format!("Parse error: {e}") }
                    }))
                    .unwrap_or_default();
                    let _ = write_http_json_response(&mut stream, 400, "Bad Request", &body).await;
                    return;
                }
            };
            let id = rpc_val
                .get("id")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let method = rpc_val.get("method").and_then(|v| v.as_str()).unwrap_or("");
            let params = rpc_val
                .get("params")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            let client_name = req
                .headers
                .get("x-mcp-client")
                .map(String::as_str)
                .or_else(|| {
                    params
                        .get("clientInfo")
                        .and_then(|c| c.get("name"))
                        .and_then(|n| n.as_str())
                })
                .unwrap_or("http-mcp-client");
            let caller = build_http_client_identity(
                client_name,
                "",
                req.headers.get("origin").map(String::as_str),
            );

            let out_val = if method == "initialize" {
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": { "tools": {}, "resources": {}, "prompts": {} },
                        "serverInfo": { "name": "flip", "version": env!("CARGO_PKG_VERSION") }
                    }
                })
            } else {
                let ctrl_req = McpControlRpcRequest {
                    caller,
                    method: method.to_string(),
                    params,
                };
                match forward_control_rpc(&data_dir_c, &ctrl_req).await {
                    Ok(resp) if resp.ok => serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": resp.result.unwrap_or_default()
                    }),
                    Ok(resp) => serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32000,
                            "message": resp.error_message.unwrap_or_else(|| "MCP error".into()),
                            "data": { "code": resp.error_code }
                        }
                    }),
                    Err(e) => serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": e.to_string() }
                    }),
                }
            };
            let body = serde_json::to_vec(&out_val).unwrap_or_default();
            let _ = write_http_json_response(&mut stream, 200, "OK", &body).await;
        });
    }
}
