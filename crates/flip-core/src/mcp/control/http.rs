use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::{FlipError, FlipResult};
use crate::mcp::{ct_eq, validate_loopback_http_headers};

use super::{
    MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES, McpControlRpcRequest, McpControlRpcResponse,
    McpRuntime,
};

// =============================================================================
// Minimal, Hardened Loopback HTTP/1.1 Server (127.0.0.1 ONLY, zero external deps)
// =============================================================================

pub struct ParsedHttpRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub async fn read_http_request(stream: &mut TcpStream) -> FlipResult<ParsedHttpRequest> {
    tokio::time::timeout(Duration::from_secs(15), read_http_request_inner(stream))
        .await
        .map_err(|_| FlipError::Cancelled("HTTP request read timed out (15s)".into()))?
}

async fn read_http_request_inner(stream: &mut TcpStream) -> FlipResult<ParsedHttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(FlipError::InvalidArgument(
                "HTTP headers exceed limit".into(),
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(FlipError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF reading HTTP headers",
            )));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.lines();
    let req_line = lines
        .next()
        .ok_or_else(|| FlipError::InvalidArgument("empty HTTP request".into()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if content_len > MAX_HTTP_BODY_BYTES {
        return Err(FlipError::InvalidArgument(
            "HTTP body exceeds 12 MiB limit".into(),
        ));
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > MAX_HTTP_BODY_BYTES {
            return Err(FlipError::InvalidArgument("HTTP body exceeds limit".into()));
        }
    }
    body.truncate(content_len);

    Ok(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

pub async fn write_http_json_response(
    stream: &mut TcpStream,
    status_code: u16,
    status_text: &str,
    body_json: &[u8],
) -> FlipResult<()> {
    let head = format!(
        "HTTP/1.1 {status_code} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body_json.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body_json).await?;
    stream.flush().await?;
    Ok(())
}

pub(super) async fn handle_control_http_conn(
    mut stream: TcpStream,
    rt: Arc<McpRuntime>,
    expected_token: &str,
) -> FlipResult<()> {
    let req = match read_http_request(&mut stream).await {
        Ok(r) => r,
        Err(FlipError::InvalidArgument(msg)) if msg.contains("HTTP body exceeds") => {
            let body = serde_json::to_vec(&McpControlRpcResponse::err("PAYLOAD_TOO_LARGE", msg))
                .unwrap_or_default();
            let _ = write_http_json_response(&mut stream, 413, "Payload Too Large", &body).await;
            return Ok(());
        }
        Err(e) => return Err(e),
    };

    // 1. Host & Origin loopback validation (rejects DNS rebinding & external browser Origins!)
    if let Err(e) = validate_loopback_http_headers(
        req.headers.get("host").map(String::as_str),
        req.headers.get("origin").map(String::as_str),
    ) {
        let body = serde_json::to_vec(&McpControlRpcResponse::err(
            "FORBIDDEN_ORIGIN",
            e.to_string(),
        ))
        .unwrap_or_default();
        return write_http_json_response(&mut stream, 403, "Forbidden", &body).await;
    }

    // 2. Constant-time Bearer token authentication
    let auth_ok = req
        .headers
        .get("authorization")
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .is_some_and(|tok| ct_eq(tok.trim().as_bytes(), expected_token.as_bytes()));
    if !auth_ok {
        let body = serde_json::to_vec(&McpControlRpcResponse::err(
            "UNAUTHORIZED",
            "invalid or missing Bearer token",
        ))
        .unwrap_or_default();
        return write_http_json_response(&mut stream, 401, "Unauthorized", &body).await;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/v1/health") => {
            let st = rt.status();
            let body = serde_json::to_vec(&serde_json::json!({
                "ok": true,
                "pid": std::process::id(),
                "version": env!("CARGO_PKG_VERSION"),
                "serverEnabled": st.enabled,
                "port": st.port,
            }))
            .unwrap_or_default();
            write_http_json_response(&mut stream, 200, "OK", &body).await
        }
        ("POST", "/v1/mcp/rpc") => {
            let rpc_req: McpControlRpcRequest = match serde_json::from_slice(&req.body) {
                Ok(r) => r,
                Err(e) => {
                    let body = serde_json::to_vec(&McpControlRpcResponse::err(
                        "INVALID_ARGUMENT",
                        format!("invalid RPC JSON: {e}"),
                    ))
                    .unwrap_or_default();
                    return write_http_json_response(&mut stream, 400, "Bad Request", &body).await;
                }
            };
            let resp = rt.handle_rpc(rpc_req).await;
            let body = serde_json::to_vec(&resp).unwrap_or_default();
            write_http_json_response(&mut stream, 200, "OK", &body).await
        }
        _ => {
            let body = serde_json::to_vec(&McpControlRpcResponse::err("NOT_FOUND", "not found"))
                .unwrap_or_default();
            write_http_json_response(&mut stream, 404, "Not Found", &body).await
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::mcp::McpCallerIdentity;
    use crate::pf::PortForwardManager;
    use crate::session::SessionManager;
    use crate::sftp::SftpManager;
    use crate::store::{Store, new_uuid_v7};

    use super::super::cluster::*;
    use super::super::{
        McpApprovalKind, McpApprovalRequest, McpApprovalResolutionReason, McpApprovalResolvedEvent,
    };
    use super::*;
    use crate::keychain::InMemoryKeychain;
    use crate::paths::FlipPaths;
    use crate::store::entities::{GroupInput, HostInput};

    #[test]
    fn group_hierarchy_matching_and_ambiguous_host_disambiguation() {
        let dir = std::env::temp_dir().join(format!("flip-mcp-grp-{}", new_uuid_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(
            Store::open(
                &FlipPaths::from_data_dir(dir.clone()),
                Arc::new(InMemoryKeychain::default()),
            )
            .unwrap(),
        );

        let g_ts = store
            .save_group(&GroupInput {
                label: "ts".into(),
                ..Default::default()
            })
            .unwrap();
        let g_es = store
            .save_group(&GroupInput {
                parent_group_id: Some(g_ts.id.clone()),
                label: "es".into(),
                ..Default::default()
            })
            .unwrap();
        let g_prod = store
            .save_group(&GroupInput {
                label: "prod".into(),
                ..Default::default()
            })
            .unwrap();

        let h_ts_gw = store
            .save_host(&HostInput {
                group_id: Some(g_ts.id.clone()),
                label: "gateway".into(),
                address: "10.0.1.10".into(),
                port: 22,
                tags: vec!["nginx".into()],
                ..Default::default()
            })
            .unwrap();
        let h_es_node = store
            .save_host(&HostInput {
                group_id: Some(g_es.id.clone()),
                label: "es01".into(),
                address: "10.0.1.20".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();
        let h_prod_gw = store
            .save_host(&HostInput {
                group_id: Some(g_prod.id.clone()),
                label: "gateway".into(),
                address: "10.0.2.10".into(),
                port: 22,
                ..Default::default()
            })
            .unwrap();

        let groups = store.list_groups().unwrap();
        let gmap = build_group_path_map(&groups);
        assert_eq!(gmap.get(&g_ts.id).unwrap().1, "ts");
        assert_eq!(gmap.get(&g_es.id).unwrap().1, "ts/es");

        // Parent group 'ts' matches both direct member 'gateway' and child group member 'es01'
        assert!(host_matches_group(&h_ts_gw, "ts", &gmap));
        assert!(host_matches_group(&h_es_node, "ts", &gmap));
        assert!(host_matches_group(&h_es_node, "ts/es", &gmap));
        assert!(!host_matches_group(&h_prod_gw, "ts", &gmap));

        // Ambiguous label 'gateway' without group MUST return AMBIGUOUS_HOST
        let amb = resolve_host_for_mcp(&store, None, Some("gateway"), None, &gmap).unwrap_err();
        assert_eq!(amb.0, "AMBIGUOUS_HOST");
        assert!(amb.1.contains("ts/gateway") && amb.1.contains("prod/gateway"));

        // With group='ts', resolves cleanly to ts/gateway
        let resolved =
            resolve_host_for_mcp(&store, None, Some("gateway"), Some("ts"), &gmap).unwrap();
        assert_eq!(resolved.id, h_ts_gw.id);

        let sanitized = sanitize_host_for_mcp(resolved, &gmap);
        assert_eq!(sanitized["groupName"], "ts");
        assert_eq!(sanitized["groupPath"], "ts");

        // Verify catalog contains all new ops & SFTP tools and resources
        let sessions = Arc::new(SessionManager::new());
        let sftp = Arc::new(SftpManager::new());
        let pf = Arc::new(PortForwardManager::new());
        let rt = McpRuntime::new(Arc::clone(&store), dir.clone(), sessions, sftp, pf);
        let tool_names: Vec<String> = rt.tool_catalog().into_iter().map(|t| t.name).collect();
        for expected in [
            "list_groups",
            "list_hosts",
            "get_host",
            "list_snippets",
            "list_port_forwards",
            "get_host_stats",
            "get_group_stats",
            "focus_session",
            "connect_host",
            "open_group_split",
            "run_command",
            "broadcast_command",
            "list_sftp_sessions",
            "open_sftp",
            "close_sftp",
            "sftp_write_file",
            "sftp_patch_file",
            "broadcast_sftp_patch",
        ] {
            assert!(
                tool_names.iter().any(|n| n == expected),
                "missing expected MCP tool {expected}"
            );
        }
        // Verify includeSubgroups=false and excludeLabels cluster filters
        assert!(!host_matches_group_opts(&h_es_node, "ts", &gmap, false));
        assert!(host_matches_group_opts(&h_ts_gw, "ts", &gmap, false));
        let (sel_direct, total_direct, _, _) = select_cluster_hosts_from_args(
            &store,
            &serde_json::json!({ "group": "ts", "includeSubgroups": false }),
            12,
        )
        .unwrap();
        assert_eq!(total_direct, 1);
        assert_eq!(sel_direct[0].id, h_ts_gw.id);

        let (sel_excl, total_excl, _, _) = select_cluster_hosts_from_args(
            &store,
            &serde_json::json!({ "group": "ts", "includeSubgroups": true, "excludeLabels": ["gateway"] }),
            12,
        )
        .unwrap();
        assert_eq!(total_excl, 1);
        assert_eq!(sel_excl[0].id, h_es_node.id);

        // Verify duplicate hostIds are deduplicated while preserving first-seen order
        let (sel_dedup, total_dedup, _, _) = select_cluster_hosts_from_args(
            &store,
            &serde_json::json!({ "hostIds": [h_es_node.id, h_ts_gw.id, h_es_node.id] }),
            12,
        )
        .unwrap();
        assert_eq!(total_dedup, 2);
        assert_eq!(sel_dedup[0].id, h_es_node.id);
        assert_eq!(sel_dedup[1].id, h_ts_gw.id);

        let res_uris: Vec<String> = rt.resource_catalog().into_iter().map(|r| r.uri).collect();
        for uri in [
            "flip://hosts",
            "flip://groups",
            "flip://sessions",
            "flip://sftp",
            "flip://port-forwards",
        ] {
            assert!(
                res_uris.iter().any(|u| u == uri),
                "missing MCP resource {uri}"
            );
        }

        let prompts = rt.prompt_catalog();
        assert_eq!(prompts.len(), 5);
        let rendered_cluster = rt
            .render_prompt(
                "cluster_rolling_config_update",
                &serde_json::json!({
                    "group": "ts",
                    "config_path": "/etc/nginx/nginx.conf",
                    "verify_command": "nginx -t",
                    "reload_command": "nginx -s reload",
                    "goal": "tune keepalive_timeout"
                }),
            )
            .unwrap();
        assert!(
            rendered_cluster
                .user_message
                .contains("broadcast_sftp_patch")
        );
        assert!(rendered_cluster.user_message.contains("broadcast_command"));
        assert!(rendered_cluster.user_message.contains("nginx -t"));
        let rendered = rt
            .render_prompt(
                "safe_edit_service_config",
                &serde_json::json!({
                    "host": "gateway",
                    "group": "ts",
                    "config_path": "/etc/nginx/nginx.conf",
                    "service_name": "nginx",
                    "goal": "enable gzip and tune worker_processes"
                }),
            )
            .unwrap();
        assert!(rendered.user_message.contains("sftp_patch_file"));
        assert!(rendered.user_message.contains("ts/gateway"));
        assert!(rendered.user_message.contains("/etc/nginx/nginx.conf"));

        // Verify camelCase wire contract for McpApprovalKind struct-variant fields
        let auth_ev = McpApprovalRequest {
            request_id: "req-1".into(),
            queue_seq: 1,
            snapshot_version: 1,
            created_at_ms: 1_760_000_000_000,
            timeout_secs: 60,
            expires_at_ms: 1_760_000_060_000,
            priority: crate::mcp::control::McpApprovalPriority::High,
            detail: McpApprovalKind::ClientAuthorize {
                caller: McpCallerIdentity {
                    client_name: "codex".into(),
                    client_version: "1.0".into(),
                    transport: "stdio".into(),
                    executable_path: Some("/usr/local/bin/codex".into()),
                    ancestor_chain: vec!["zsh".into()],
                    origin: None,
                    fingerprint: "fp123".into(),
                },
                requested_tool: "list_groups".into(),
                required_scope: "hosts:read".into(),
                suggested_scopes: vec!["hosts:read".into(), "sessions:read".into()],
            },
        };
        let v = serde_json::to_value(&auth_ev).unwrap();
        assert_eq!(v["expiresAtMs"], 1_760_000_060_000u64);
        assert_eq!(v["queueSeq"], 1u64);
        assert_eq!(v["snapshotVersion"], 1u64);
        assert_eq!(v["priority"], "high");
        assert_eq!(v["detail"]["kind"], "clientAuthorize");
        assert_eq!(v["detail"]["requestedTool"], "list_groups");
        assert_eq!(v["detail"]["requiredScope"], "hosts:read");
        assert_eq!(v["detail"]["suggestedScopes"][0], "hosts:read");

        let resolved_ev = McpApprovalResolvedEvent {
            request_id: "req-1".into(),
            queue_seq: 1,
            snapshot_version: 2,
            reason: McpApprovalResolutionReason::TimedOut,
        };
        let rv = serde_json::to_value(&resolved_ev).unwrap();
        assert_eq!(rv["requestId"], "req-1");
        assert_eq!(rv["queueSeq"], 1u64);
        assert_eq!(rv["snapshotVersion"], 2u64);
        assert_eq!(rv["reason"], "timed_out");

        let confirm_ev = McpApprovalKind::ToolConfirm {
            client_id: "c1".into(),
            client_name: "codex".into(),
            tool: "run_command".into(),
            exec_mode: Some("exec_only".into()),
            target_label: "ts/gateway".into(),
            session_id: Some("s1".into()),
            summary: "nginx -t".into(),
            dangerous: false,
            has_metacharacters: false,
            can_allow_session_prefix: true,
            suggested_prefix: Some("nginx".into()),
            is_prod_target: false,
            target_environment: Some("dev".into()),
            affected_hosts: vec!["ts/gateway [DEV]".into()],
            allow_trust_client: true,
            can_grant_interactive_lease: false,
        };
        let cv = serde_json::to_value(&confirm_ev).unwrap();
        assert_eq!(cv["kind"], "toolConfirm");
        assert_eq!(cv["execMode"], "exec_only");
        let mut legacy = cv.clone();
        legacy.as_object_mut().unwrap().remove("execMode");
        let old: McpApprovalKind = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(serde_json::to_value(old).unwrap(), legacy);
        assert_eq!(cv["clientName"], "codex");
        assert_eq!(cv["targetLabel"], "ts/gateway");
        assert_eq!(cv["canAllowSessionPrefix"], true);
        assert_eq!(cv["suggestedPrefix"], "nginx");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
