use std::path::PathBuf;
use std::sync::Arc;

use flip_core::bundle::{ExportOptions, ImportStrategy, export_bundle, import_bundle};
use flip_core::keychain::InMemoryKeychain;
use flip_core::mcp::control::{McpControlRpcRequest, McpRuntime};
use flip_core::mcp::store::{McpClientPolicyPatch, McpTargetScopeMode, ProdAccessPolicy};
use flip_core::mcp::{ALL_MCP_SCOPES, DEFAULT_MINIMAL_SCOPES, McpCallerIdentity};
use flip_core::paths::FlipPaths;
use flip_core::pf::PortForwardManager;
use flip_core::session::SessionManager;
use flip_core::sftp::SftpManager;
use flip_core::store::entities::{GroupInput, HostEnvironment, HostInput, HostProtectionMode};
use flip_core::store::knowledge::{
    MAX_OPS_KNOWLEDGE_ITEMS, OpsKnowledgeInput, OpsKnowledgeScopeType, OpsKnowledgeSource,
    OpsLogPathEntry, OpsRunbookEntry, OpsServiceEntry,
};
use flip_core::store::{Store, new_uuid_v7};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("fl-{prefix}-{}", new_uuid_v7()));
        let _ = std::fs::create_dir_all(&p);
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_caller(name: &str, fp: &str) -> McpCallerIdentity {
    McpCallerIdentity {
        client_name: name.into(),
        client_version: "1.0.0".into(),
        transport: "stdio".into(),
        executable_path: Some("/usr/local/bin/agent".into()),
        ancestor_chain: vec!["zsh".into()],
        origin: None,
        fingerprint: fp.into(),
    }
}

#[test]
fn m3_secret_blocking_caps_inheritance_merge_cascade_and_bundle_roundtrip() {
    let dir1 = TempDirGuard::new("v05-m3-a");
    let store = Arc::new(
        Store::open(
            &FlipPaths::from_data_dir(dir1.0.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap(),
    );

    let root_grp = store
        .save_group(&GroupInput {
            label: "prod".into(),
            environment: Some(HostEnvironment::Prod),
            ..Default::default()
        })
        .unwrap();
    let child_grp = store
        .save_group(&GroupInput {
            label: "edge".into(),
            parent_group_id: Some(root_grp.id.clone()),
            ..Default::default()
        })
        .unwrap();
    let host = store
        .save_host(&HostInput {
            label: "gw-01".into(),
            address: "10.10.0.1".into(),
            port: 22,
            group_id: Some(child_grp.id.clone()),
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Guarded),
            ..Default::default()
        })
        .unwrap();

    // 1. Secret blocking via `redact_text`
    let secret_err = store
        .save_ops_knowledge(&OpsKnowledgeInput {
            scope_type: OpsKnowledgeScopeType::Host,
            scope_id: host.id.clone(),
            role_summary: "Gateway using token sk-proj-1234567890abcdef1234567890abcdef".into(),
            services: vec![],
            log_paths: vec![],
            runbooks: vec![],
            guardrails_text: String::new(),
        })
        .unwrap_err();
    assert_eq!(secret_err.to_payload().code, "OPS_KNOWLEDGE_SECRET_BLOCKED");

    // 2. Array item cap (> 50 rejected)
    let too_many_services: Vec<OpsServiceEntry> = (0..=MAX_OPS_KNOWLEDGE_ITEMS)
        .map(|i| OpsServiceEntry {
            name: format!("svc-{i}"),
            kind: "systemd".into(),
            port: None,
            notes: None,
        })
        .collect();
    assert!(
        store
            .save_ops_knowledge(&OpsKnowledgeInput {
                scope_type: OpsKnowledgeScopeType::Host,
                scope_id: host.id.clone(),
                role_summary: String::new(),
                services: too_many_services,
                log_paths: vec![],
                runbooks: vec![],
                guardrails_text: String::new(),
            })
            .is_err()
    );

    // 3. Size cap (> 32 KiB rejected)
    assert!(
        store
            .save_ops_knowledge(&OpsKnowledgeInput {
                scope_type: OpsKnowledgeScopeType::Host,
                scope_id: host.id.clone(),
                role_summary: "A".repeat(33 * 1024),
                services: vec![],
                log_paths: vec![],
                runbooks: vec![],
                guardrails_text: String::new(),
            })
            .is_err()
    );

    // 4. Multi-level inheritance & merge keys: root_grp -> child_grp -> host
    store
        .save_ops_knowledge(&OpsKnowledgeInput {
            scope_type: OpsKnowledgeScopeType::Group,
            scope_id: root_grp.id.clone(),
            role_summary: "Root PROD cluster".into(),
            services: vec![
                OpsServiceEntry {
                    name: "Nginx".into(),
                    kind: "systemd".into(),
                    port: Some(80),
                    notes: Some("default root".into()),
                },
                OpsServiceEntry {
                    name: "node_exporter".into(),
                    kind: "systemd".into(),
                    port: Some(9100),
                    notes: None,
                },
            ],
            log_paths: vec![OpsLogPathEntry {
                path: "/var/log/nginx/error.log".into(),
                description: Some("root desc".into()),
            }],
            runbooks: vec![OpsRunbookEntry {
                title: "Reload Nginx".into(),
                command: "nginx -t".into(),
                description: Some("root check".into()),
                readonly_hint: true,
            }],
            guardrails_text: "Never restart during peak hours".into(),
        })
        .unwrap();

    store
        .save_ops_knowledge(&OpsKnowledgeInput {
            scope_type: OpsKnowledgeScopeType::Group,
            scope_id: child_grp.id.clone(),
            role_summary: "Edge reverse proxies".into(),
            services: vec![OpsServiceEntry {
                name: "nginx".into(), // case-insensitive override of ("Nginx", "systemd")
                kind: "SYSTEMD".into(),
                port: Some(443),
                notes: Some("TLS edge".into()),
            }],
            log_paths: vec![OpsLogPathEntry {
                path: "/var/log/nginx/access.log".into(),
                description: Some("edge access".into()),
            }],
            runbooks: vec![],
            guardrails_text: String::new(), // empty -> inherits parent guardrails
        })
        .unwrap();

    store
        .save_ops_knowledge(&OpsKnowledgeInput {
            scope_type: OpsKnowledgeScopeType::Host,
            scope_id: host.id.clone(),
            role_summary: String::new(), // empty -> inherits child_grp role_summary
            services: vec![OpsServiceEntry {
                name: "envoy".into(),
                kind: "docker".into(),
                port: Some(8443),
                notes: None,
            }],
            log_paths: vec![OpsLogPathEntry {
                path: "/var/log/nginx/error.log".into(), // overrides root desc
                description: Some("host specific error log".into()),
            }],
            runbooks: vec![OpsRunbookEntry {
                title: "Reload Nginx".into(), // overrides root runbook by title
                command: "nginx -t && systemctl reload nginx".into(),
                description: Some("host reload".into()),
                readonly_hint: false,
            }],
            guardrails_text: "Primary ingress node — drain VIP first".into(),
        })
        .unwrap();

    let resolved = store.resolve_host_ops_knowledge(&host.id).unwrap();
    assert_eq!(resolved.group_path.as_deref(), Some("prod/edge"));
    assert_eq!(resolved.role_summary, "Edge reverse proxies");
    assert_eq!(resolved.ancestor_role_summaries.len(), 1);
    assert_eq!(
        resolved.ancestor_role_summaries[0].text,
        "Root PROD cluster"
    );
    assert_eq!(
        resolved.guardrails_text,
        "Primary ingress node — drain VIP first"
    );
    assert_eq!(resolved.ancestor_guardrails.len(), 1);
    assert_eq!(
        resolved.ancestor_guardrails[0].text,
        "Never restart during peak hours"
    );
    // Services: nginx overridden by child_grp, node_exporter from root_grp, envoy from host
    assert_eq!(resolved.services.len(), 3);
    let nginx = resolved
        .services
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case("nginx"))
        .unwrap();
    assert_eq!(nginx.port, Some(443));
    assert!(
        matches!(nginx.source, OpsKnowledgeSource::Group { ref group_path, .. } if group_path == "prod/edge")
    );
    // Log path override by path
    let err_log = resolved
        .log_paths
        .iter()
        .find(|l| l.path == "/var/log/nginx/error.log")
        .unwrap();
    assert_eq!(
        err_log.description.as_deref(),
        Some("host specific error log")
    );
    assert_eq!(err_log.source, OpsKnowledgeSource::Host);
    // Runbook override by title
    assert_eq!(resolved.runbooks.len(), 1);
    assert_eq!(
        resolved.runbooks[0].command,
        "nginx -t && systemctl reload nginx"
    );
    assert_eq!(resolved.runbooks[0].source, OpsKnowledgeSource::Host);

    // 5. `.flip` bundle export + import roundtrip with UUIDv7 scope_id remapping
    let bundle_path = dir1.0.join("export-m3.flip");
    export_bundle(
        &store,
        &dir1.0,
        &bundle_path,
        &ExportOptions {
            with_secrets: false,
            include_history: false,
            include_logs: false,
            plaintext_json: false,
        },
        None,
    )
    .unwrap();

    let dir2 = TempDirGuard::new("v05-m3-b");
    let store2 = Arc::new(
        Store::open(
            &FlipPaths::from_data_dir(dir2.0.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap(),
    );
    import_bundle(&store2, &dir2.0, &bundle_path, ImportStrategy::Merge, None).unwrap();

    let imported_hosts = store2.list_hosts().unwrap();
    assert_eq!(imported_hosts.len(), 1);
    assert_ne!(
        imported_hosts[0].id, host.id,
        "imported host should receive remapped UUIDv7"
    );
    let resolved2 = store2
        .resolve_host_ops_knowledge(&imported_hosts[0].id)
        .unwrap();
    assert_eq!(resolved2.role_summary, "Edge reverse proxies");
    assert_eq!(
        resolved2.guardrails_text,
        "Primary ingress node — drain VIP first"
    );
    assert_eq!(resolved2.services.len(), 3);
    assert_eq!(resolved2.log_paths.len(), 2);
    assert_eq!(resolved2.runbooks.len(), 1);

    // 6. Delete cascade cleans up ops_knowledge for deleted host & group
    store.delete_host(&host.id).unwrap();
    assert!(
        store
            .get_ops_knowledge(OpsKnowledgeScopeType::Host, &host.id)
            .unwrap()
            .is_none()
    );
    store.delete_group(&child_grp.id).unwrap();
    assert!(
        store
            .get_ops_knowledge(OpsKnowledgeScopeType::Group, &child_grp.id)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn m3_dedicated_knowledge_read_scope_and_visibility_boundaries() {
    assert!(ALL_MCP_SCOPES.contains(&"knowledge:read"));
    assert!(
        !DEFAULT_MINIMAL_SCOPES.contains(&"knowledge:read"),
        "knowledge:read MUST NOT be in DEFAULT_MINIMAL_SCOPES (D3)"
    );

    let dir = TempDirGuard::new("v05-m3-mcp");
    let store = Arc::new(
        Store::open(
            &FlipPaths::from_data_dir(dir.0.clone()),
            Arc::new(InMemoryKeychain::default()),
        )
        .unwrap(),
    );
    let mut cfg = store.get_settings().unwrap();
    cfg.mcp.server_enabled = true;
    store.save_settings(&cfg).unwrap();

    let dev_host = store
        .save_host(&HostInput {
            label: "dev-api".into(),
            address: "10.0.1.5".into(),
            port: 22,
            environment: Some(HostEnvironment::Dev),
            ..Default::default()
        })
        .unwrap();
    let prod_host = store
        .save_host(&HostInput {
            label: "prod-api".into(),
            address: "10.0.2.5".into(),
            port: 22,
            environment: Some(HostEnvironment::Prod),
            ..Default::default()
        })
        .unwrap();
    let hidden_host = store
        .save_host(&HostInput {
            label: "secret-dev".into(),
            address: "10.0.1.9".into(),
            port: 22,
            environment: Some(HostEnvironment::Dev),
            ..Default::default()
        })
        .unwrap();

    for (hid, summary) in [
        (&dev_host.id, "Dev API server"),
        (&prod_host.id, "Prod payment core"),
        (&hidden_host.id, "Hidden dev server"),
    ] {
        store
            .save_ops_knowledge(&OpsKnowledgeInput {
                scope_type: OpsKnowledgeScopeType::Host,
                scope_id: hid.clone(),
                role_summary: summary.into(),
                services: vec![],
                log_paths: vec![],
                runbooks: vec![],
                guardrails_text: String::new(),
            })
            .unwrap();
    }

    let sessions = Arc::new(SessionManager::new());
    let sftp = Arc::new(SftpManager::new());
    let pf = Arc::new(PortForwardManager::new());
    let rt = McpRuntime::new(Arc::clone(&store), dir.0.clone(), sessions, sftp, pf);

    let caller = make_caller("legacy-client", "fp-legacy");
    // Legacy client has ONLY default minimal scopes (`hosts:read`, `sessions:read`) — NO `knowledge:read`!
    let client = store
        .upsert_mcp_client(
            &caller.client_name,
            &caller.fingerprint,
            &["hosts:read".into(), "sessions:read".into()],
        )
        .unwrap();

    // 1. Existing client with `hosts:read` MUST be denied `get_host_knowledge` & `flip://knowledge/{id}`!
    let tool_denied = rt
        .handle_rpc(McpControlRpcRequest {
            caller: caller.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({
                "name": "get_host_knowledge",
                "arguments": { "hostId": dev_host.id }
            }),
        })
        .await;
    assert!(!tool_denied.ok);
    assert_eq!(tool_denied.error_code.as_deref(), Some("SCOPE_DENIED"));

    let res_denied = rt
        .handle_rpc(McpControlRpcRequest {
            caller: caller.clone(),
            method: "resources/read".into(),
            params: serde_json::json!({ "uri": format!("flip://knowledge/{}", dev_host.id) }),
        })
        .await;
    assert!(!res_denied.ok);
    assert_eq!(res_denied.error_code.as_deref(), Some("SCOPE_DENIED"));

    // 2. Grant `knowledge:read` + set `prodAccess = deny` + Allowlist `[dev_host]`
    store
        .update_mcp_client_scopes(
            &client.id,
            &[
                "hosts:read".into(),
                "sessions:read".into(),
                "knowledge:read".into(),
            ],
        )
        .unwrap();
    store
        .patch_mcp_client_policy(
            &client.id,
            McpClientPolicyPatch {
                prod_access: Some(ProdAccessPolicy::Deny),
                target_scope_mode: Some(McpTargetScopeMode::Allowlist),
                allowed_host_ids: Some(vec![dev_host.id.clone()]),
                ..Default::default()
            },
        )
        .unwrap();

    // Allowed dev host succeeds via tool & resource
    let ok_tool = rt
        .handle_rpc(McpControlRpcRequest {
            caller: caller.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({
                "name": "get_host_knowledge",
                "arguments": { "hostId": dev_host.id }
            }),
        })
        .await;
    assert!(
        ok_tool.ok,
        "get_host_knowledge failed: {:?}",
        ok_tool.error_message
    );
    assert_eq!(ok_tool.result.unwrap()["roleSummary"], "Dev API server");

    let ok_res = rt
        .handle_rpc(McpControlRpcRequest {
            caller: caller.clone(),
            method: "resources/read".into(),
            params: serde_json::json!({ "uri": format!("flip://knowledge/{}", dev_host.id) }),
        })
        .await;
    assert!(
        ok_res.ok,
        "flip://knowledge failed: {:?}",
        ok_res.error_message
    );
    assert!(
        ok_res.result.unwrap()["text"]
            .as_str()
            .unwrap()
            .contains("Dev API server")
    );

    // PROD host & unlisted dev host MUST remain denied!
    let prod_tool = rt
        .handle_rpc(McpControlRpcRequest {
            caller: caller.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({
                "name": "get_host_knowledge",
                "arguments": { "hostId": prod_host.id }
            }),
        })
        .await;
    assert!(!prod_tool.ok);
    assert!(matches!(
        prod_tool.error_code.as_deref(),
        Some("MCP_TARGET_DENIED" | "PROD_ACCESS_DENIED" | "NOT_FOUND")
    ));

    let hidden_res = rt
        .handle_rpc(McpControlRpcRequest {
            caller: caller.clone(),
            method: "resources/read".into(),
            params: serde_json::json!({ "uri": format!("flip://knowledge/{}", hidden_host.id) }),
        })
        .await;
    assert!(!hidden_res.ok);
    assert_eq!(hidden_res.error_code.as_deref(), Some("MCP_TARGET_DENIED"));
}
