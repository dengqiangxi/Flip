//! v0.5.0 M1 acceptance tests: Fine-grained per-host/group MCP authorization,
//! `McpClientPolicyPatch`, corrupted-policy fail-closed, Deny-Wins & Narrowing-Only precedence,
//! full-entry visibility filtering, per-target TOCTOU approval re-check, and mid-run policy drift.

use std::collections::BTreeMap;
use std::sync::Arc;

use flip_core::cluster::{
    ClusterActor, ClusterExecMode, ClusterOperationKind, FrozenTargetSet, TargetPolicyDecision,
    evaluate_target_execution_policy,
};
use flip_core::keychain::InMemoryKeychain;
use flip_core::mcp::control::{McpApprovalDecision, McpControlRpcRequest, McpRuntime};
use flip_core::mcp::policy::{
    McpPolicyDecision, evaluate_mcp_policy, recheck_policy_after_approval, resolve_mcp_targets,
};
use flip_core::mcp::store::{
    McpClientPolicy, McpClientPolicyPatch, McpTargetScopeMode, ProdAccessPolicy,
};
use flip_core::mcp::{ALL_MCP_SCOPES, McpCallerIdentity};
use flip_core::paths::FlipPaths;
use flip_core::pf::PortForwardManager;
use flip_core::session::SessionManager;
use flip_core::sftp::SftpManager;
use flip_core::shell_integration::osc::{CommandBlock, CommandSource};
use flip_core::store::entities::{
    GroupInput, HostEnvironment, HostGovernanceUpdateItem, HostInput, HostProtectionMode,
};
use flip_core::store::{Store, new_uuid_v7, now_iso_utc};

fn setup_m1_fixture() -> (
    std::path::PathBuf,
    Arc<Store>,
    Arc<SessionManager>,
    Arc<SftpManager>,
    Arc<McpRuntime>,
) {
    let dir = std::env::temp_dir().join(format!("flip-v05-m1-{}", new_uuid_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let paths = FlipPaths::from_data_dir(dir.clone());
    let store = Arc::new(Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap());
    let mut cfg = store.get_settings().unwrap();
    cfg.mcp.server_enabled = true;
    cfg.mcp.expose_config_tools = true;
    cfg.mcp.approval_policy = "auto".into();
    cfg.mcp.approval_timeout_secs = 15;
    store.save_settings(&cfg).unwrap();

    let sessions = Arc::new(SessionManager::new());
    let sftp = Arc::new(SftpManager::new());
    let pf = Arc::new(PortForwardManager::new());
    let mcp = McpRuntime::new(
        Arc::clone(&store),
        dir.clone(),
        Arc::clone(&sessions),
        Arc::clone(&sftp),
        Arc::clone(&pf),
    );
    (dir, store, sessions, sftp, mcp)
}

fn caller(name: &str, fp: &str) -> McpCallerIdentity {
    McpCallerIdentity {
        client_name: name.into(),
        client_version: "1.0.0".into(),
        transport: "stdio".into(),
        executable_path: Some(format!("/usr/local/bin/{name}")),
        ancestor_chain: vec![name.into()],
        origin: None,
        fingerprint: fp.into(),
    }
}

fn all_scopes() -> Vec<String> {
    ALL_MCP_SCOPES.iter().map(|s| (*s).to_string()).collect()
}

#[tokio::test]
async fn v5_m1_policy_defaults_patch_corruption_deny_wins_allowlist_and_narrowing() {
    let (dir, store, sessions, sftp, mcp) = setup_m1_fixture();

    // 1. Hand-written Default MUST match Serde "{}" (especially `allow_local_sessions == true`)
    let from_empty: McpClientPolicy = serde_json::from_str("{}").unwrap();
    assert_eq!(McpClientPolicy::default(), from_empty);
    assert!(McpClientPolicy::default().allow_local_sessions);

    // Build topology:
    //   grp_root_dev (Dev)
    //     ├── grp_dev_web (Dev)  -> host_dev_web1 ("gateway"), host_dev_web2 ("api-dev")
    //     └── grp_dev_db (Dev)   -> host_dev_db1 ("db-dev")
    //   grp_prod (Prod)          -> host_prod1 ("gateway"), host_prod2 ("pay-prod")
    let grp_root_dev = store
        .save_group(&GroupInput {
            label: "dev".into(),
            environment: Some(HostEnvironment::Dev),
            protection_mode: Some(HostProtectionMode::Standard),
            ..Default::default()
        })
        .unwrap();
    let grp_dev_web = store
        .save_group(&GroupInput {
            label: "web".into(),
            parent_group_id: Some(grp_root_dev.id.clone()),
            ..Default::default()
        })
        .unwrap();
    let grp_dev_db = store
        .save_group(&GroupInput {
            label: "db".into(),
            parent_group_id: Some(grp_root_dev.id.clone()),
            ..Default::default()
        })
        .unwrap();
    let grp_prod = store
        .save_group(&GroupInput {
            label: "prod".into(),
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Standard),
            ..Default::default()
        })
        .unwrap();

    let mk_host = |label: &str, addr: &str, gid: &str| {
        store
            .save_host(&HostInput {
                label: label.into(),
                address: addr.into(),
                port: 22,
                group_id: Some(gid.into()),
                ..Default::default()
            })
            .unwrap()
    };

    let host_dev_web1 = mk_host("gateway", "10.0.1.1", &grp_dev_web.id);
    let host_dev_web2 = mk_host("api-dev", "10.0.1.2", &grp_dev_web.id);
    let host_dev_db1 = mk_host("db-dev", "10.0.2.1", &grp_dev_db.id);
    let host_prod1 = mk_host("gateway", "10.9.1.1", &grp_prod.id);
    let host_prod2 = mk_host("pay-prod", "10.9.1.2", &grp_prod.id);

    // Seed command history on dev_web1, dev_db1, and prod1
    for (hid, cmd, env_snap) in [
        (&host_dev_web1.id, "DEV_WEB_HISTORY_OK", "dev"),
        (&host_dev_db1.id, "DEV_DB_HISTORY_HIDDEN", "dev"),
        (&host_prod1.id, "PROD_HISTORY_HIDDEN", "prod"),
    ] {
        store
            .record_command_block_with_env(
                &CommandBlock {
                    id: new_uuid_v7(),
                    block_seq: 1,
                    session_id: "s-hist".into(),
                    host_id: Some(hid.clone()),
                    command: cmd.into(),
                    command_source: CommandSource::Osc1337,
                    cwd: "/app".into(),
                    exit_code: Some(0),
                    started_at: now_iso_utc(),
                    ended_at: Some(now_iso_utc()),
                    duration_ms: 5,
                    shell: Some("bash".into()),
                    secret_filtered: false,
                    ..Default::default()
                },
                Some(env_snap),
            )
            .unwrap();
    }

    // 2. Seed client with Allowlist=[grp_root_dev] AND Denylist=[grp_dev_db, host_dev_web2]
    //    -> Deny-Wins over Allowlist: ONLY host_dev_web1 is visible!
    let c_id = caller("scoped-agent", "fp-scoped-1");
    let cl = store
        .upsert_mcp_client_with_policy(
            &c_id.client_name,
            &c_id.fingerprint,
            &all_scopes(),
            Some(&McpClientPolicy {
                prod_access: ProdAccessPolicy::Approve,
                target_scope_mode: McpTargetScopeMode::Allowlist,
                allowed_group_ids: vec![grp_root_dev.id.clone()],
                allowed_host_ids: vec![host_dev_db1.id.clone()], // ancestor grp_dev_db is denied -> MUST lose!
                denied_group_ids: vec![grp_dev_db.id.clone()],
                denied_host_ids: vec![host_dev_web2.id.clone()],
                group_overrides: BTreeMap::new(),
                host_overrides: BTreeMap::new(),
                auto_approve_group_ids: Vec::new(),
                auto_approve_host_ids: Vec::new(),
                allow_local_sessions: false,
            }),
        )
        .unwrap();

    // 3. Patching ONLY `{ prodAccess: Readonly }` MUST preserve allowlist/denylist/allowLocalSessions!
    let patched = store
        .patch_mcp_client_policy(
            &cl.id,
            McpClientPolicyPatch {
                prod_access: Some(ProdAccessPolicy::Readonly),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(patched.policy.prod_access, ProdAccessPolicy::Readonly);
    assert_eq!(
        patched.policy.target_scope_mode,
        McpTargetScopeMode::Allowlist
    );
    assert_eq!(
        patched.policy.allowed_group_ids,
        vec![grp_root_dev.id.clone()]
    );
    assert_eq!(patched.policy.denied_group_ids, vec![grp_dev_db.id.clone()]);
    assert_eq!(
        patched.policy.denied_host_ids,
        vec![host_dev_web2.id.clone()]
    );
    assert!(!patched.policy.allow_local_sessions);

    // 4. `list_hosts` & `flip://hosts` only expose `host_dev_web1` (count == 1)
    let lh = mcp
        .handle_rpc(McpControlRpcRequest {
            caller: c_id.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "list_hosts", "arguments": {} }),
        })
        .await;
    assert!(lh.ok, "list_hosts failed: {:?}", lh.error_message);
    let hosts_arr = lh.result.as_ref().unwrap()["hosts"].as_array().unwrap();
    assert_eq!(hosts_arr.len(), 1);
    assert_eq!(hosts_arr[0]["id"], host_dev_web1.id);
    assert_eq!(lh.result.as_ref().unwrap()["count"], 1);

    // `list_groups` hides `grp_dev_db` and `grp_prod`, keeps `grp_root_dev` and `grp_dev_web`
    let lg = mcp
        .handle_rpc(McpControlRpcRequest {
            caller: c_id.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "list_groups", "arguments": {} }),
        })
        .await;
    assert!(lg.ok);
    let g_ids: Vec<&str> = lg.result.as_ref().unwrap()["groups"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|g| g["id"].as_str())
        .collect();
    assert!(g_ids.contains(&grp_root_dev.id.as_str()));
    assert!(g_ids.contains(&grp_dev_web.id.as_str()));
    assert!(!g_ids.contains(&grp_dev_db.id.as_str()));
    assert!(!g_ids.contains(&grp_prod.id.as_str()));

    // 5. Label disambiguation filters hidden `prod/gateway` FIRST -> resolves cleanly to `dev/web/gateway`!
    let gh = mcp
        .handle_rpc(McpControlRpcRequest {
            caller: c_id.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "get_host", "arguments": { "label": "gateway" } }),
        })
        .await;
    assert!(
        gh.ok,
        "label disambiguation should ignore hidden prod/gateway: {:?}",
        gh.error_message
    );
    assert_eq!(gh.result.as_ref().unwrap()["id"], host_dev_web1.id);

    // Explicit hostId for denied host MUST fail with MCP_TARGET_DENIED
    let gh_denied = mcp
        .handle_rpc(McpControlRpcRequest {
            caller: c_id.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "get_host", "arguments": { "hostId": host_dev_db1.id } }),
        })
        .await;
    assert!(!gh_denied.ok);
    assert_eq!(gh_denied.error_code.as_deref(), Some("MCP_TARGET_DENIED"));

    // 6. Explicit batch containing 1 allowed + 1 denied host MUST reject the whole batch!
    let batch_mix = mcp
        .handle_rpc(McpControlRpcRequest {
            caller: c_id.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({
                "name": "broadcast_command",
                "arguments": {
                    "hostIds": [host_dev_web1.id, host_dev_web2.id],
                    "command": "uptime"
                }
            }),
        })
        .await;
    assert!(!batch_mix.ok);
    assert_eq!(batch_mix.error_code.as_deref(), Some("MCP_TARGET_DENIED"));
    assert!(
        !batch_mix
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("api-dev"),
        "denied host label must not leak in error message"
    );

    // 7. Restricted client is denied `export_config` and `open_local_terminal` (`allow_local_sessions=false`)
    let exp = mcp
        .handle_rpc(McpControlRpcRequest {
            caller: c_id.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({
                "name": "export_config",
                "arguments": { "destPath": dir.join("exfil.flip").display().to_string() }
            }),
        })
        .await;
    assert!(!exp.ok);
    assert_eq!(
        exp.error_code.as_deref(),
        Some("MCP_RESTRICTED_CLIENT_BUNDLE_DENIED")
    );

    let loc = mcp
        .handle_rpc(McpControlRpcRequest {
            caller: c_id.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "open_local_terminal", "arguments": {} }),
        })
        .await;
    assert!(!loc.ok);
    assert_eq!(loc.error_code.as_deref(), Some("MCP_TARGET_DENIED"));

    // 8. History search & flip://history/all only return `host_dev_web1` history!
    let hist = mcp
        .handle_rpc(McpControlRpcRequest {
            caller: c_id.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "search_command_history", "arguments": {} }),
        })
        .await;
    assert!(hist.ok);
    let h_str = hist.result.unwrap().to_string();
    assert!(h_str.contains("DEV_WEB_HISTORY_OK"));
    assert!(!h_str.contains("DEV_DB_HISTORY_HIDDEN"));
    assert!(!h_str.contains("PROD_HISTORY_HIDDEN"));

    // 9. Narrowing-Only: global `prod_access = Readonly` CANNOT be relaxed to `Approve` by host_override!
    let mut overrides = BTreeMap::new();
    overrides.insert(host_prod2.id.clone(), ProdAccessPolicy::Approve);
    store
        .patch_mcp_client_policy(
            &cl.id,
            McpClientPolicyPatch {
                prod_access: Some(ProdAccessPolicy::Readonly),
                target_scope_mode: Some(McpTargetScopeMode::All),
                denied_group_ids: Some(vec![]),
                denied_host_ids: Some(vec![]),
                host_overrides: Some(overrides),
                ..Default::default()
            },
        )
        .unwrap();
    let prod_mut = mcp
        .handle_rpc(McpControlRpcRequest {
            caller: c_id.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({
                "name": "connect_host",
                "arguments": { "hostId": host_prod2.id }
            }),
        })
        .await;
    assert!(!prod_mut.ok);
    assert_eq!(prod_mut.error_code.as_deref(), Some("PROD_ACCESS_DENIED"));

    // 10. Corrupted policy_json MUST fail-closed (`MCP_POLICY_CORRUPTED`) instead of falling back to All!
    {
        let conn =
            rusqlite::Connection::open(FlipPaths::from_data_dir(dir.clone()).db_path).unwrap();
        conn.execute(
            "UPDATE mcp_clients SET policy_json = '{not valid json' WHERE id = ?1",
            rusqlite::params![cl.id],
        )
        .unwrap();
    }
    let corrupt_call = mcp
        .handle_rpc(McpControlRpcRequest {
            caller: c_id.clone(),
            method: "tools/call".into(),
            params: serde_json::json!({ "name": "list_hosts", "arguments": {} }),
        })
        .await;
    assert!(!corrupt_call.ok);
    assert_eq!(
        corrupt_call.error_code.as_deref(),
        Some("MCP_POLICY_CORRUPTED")
    );
    // Partial patch without `resetCorrupted: true` MUST be rejected
    assert!(
        store
            .patch_mcp_client_policy(
                &cl.id,
                McpClientPolicyPatch {
                    prod_access: Some(ProdAccessPolicy::Approve),
                    ..Default::default()
                },
            )
            .is_err()
    );
    // Explicit `resetCorrupted: true` repairs it cleanly
    let repaired = store
        .patch_mcp_client_policy(
            &cl.id,
            McpClientPolicyPatch {
                prod_access: Some(ProdAccessPolicy::Readonly),
                reset_corrupted: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!repaired.policy_corrupted);
    assert_eq!(repaired.policy.prod_access, ProdAccessPolicy::Readonly);

    let _ = (sessions, sftp);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn v5_m1_per_target_toctou_mixed_batch_escalation_approve_override_and_midrun_drift() {
    let (dir, store, sessions, sftp, mcp) = setup_m1_fixture();

    let host_prod = store
        .save_host(&HostInput {
            label: "prod-a".into(),
            address: "10.1.0.1".into(),
            port: 22,
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Standard),
            ..Default::default()
        })
        .unwrap();
    let host_dev = store
        .save_host(&HostInput {
            label: "dev-b".into(),
            address: "10.1.0.2".into(),
            port: 22,
            environment: Some(HostEnvironment::Dev),
            protection_mode: Some(HostProtectionMode::Standard),
            ..Default::default()
        })
        .unwrap();

    let mut host_overrides = BTreeMap::new();
    host_overrides.insert(host_dev.id.clone(), ProdAccessPolicy::Approve);

    let c = store
        .upsert_mcp_client_with_policy(
            "codex",
            "fp-toctou-m1",
            &all_scopes(),
            Some(&McpClientPolicy {
                prod_access: ProdAccessPolicy::Approve,
                host_overrides,
                ..Default::default()
            }),
        )
        .unwrap();

    // 1. Dev host with `host_override = Approve` MUST require interactive approval even when
    //    `approval_policy == "auto"`!
    let dev_args = serde_json::json!({ "hostId": host_dev.id });
    let dev_resolved =
        resolve_mcp_targets(&store, &sessions, &sftp, &c, "connect_host", &dev_args).unwrap();
    assert!(dev_resolved.has_forced_approve());
    assert!(matches!(
        evaluate_mcp_policy(&store, &c, "connect_host", &dev_args, &dev_resolved),
        McpPolicyDecision::RequireApproval {
            forced_approval: true,
            ..
        }
    ));

    // Verify `confirm_write_op` really triggers UI approval (does NOT auto-approve under policy="auto")
    let mut rx_appr = mcp.subscribe_approvals();
    let mcp_c = Arc::clone(&mcp);
    let hid_clone = host_dev.id.clone();
    let call_task = tokio::spawn(async move {
        mcp_c
            .handle_rpc(McpControlRpcRequest {
                caller: caller("codex", "fp-toctou-m1"),
                method: "tools/call".into(),
                params: serde_json::json!({
                    "name": "connect_host",
                    "arguments": { "hostId": hid_clone }
                }),
            })
            .await
    });
    let req = tokio::time::timeout(std::time::Duration::from_secs(3), rx_appr.recv())
        .await
        .expect("Approve override MUST trigger interactive approval even under policy=auto")
        .unwrap();
    assert!(mcp.respond_approval(
        &req.request_id,
        McpApprovalDecision {
            approved: false,
            ..Default::default()
        },
    ));
    let declined_resp = call_task.await.unwrap();
    assert!(!declined_resp.ok);
    assert_eq!(declined_resp.error_code.as_deref(), Some("USER_DECLINED"));

    // 2. Mixed batch (PROD + DEV): if DEV escalates to PROD while approval is pending,
    //    per-target TOCTOU recheck MUST reject even though batch already had PROD!
    let mix_args = serde_json::json!({
        "hostIds": [host_prod.id, host_dev.id],
        "command": "uptime"
    });
    let mix_resolved =
        resolve_mcp_targets(&store, &sessions, &sftp, &c, "broadcast_command", &mix_args).unwrap();
    assert!(mix_resolved.has_prod());

    // Escalate host_dev -> Prod during approval window
    store
        .batch_update_host_governance(&[HostGovernanceUpdateItem {
            host_id: host_dev.id.clone(),
            environment: Some(HostEnvironment::Prod),
            protection_mode: None,
        }])
        .unwrap();
    let recheck_err = recheck_policy_after_approval(
        &store,
        &sessions,
        &sftp,
        &c.id,
        &["sessions:exec"],
        "broadcast_command",
        &mix_args,
        &mix_resolved,
    )
    .unwrap_err();
    assert_eq!(recheck_err.0, "POLICY_CHANGED_DURING_APPROVAL");
    assert!(recheck_err.1.contains("escalated"));

    // 3. Mid-run serial/canary policy drift: adding host_dev to `denied_host_ids` while task is
    //    in flight causes `evaluate_target_execution_policy` to block host_dev as `MCP_TARGET_DENIED`!
    let frozen =
        FrozenTargetSet::from_hosts(&store, &[host_prod.clone(), host_dev.clone()]).unwrap();
    let cmd_hash = flip_core::cluster::sha256_hex_str("uptime");
    let mcp_actor = ClusterActor::McpClient {
        client_id: c.id.clone(),
        client_name: c.client_name.clone(),
    };
    assert_eq!(
        evaluate_target_execution_policy(
            &store,
            &sessions,
            &frozen,
            &frozen.targets[1],
            ClusterOperationKind::CommandExec,
            &mcp_actor,
            ClusterExecMode::ExecOnly,
            None,
            &cmd_hash,
        ),
        TargetPolicyDecision::Allow
    );

    store
        .patch_mcp_client_policy(
            &c.id,
            McpClientPolicyPatch {
                denied_host_ids: Some(vec![host_dev.id.clone()]),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(matches!(
        evaluate_target_execution_policy(
            &store,
            &sessions,
            &frozen,
            &frozen.targets[1],
            ClusterOperationKind::CommandExec,
            &mcp_actor,
            ClusterExecMode::ExecOnly,
            None,
            &cmd_hash,
        ),
        TargetPolicyDecision::Deny {
            code: "MCP_TARGET_DENIED",
            ..
        }
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn v5_m1_first_time_client_authorization_persists_initial_target_policy() {
    let (dir, store, _sessions, _sftp, mcp) = setup_m1_fixture();
    let grp_a = store
        .save_group(&GroupInput {
            label: "team-a".into(),
            environment: Some(HostEnvironment::Dev),
            protection_mode: Some(HostProtectionMode::Standard),
            ..Default::default()
        })
        .unwrap();
    let host_a = store
        .save_host(&HostInput {
            label: "a1".into(),
            address: "10.2.0.1".into(),
            port: 22,
            group_id: Some(grp_a.id.clone()),
            ..Default::default()
        })
        .unwrap();
    let _host_b = store
        .save_host(&HostInput {
            label: "b1".into(),
            address: "10.2.0.2".into(),
            port: 22,
            environment: Some(HostEnvironment::Dev),
            protection_mode: Some(HostProtectionMode::Standard),
            ..Default::default()
        })
        .unwrap();

    let mut rx_appr = mcp.subscribe_approvals();
    let mcp_c = Arc::clone(&mcp);
    let rpc_task = tokio::spawn(async move {
        mcp_c
            .handle_rpc(McpControlRpcRequest {
                caller: caller("new-agent", "fp-brand-new"),
                method: "tools/call".into(),
                params: serde_json::json!({ "name": "list_hosts", "arguments": {} }),
            })
            .await
    });

    let req = tokio::time::timeout(std::time::Duration::from_secs(3), rx_appr.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(mcp.respond_approval(
        &req.request_id,
        McpApprovalDecision {
            approved: true,
            granted_scopes: vec!["hosts:read".into(), "sessions:read".into()],
            granted_policy: Some(McpClientPolicy {
                prod_access: ProdAccessPolicy::Deny,
                target_scope_mode: McpTargetScopeMode::Allowlist,
                allowed_group_ids: vec![grp_a.id.clone()],
                ..Default::default()
            }),
            ..Default::default()
        },
    ));

    // Even on the VERY FIRST request, `new-agent` only sees `host_a` (NOT `_host_b`)!
    let resp = rpc_task.await.unwrap();
    assert!(
        resp.ok,
        "first authorized call failed: {:?}",
        resp.error_message
    );
    let hosts_arr = resp.result.unwrap()["hosts"].as_array().unwrap().clone();
    assert_eq!(hosts_arr.len(), 1);
    assert_eq!(hosts_arr[0]["id"], host_a.id);

    let _ = std::fs::remove_dir_all(&dir);
}
