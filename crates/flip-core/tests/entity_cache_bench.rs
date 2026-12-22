use std::sync::Arc;
use std::time::Instant;

use flip_core::keychain::InMemoryKeychain;
use flip_core::mcp::policy::McpVisibilityContext;
use flip_core::paths::FlipPaths;
use flip_core::store::entities::{
    GroupInput, HostEnvironment, HostInput, HostProtectionMode, SshConfigData,
};
use flip_core::store::{Store, new_uuid_v7};

#[test]
#[ignore]
fn bench_500_host_vault() {
    let dir = std::env::temp_dir().join(format!("flip-bench-500-{}", new_uuid_v7()));
    let paths = FlipPaths::from_data_dir(dir.clone());
    let kc = Arc::new(InMemoryKeychain::default());
    let store = Store::open(&paths, kc).unwrap();

    // Create 10 groups
    let mut group_ids: Vec<String> = Vec::new();
    for g in 0..10 {
        let grp = store
            .save_group(&GroupInput {
                id: None,
                label: format!("group-{g:02}"),
                parent_group_id: if g > 0 && g % 2 == 1 {
                    Some(group_ids[g - 1].clone())
                } else {
                    None
                },
                environment: Some(if g % 3 == 0 {
                    HostEnvironment::Prod
                } else {
                    HostEnvironment::Dev
                }),
                protection_mode: Some(if g % 3 == 0 {
                    HostProtectionMode::StrictReadonly
                } else {
                    HostProtectionMode::Standard
                }),
                ssh_config: SshConfigData {
                    username: Some("deploy".into()),
                    ..Default::default()
                },
                password: None,
                clear_password: false,
                proxy_password: None,
                clear_proxy_password: false,
            })
            .unwrap();
        group_ids.push(grp.id);
    }

    // 1. 500-host import loop (save_host + get_host)
    let mut host_ids = Vec::with_capacity(500);
    let t_import = Instant::now();
    for i in 0..500 {
        let saved = store
            .save_host(&HostInput {
                id: None,
                label: format!("srv-{i:04}"),
                address: format!("10.0.{}.{}", i / 256, i % 256),
                port: 22,
                group_id: Some(group_ids[i % group_ids.len()].clone()),
                ssh_config: SshConfigData {
                    username: Some("ubuntu".into()),
                    ..Default::default()
                },
                tags: vec![format!("tier-{}", i % 5), format!("region-{}", i % 3)],
                ..Default::default()
            })
            .unwrap();
        let fetched = store.get_host(&saved.id).unwrap();
        assert_eq!(fetched.id, saved.id);
        host_ids.push(saved.id);
    }
    let import_dur = t_import.elapsed();

    // Re-open store for true cold list_hosts measurement
    drop(store);
    let store = Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap();

    // 2. Cold list_hosts
    let t_cold = Instant::now();
    let cold_hosts = store.list_hosts().unwrap();
    let cold_dur = t_cold.elapsed();
    assert_eq!(cold_hosts.len(), 500);

    // 3. Warm list_hosts (50 iterations)
    let warm_iters = 50;
    let t_warm = Instant::now();
    for _ in 0..warm_iters {
        let h = store.list_hosts().unwrap();
        assert_eq!(h.len(), 500);
    }
    let warm_total = t_warm.elapsed();

    // 4. 500 sequential get_host calls
    let t_get = Instant::now();
    for hid in &host_ids {
        let h = store.get_host(hid).unwrap();
        assert_eq!(&h.id, hid);
    }
    let get_500_dur = t_get.elapsed();

    // 5. Repeated McpVisibilityContext::build (50 iterations)
    let policy_iters = 50;
    let t_policy = Instant::now();
    for _ in 0..policy_iters {
        let ctx = McpVisibilityContext::build(&store);
        assert_eq!(ctx.hosts_by_id.len(), 500);
    }
    let policy_total = t_policy.elapsed();

    println!("=== 500-Host Vault Benchmark ===");
    println!("500-host import loop (save_host + get_host): {:?}", import_dur);
    println!("Cold list_hosts:                             {:?}", cold_dur);
    println!(
        "Warm list_hosts ({warm_iters}x total / avg):          {:?} / {:?}",
        warm_total,
        warm_total / warm_iters
    );
    println!("500 sequential get_host calls:               {:?}", get_500_dur);
    println!(
        "McpVisibilityContext::build ({policy_iters}x total / avg): {:?} / {:?}",
        policy_total,
        policy_total / policy_iters
    );

    let _ = std::fs::remove_dir_all(&dir);
}
