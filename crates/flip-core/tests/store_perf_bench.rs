use std::sync::Arc;
use std::time::Instant;

use flip_core::keychain::InMemoryKeychain;
use flip_core::paths::FlipPaths;
use flip_core::store::Store;
use flip_core::store::entities::{
    GroupInput, HostEnvironment, HostInput, HostProtectionMode, SshConfigData,
};

fn temp_store() -> (Store, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("flip_bench_{}", uuid::Uuid::now_v7()));
    let paths = FlipPaths::from_data_dir(dir.clone());
    let store = Store::open(&paths, Arc::new(InMemoryKeychain::default())).unwrap();
    (store, dir)
}

#[test]
#[ignore]
fn bench_500_hosts_store_operations() {
    const N: usize = 500;
    let (store, dir) = temp_store();

    // Seed a 2-level group hierarchy
    let g_root = store
        .save_group(&GroupInput {
            label: "Prod".into(),
            environment: Some(HostEnvironment::Prod),
            protection_mode: Some(HostProtectionMode::Guarded),
            ..Default::default()
        })
        .unwrap();
    let g_child = store
        .save_group(&GroupInput {
            label: "Payments".into(),
            parent_group_id: Some(g_root.id.clone()),
            ..Default::default()
        })
        .unwrap();

    // 1. 500-host import loop (save_host + get_host)
    let t_import = Instant::now();
    let mut host_ids = Vec::with_capacity(N);
    for i in 0..N {
        let saved = store
            .save_host(&HostInput {
                label: format!("host-{i:04}"),
                address: format!("10.0.{}.{}", i / 256, i % 256),
                port: 22,
                group_id: Some(g_child.id.clone()),
                is_favorite: i < 10,
                tags: vec![format!("tier-{}", i % 5), "linux".into()],
                ssh_config: SshConfigData {
                    username: Some("ops".into()),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        let fetched = store.get_host(&saved.id).unwrap();
        assert_eq!(fetched.id, saved.id);
        host_ids.push(saved.id);
    }
    let import_ms = t_import.elapsed().as_secs_f64() * 1000.0;

    // 2. list_hosts on 500-host vault
    let t_list = Instant::now();
    let all = store.list_hosts().unwrap();
    let list_ms = t_list.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(all.len(), N);

    // 3. 500 sequential get_host calls
    let t_get = Instant::now();
    for id in &host_ids {
        let h = store.get_host(id).unwrap();
        assert_eq!(h.effective_environment, HostEnvironment::Prod);
    }
    let get_ms = t_get.elapsed().as_secs_f64() * 1000.0;

    // 4. Tray favorite host labels (optimized: list_favorite_host_labels)
    let t_fav = Instant::now();
    let favs = store.list_favorite_host_labels().unwrap();
    let fav_ms = t_fav.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(favs.len(), 10);

    println!("=== POST-FIX 500-HOST BENCHMARK ===");
    println!("import_loop (500x save_host + get_host): {import_ms:.2} ms");
    println!("list_hosts (500 hosts):                  {list_ms:.2} ms");
    println!("500x sequential get_host:                {get_ms:.2} ms");
    println!("list_favorite_host_labels (500 hosts):   {fav_ms:.2} ms");

    let _ = std::fs::remove_dir_all(&dir);
}
