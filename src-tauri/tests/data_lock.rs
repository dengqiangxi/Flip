#[cfg(unix)]
#[test]
fn second_gui_exits_before_opening_a_locked_database() {
    use flip_core::paths::{AdvisoryLock, FlipPaths};
    let dir =
        std::env::temp_dir().join(format!("flip-gui-lock-{}", flip_core::store::new_uuid_v7()));
    let paths = FlipPaths::from_data_dir(dir.clone());
    paths.ensure_dirs().unwrap();
    let _guard = AdvisoryLock::try_acquire(&paths.lock_path).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_flip"))
        .env("FLIP_DISABLE_KEYCHAIN", "1")
        .env("FLIP_DATA_DIR", &dir)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("another flip instance"));
    assert!(!paths.db_path.exists());
    let _ = std::fs::remove_dir_all(dir);
}
