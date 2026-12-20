//! v0.5 M5: Optional menu-bar keep-alive settings defaults & private session cleanup verification.

use flip_core::pty::LocalPtyOptions;
use flip_core::session::SessionManager;
use flip_core::store::settings::TerminalSettings;

#[test]
fn m5_tray_keepalive_defaults_and_legacy_deserialization() {
    let defaults = TerminalSettings::default();
    assert!(
        !defaults.keep_alive_in_tray,
        "keep_alive_in_tray must default to false so existing close behavior is unchanged"
    );
    assert!(
        defaults.close_private_on_hide,
        "close_private_on_hide must default to true for privacy hygiene"
    );

    // Legacy JSON saved before v0.5 M5 lacks keepAliveInTray / closePrivateOnHide
    let legacy_json = serde_json::json!({
        "fontFamily": "SF Mono",
        "fontSize": 13,
        "lineHeight": 1.3,
        "scrollback": 10000,
        "cursorStyle": "bar",
        "cursorBlink": true,
        "bell": false,
        "renderer": "webgl",
        "customShell": null,
        "rightClickPaste": false,
        "macOptionIsMeta": false,
        "osc52Clipboard": false,
        "pasteConfirmBytes": 4096
    });
    let parsed: TerminalSettings =
        serde_json::from_value(legacy_json).expect("legacy TerminalSettings must deserialize");
    assert!(!parsed.keep_alive_in_tray);
    assert!(parsed.close_private_on_hide);
}

#[tokio::test]
async fn m5_close_private_sessions_terminates_only_private_and_preserves_normal() {
    let sessions = SessionManager::new();

    let normal = sessions
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            enable_shell_integration: false,
            private_mode: false,
            ..Default::default()
        })
        .expect("spawn normal local session");

    let private = sessions
        .create_local_session(LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            enable_shell_integration: false,
            private_mode: true,
            ..Default::default()
        })
        .expect("spawn private local session");

    assert_eq!(sessions.list_sessions().len(), 2);

    let closed = sessions.close_private_sessions();
    assert_eq!(closed, 1, "exactly one private session should be closed");

    let remaining = sessions.list_sessions();
    assert_eq!(remaining.len(), 1, "non-private session must remain alive");
    assert_eq!(remaining[0].session_id, normal.session_id);
    assert!(!remaining[0].private_mode);
    assert!(
        sessions.get_session(&private.session_id).is_err(),
        "private session must be removed"
    );

    sessions.close_all();
}
