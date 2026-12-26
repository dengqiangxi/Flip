//! macOS-specific platform integrations (AppKit file pickers, clipboard, Finder, process metrics,
//! Touch ID LocalAuthentication, and Carbon global Quake hotkey).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use flip_core::error::{FlipError, FlipErrorPayload};
use tauri::{AppHandle, Manager};

pub fn open_external_url(url: &str) -> Result<(), FlipErrorPayload> {
    Command::new("/usr/bin/open")
        .arg("--")
        .arg(url)
        .spawn()
        .map_err(|e| FlipError::Io(e).to_payload())?;
    Ok(())
}

pub fn open_local_file(path: &Path) -> Result<(), FlipErrorPayload> {
    Command::new("/usr/bin/open")
        .arg("--")
        .arg(path)
        .spawn()
        .map_err(|e| FlipError::Io(e).to_payload())?;
    Ok(())
}

pub fn reveal_in_file_manager(path: &Path) -> Result<(), FlipErrorPayload> {
    Command::new("/usr/bin/open")
        .arg("-R")
        .arg(path)
        .spawn()
        .map_err(|e| FlipError::Storage(format!("failed to reveal in Finder: {e}")).to_payload())?;
    Ok(())
}

pub async fn clipboard_read_text() -> Result<String, FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(|| {
        let out = Command::new("/usr/bin/pbpaste")
            .env("LANG", "en_US.UTF-8")
            .output()
            .map_err(|e| FlipError::Io(e).to_payload())?;
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    })
    .await
    .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
}

pub async fn clipboard_write_text(text: String) -> Result<(), FlipErrorPayload> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut child = Command::new("/usr/bin/pbcopy")
            .env("LANG", "en_US.UTF-8")
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| FlipError::Io(e).to_payload())?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| FlipError::Io(e).to_payload())?;
        }
        let _ = child.wait();
        Ok(())
    })
    .await
    .map_err(|e| FlipError::Io(std::io::Error::other(e.to_string())).to_payload())?
}

pub fn list_webkit_pids_and_rss() -> Vec<(u32, f64)> {
    let out = Command::new("ps")
        .args(["-axo", "pid=,rss=,comm="])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default();
    let mut res = Vec::new();
    for line in out.lines() {
        if line.contains("com.apple.WebKit.") {
            let mut parts = line.split_whitespace();
            if let (Some(pid_s), Some(rss_s)) = (parts.next(), parts.next())
                && let (Ok(pid), Ok(rss_kb)) = (pid_s.parse::<u32>(), rss_s.parse::<f64>())
            {
                res.push((pid, rss_kb / 1024.0));
            }
        }
    }
    res
}

pub fn self_rss_mib() -> f64 {
    let pid = std::process::id().to_string();
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default();
    out.trim().parse::<f64>().unwrap_or(0.0) / 1024.0
}

pub async fn pick_local_path(
    app: &AppHandle,
    title: Option<String>,
    resolved_dir: Option<PathBuf>,
    dir_only: bool,
    both: bool,
    hidden: bool,
) -> Result<Option<String>, FlipErrorPayload> {
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<Option<String>, String>>();
    app.run_on_main_thread(move || {
        use objc2::MainThreadMarker;
        use objc2_app_kit::{NSModalResponseOK, NSOpenPanel};
        use objc2_foundation::{NSString, NSURL};

        let Some(mtm) = MainThreadMarker::new() else {
            let _ = tx.send(Err("NSOpenPanel must run on the main thread".into()));
            return;
        };
        let panel = NSOpenPanel::openPanel(mtm);
        panel.setCanChooseFiles(both || !dir_only);
        panel.setCanChooseDirectories(both || dir_only);
        panel.setAllowsMultipleSelection(false);
        panel.setShowsHiddenFiles(hidden);
        panel.setTreatsFilePackagesAsDirectories(true);
        panel.setCanCreateDirectories(both || dir_only);
        if let Some(ref t) = title
            && !t.trim().is_empty()
        {
            let ns_title = NSString::from_str(t.trim());
            panel.setTitle(Some(&ns_title));
        }
        if let Some(ref dir) = resolved_dir {
            let ns_dir = NSString::from_str(&dir.to_string_lossy());
            let url = NSURL::fileURLWithPath_isDirectory(&ns_dir, true);
            panel.setDirectoryURL(Some(&url));
        }
        let response = panel.runModal();
        if response == NSModalResponseOK {
            let picked = panel.URL().and_then(|u| u.path()).map(|p| p.to_string());
            let _ = tx.send(Ok(picked));
        } else {
            let _ = tx.send(Ok(None));
        }
    })
    .map_err(|e| FlipError::Storage(format!("failed to open file dialog: {e}")).to_payload())?;

    rx.await
        .map_err(|e| FlipError::Storage(format!("file dialog channel closed: {e}")).to_payload())?
        .map_err(|e| FlipError::Storage(e).to_payload())
}

pub async fn pick_local_paths(
    app: &AppHandle,
    title: Option<String>,
    resolved_dir: Option<PathBuf>,
    dir_only: bool,
    both: bool,
    multiple: bool,
    hidden: bool,
) -> Result<Option<Vec<String>>, FlipErrorPayload> {
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<Option<Vec<String>>, String>>();
    app.run_on_main_thread(move || {
        use objc2::MainThreadMarker;
        use objc2_app_kit::{NSModalResponseOK, NSOpenPanel};
        use objc2_foundation::{NSString, NSURL};

        let Some(mtm) = MainThreadMarker::new() else {
            let _ = tx.send(Err("NSOpenPanel must run on the main thread".into()));
            return;
        };
        let panel = NSOpenPanel::openPanel(mtm);
        panel.setCanChooseFiles(both || !dir_only);
        panel.setCanChooseDirectories(both || dir_only);
        panel.setAllowsMultipleSelection(multiple);
        panel.setShowsHiddenFiles(hidden);
        panel.setTreatsFilePackagesAsDirectories(true);
        panel.setCanCreateDirectories(both || dir_only);
        if let Some(ref t) = title
            && !t.trim().is_empty()
        {
            let ns_title = NSString::from_str(t.trim());
            panel.setTitle(Some(&ns_title));
        }
        if let Some(ref dir) = resolved_dir {
            let ns_dir = NSString::from_str(&dir.to_string_lossy());
            let url = NSURL::fileURLWithPath_isDirectory(&ns_dir, true);
            panel.setDirectoryURL(Some(&url));
        }
        let response = panel.runModal();
        if response == NSModalResponseOK {
            let urls = panel.URLs();
            let mut out = Vec::new();
            for u in urls.iter() {
                if let Some(p) = u.path() {
                    out.push(p.to_string());
                }
            }
            let _ = tx.send(Ok(if out.is_empty() { None } else { Some(out) }));
        } else {
            let _ = tx.send(Ok(None));
        }
    })
    .map_err(|e| FlipError::Storage(format!("failed to open file dialog: {e}")).to_payload())?;

    rx.await
        .map_err(|e| FlipError::Storage(format!("file dialog channel closed: {e}")).to_payload())?
        .map_err(|e| FlipError::Storage(e).to_payload())
}

// =========================================================================
// macOS LocalAuthentication (Touch ID / Device Owner Auth)
// =========================================================================

#[link(name = "LocalAuthentication", kind = "framework")]
unsafe extern "C" {}

const LA_POLICY_BIOMETRICS: isize = 1;
const LA_POLICY_DEVICE_OWNER_AUTH: isize = 2;

pub fn check_biometric_status() -> super::BiometricStatus {
    use objc2::msg_send;
    use objc2::rc::{Retained, autoreleasepool};
    use objc2::runtime::{AnyClass, AnyObject, Bool};
    use objc2_foundation::NSString;

    autoreleasepool(|_| {
        let Some(cls) = AnyClass::get(c"LAContext") else {
            return super::BiometricStatus {
                available: false,
                biometry_type: "none".to_string(),
                message: Some("LocalAuthentication framework unavailable".to_string()),
            };
        };

        let raw: *mut AnyObject = unsafe { msg_send![cls, new] };
        let Some(ctx) = (unsafe { Retained::<AnyObject>::from_raw(raw) }) else {
            return super::BiometricStatus {
                available: false,
                biometry_type: "none".to_string(),
                message: Some("Failed to allocate LAContext".to_string()),
            };
        };

        let mut bio_err: *mut AnyObject = std::ptr::null_mut();
        let can_bio: Bool = unsafe {
            msg_send![&*ctx, canEvaluatePolicy: LA_POLICY_BIOMETRICS, error: &mut bio_err]
        };
        if can_bio.as_bool() {
            let bio_kind: isize = unsafe { msg_send![&*ctx, biometryType] };
            let label = match bio_kind {
                1 => "touch_id",
                2 => "face_id",
                4 => "optic_id",
                _ => "biometrics",
            };
            return super::BiometricStatus {
                available: true,
                biometry_type: label.to_string(),
                message: None,
            };
        }

        let mut owner_err: *mut AnyObject = std::ptr::null_mut();
        let can_owner: Bool = unsafe {
            msg_send![&*ctx, canEvaluatePolicy: LA_POLICY_DEVICE_OWNER_AUTH, error: &mut owner_err]
        };
        if can_owner.as_bool() {
            let detail = if !bio_err.is_null() {
                let desc: Option<Retained<NSString>> =
                    unsafe { msg_send![bio_err, localizedDescription] };
                desc.map(|s| s.to_string())
            } else {
                None
            };
            return super::BiometricStatus {
                available: true,
                biometry_type: "device_passcode".to_string(),
                message: detail,
            };
        }

        let err_msg = if !owner_err.is_null() {
            let desc: Option<Retained<NSString>> =
                unsafe { msg_send![owner_err, localizedDescription] };
            desc.map(|s| s.to_string())
        } else {
            None
        };
        super::BiometricStatus {
            available: false,
            biometry_type: "none".to_string(),
            message: err_msg,
        }
    })
}

pub async fn verify_touch_id(reason: &str) -> Result<(), FlipErrorPayload> {
    let reason_owned = reason.trim().to_string();
    let reason_final = if reason_owned.is_empty() {
        "Unlock Flip credential vault".to_string()
    } else {
        reason_owned
    };

    tauri::async_runtime::spawn_blocking(move || {
        use objc2::msg_send;
        use objc2::rc::{Retained, autoreleasepool};
        use objc2::runtime::{AnyClass, AnyObject, Bool};
        use objc2_foundation::NSString;
        use std::sync::mpsc;
        use std::time::Duration;

        autoreleasepool(|_| {
            let Some(cls) = AnyClass::get(c"LAContext") else {
                return Err(FlipError::Keychain(
                    "LocalAuthentication framework is unavailable on this macOS host".into(),
                )
                .to_payload());
            };
            let raw: *mut AnyObject = unsafe { msg_send![cls, new] };
            let Some(ctx) = (unsafe { Retained::<AnyObject>::from_raw(raw) }) else {
                return Err(
                    FlipError::Keychain("failed to initialize LAContext".into()).to_payload(),
                );
            };

            let mut err_ptr: *mut AnyObject = std::ptr::null_mut();
            let can_eval: Bool = unsafe {
                msg_send![&*ctx, canEvaluatePolicy: LA_POLICY_DEVICE_OWNER_AUTH, error: &mut err_ptr]
            };
            if !can_eval.as_bool() {
                let detail = if !err_ptr.is_null() {
                    let desc: Option<Retained<NSString>> =
                        unsafe { msg_send![err_ptr, localizedDescription] };
                    desc.map(|s| s.to_string())
                } else {
                    None
                }
                .unwrap_or_else(|| "Biometric authentication is unavailable".into());
                return Err(FlipError::Keychain(detail).to_payload());
            }

            let (tx, rx) = mpsc::channel::<Result<(), String>>();
            let tx_cell = std::sync::Mutex::new(Some(tx));
            let reply_block = block2::RcBlock::new(move |success: Bool, err: *mut AnyObject| {
                let outcome = if success.as_bool() {
                    Ok(())
                } else {
                    let msg = if !err.is_null() {
                        autoreleasepool(|_| {
                            let desc: Option<Retained<NSString>> =
                                unsafe { msg_send![err, localizedDescription] };
                            desc.map(|s| s.to_string())
                        })
                        .unwrap_or_else(|| "Authentication failed".into())
                    } else {
                        "Authentication cancelled".into()
                    };
                    Err(msg)
                };
                if let Ok(mut guard) = tx_cell.lock()
                    && let Some(sender) = guard.take()
                {
                    let _ = sender.send(outcome);
                }
            });

            let ns_reason = NSString::from_str(&reason_final);
            let _: () = unsafe {
                msg_send![
                    &*ctx,
                    evaluatePolicy: LA_POLICY_DEVICE_OWNER_AUTH,
                    localizedReason: &*ns_reason,
                    reply: &*reply_block
                ]
            };

            match rx.recv_timeout(Duration::from_secs(120)) {
                Ok(Ok(())) => Ok(()),
                Ok(Err(msg)) => Err(FlipError::Keychain(msg).to_payload()),
                Err(_) => {
                    let _: () = unsafe { msg_send![&*ctx, invalidate] };
                    Err(FlipError::Keychain("Touch ID authentication timed out".into())
                        .to_payload())
                }
            }
        })
    })
    .await
    .map_err(|e| FlipError::Keychain(format!("Touch ID task join error: {e}")).to_payload())?
}

// =========================================================================
// macOS Global Hotkey + Quake Drop-Down Window (Carbon RegisterEventHotKey)
// =========================================================================

mod carbon_hotkey {
    use std::ffi::c_void;
    use std::sync::{Mutex, OnceLock};

    use flip_core::error::{FlipError, FlipErrorPayload};
    use tauri::{AppHandle, Manager, PhysicalPosition, PhysicalSize};

    type OSStatus = i32;
    type EventTargetRef = *mut c_void;
    type EventHandlerCallRef = *mut c_void;
    type EventRef = *mut c_void;
    type EventHandlerRef = *mut c_void;
    type EventHotKeyRef = *mut c_void;

    #[repr(C)]
    struct EventTypeSpec {
        event_class: u32,
        event_kind: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct EventHotKeyID {
        signature: u32,
        id: u32,
    }

    const K_EVENT_CLASS_KEYBOARD: u32 = u32::from_be_bytes(*b"keyb");
    const K_EVENT_HOT_KEY_PRESSED: u32 = 5;
    const K_EVENT_PARAM_DIRECT_OBJECT: u32 = u32::from_be_bytes(*b"----");
    const TYPE_EVENT_HOT_KEY_ID: u32 = u32::from_be_bytes(*b"hkid");
    const FLIP_HOTKEY_SIGNATURE: u32 = u32::from_be_bytes(*b"FLIP");
    const FLIP_HOTKEY_ID: u32 = 1;

    #[link(name = "Carbon", kind = "framework")]
    unsafe extern "C" {
        fn GetApplicationEventTarget() -> EventTargetRef;
        fn InstallEventHandler(
            in_target: EventTargetRef,
            in_handler: extern "C" fn(EventHandlerCallRef, EventRef, *mut c_void) -> OSStatus,
            in_num_types: u32,
            in_list: *const EventTypeSpec,
            in_user_data: *mut c_void,
            out_ref: *mut EventHandlerRef,
        ) -> OSStatus;
        fn GetEventParameter(
            in_event: EventRef,
            in_name: u32,
            in_desired_type: u32,
            out_actual_type: *mut u32,
            in_buffer_size: u32,
            out_actual_size: *mut u32,
            out_data: *mut c_void,
        ) -> OSStatus;
        fn RegisterEventHotKey(
            in_hot_key_code: u32,
            in_hot_key_modifiers: u32,
            in_hot_key_id: EventHotKeyID,
            in_target: EventTargetRef,
            in_options: u32,
            out_ref: *mut EventHotKeyRef,
        ) -> OSStatus;
        fn UnregisterEventHotKey(in_hot_key: EventHotKeyRef) -> OSStatus;
    }

    struct HotkeyRuntime {
        handler_installed: bool,
        hotkey_ref: usize,
        app: Option<AppHandle>,
        quake_mode: bool,
    }

    fn runtime() -> &'static Mutex<HotkeyRuntime> {
        static STATE: OnceLock<Mutex<HotkeyRuntime>> = OnceLock::new();
        STATE.get_or_init(|| {
            Mutex::new(HotkeyRuntime {
                handler_installed: false,
                hotkey_ref: 0,
                app: None,
                quake_mode: false,
            })
        })
    }

    extern "C" fn hotkey_handler(
        _next_handler: EventHandlerCallRef,
        event: EventRef,
        _user_data: *mut c_void,
    ) -> OSStatus {
        let mut hk_id = EventHotKeyID {
            signature: 0,
            id: 0,
        };
        let status = unsafe {
            GetEventParameter(
                event,
                K_EVENT_PARAM_DIRECT_OBJECT,
                TYPE_EVENT_HOT_KEY_ID,
                std::ptr::null_mut(),
                std::mem::size_of::<EventHotKeyID>() as u32,
                std::ptr::null_mut(),
                (&mut hk_id as *mut EventHotKeyID).cast::<c_void>(),
            )
        };
        if status != 0 || hk_id.signature != FLIP_HOTKEY_SIGNATURE || hk_id.id != FLIP_HOTKEY_ID {
            return -9874; // eventNotHandledErr
        }

        let snapshot = runtime()
            .lock()
            .ok()
            .and_then(|st| st.app.clone().map(|a| (a, st.quake_mode)));
        if let Some((app, quake_mode)) = snapshot {
            toggle_main_window(&app, quake_mode);
        }
        0
    }

    fn toggle_main_window(app: &AppHandle, quake_mode: bool) {
        use objc2::runtime::{AnyObject, Bool};
        use objc2::{MainThreadMarker, msg_send};
        use objc2_app_kit::NSApplication;

        let Some(win) = app.get_webview_window("main") else {
            return;
        };
        let is_visible = win.is_visible().unwrap_or(false);
        let is_minimized = win.is_minimized().unwrap_or(false);
        let app_active = MainThreadMarker::new()
            .map(|mtm| {
                let ns_app = NSApplication::sharedApplication(mtm);
                let active: Bool = unsafe { msg_send![&*ns_app, isActive] };
                active.as_bool()
            })
            .unwrap_or_else(|| win.is_focused().unwrap_or(false));

        if is_visible && !is_minimized && app_active {
            if let Some(mtm) = MainThreadMarker::new() {
                let ns_app = NSApplication::sharedApplication(mtm);
                let _: () = unsafe { msg_send![&*ns_app, hide: std::ptr::null::<AnyObject>()] };
            } else {
                let _ = win.hide();
            }
            return;
        }

        let monitor = win
            .current_monitor()
            .ok()
            .flatten()
            .or_else(|| win.primary_monitor().ok().flatten());
        if quake_mode
            && !win.is_fullscreen().unwrap_or(false)
            && let Some(mon) = monitor
        {
            let pos = mon.position();
            let size = mon.size();
            let scale = mon.scale_factor();
            let target_w = size.width.max(760);
            let target_h = (((size.height as f64) * 0.52).round() as u32).max(480);
            let menubar_offset = (28.0 * scale).round() as i32;
            let _ = win.set_size(PhysicalSize::new(target_w, target_h));
            let _ = win.set_position(PhysicalPosition::new(pos.x, pos.y + menubar_offset));
        }

        let _ = win.unminimize();
        let _ = win.show();
        if let Some(mtm) = MainThreadMarker::new() {
            let ns_app = NSApplication::sharedApplication(mtm);
            let _: () = unsafe { msg_send![&*ns_app, activateIgnoringOtherApps: Bool::YES] };
        }
        let _ = win.set_focus();
    }

    pub fn sync_on_main_thread(
        app: &AppHandle,
        spec: Option<&str>,
        quake_mode: bool,
    ) -> Result<(), FlipErrorPayload> {
        let mut st = runtime()
            .lock()
            .map_err(|_| FlipError::Storage("hotkey runtime mutex poisoned".into()).to_payload())?;
        if st.hotkey_ref != 0 {
            unsafe {
                let _ = UnregisterEventHotKey(st.hotkey_ref as EventHotKeyRef);
            }
            st.hotkey_ref = 0;
        }
        st.app = Some(app.clone());
        st.quake_mode = quake_mode;

        let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        let Some((keycode, modifiers)) = super::super::parse_global_hotkey_spec(raw) else {
            return Err(FlipError::InvalidArgument(format!(
                "invalid global hotkey '{raw}' (use e.g. Option+Space, Ctrl+`, Cmd+Shift+Space, or F12)"
            ))
            .to_payload());
        };

        let target = unsafe { GetApplicationEventTarget() };
        if !st.handler_installed {
            let event_type = EventTypeSpec {
                event_class: K_EVENT_CLASS_KEYBOARD,
                event_kind: K_EVENT_HOT_KEY_PRESSED,
            };
            let mut handler_ref: EventHandlerRef = std::ptr::null_mut();
            let install_status = unsafe {
                InstallEventHandler(
                    target,
                    hotkey_handler,
                    1,
                    &event_type,
                    std::ptr::null_mut(),
                    &mut handler_ref,
                )
            };
            if install_status != 0 {
                return Err(FlipError::Storage(format!(
                    "failed to install Carbon hotkey handler (OSStatus={install_status})"
                ))
                .to_payload());
            }
            st.handler_installed = true;
        }

        let mut hk_ref: EventHotKeyRef = std::ptr::null_mut();
        let reg_status = unsafe {
            RegisterEventHotKey(
                keycode,
                modifiers,
                EventHotKeyID {
                    signature: FLIP_HOTKEY_SIGNATURE,
                    id: FLIP_HOTKEY_ID,
                },
                target,
                0,
                &mut hk_ref,
            )
        };
        if reg_status != 0 {
            return Err(FlipError::Storage(format!(
                "failed to register global hotkey '{raw}' (OSStatus={reg_status}; it may be reserved by macOS or another app)"
            ))
            .to_payload());
        }
        st.hotkey_ref = hk_ref as usize;
        tracing::info!(hotkey = raw, quake_mode, "registered macOS global hotkey");
        Ok(())
    }

    pub fn unregister() {
        if let Ok(mut st) = runtime().lock()
            && st.hotkey_ref != 0
        {
            unsafe {
                let _ = UnregisterEventHotKey(st.hotkey_ref as EventHotKeyRef);
            }
            st.hotkey_ref = 0;
        }
    }
}

pub fn sync_global_hotkey(
    app: &AppHandle,
    spec: Option<&str>,
    quake_mode: bool,
) -> Result<(), FlipErrorPayload> {
    carbon_hotkey::sync_on_main_thread(app, spec, quake_mode)
}

pub fn unregister_global_hotkey() {
    carbon_hotkey::unregister();
}

/// Reveal a Tauri window and explicitly activate Flip's `NSApplication` into the foreground.
/// Uses modern macOS 14+ `NSApplication.activate()` alongside `NSRunningApplication` activation
/// options and `NSWindow.orderFrontRegardless()` / `makeKeyAndOrderFront:`.
pub fn reveal_and_activate_window(window: &tauri::WebviewWindow) {
    let win = window.clone();
    let app = window.app_handle().clone();
    let _ = app.run_on_main_thread(move || {
        use objc2::runtime::{AnyObject, Bool};
        use objc2::{MainThreadMarker, msg_send, sel};
        use objc2_app_kit::{
            NSApplication, NSApplicationActivationOptions, NSApplicationActivationPolicy,
            NSRunningApplication,
        };

        let _ = win.unminimize();
        let _ = win.show();
        if let Some(mtm) = MainThreadMarker::new() {
            let ns_app = NSApplication::sharedApplication(mtm);
            let _ = ns_app.setActivationPolicy(NSApplicationActivationPolicy::Regular);
            let current = NSRunningApplication::currentApplication();
            #[allow(deprecated)]
            let opts = NSApplicationActivationOptions::ActivateAllWindows
                | NSApplicationActivationOptions::ActivateIgnoringOtherApps;
            let _ = current.activateWithOptions(opts);
            let has_modern_activate: Bool =
                unsafe { msg_send![&*ns_app, respondsToSelector: sel!(activate)] };
            if has_modern_activate.as_bool() {
                let _: () = unsafe { msg_send![&*ns_app, activate] };
            }
            let _: () = unsafe { msg_send![&*ns_app, activateIgnoringOtherApps: Bool::YES] };
        }
        if let Ok(raw_win) = win.ns_window() {
            let ns_win = raw_win as *mut AnyObject;
            if !ns_win.is_null() {
                unsafe {
                    let nil: *const AnyObject = std::ptr::null();
                    let _: () = msg_send![ns_win, makeKeyAndOrderFront: nil];
                    let _: () = msg_send![ns_win, orderFrontRegardless];
                }
            }
        }
        let _ = win.set_focus();
    });
}
