use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::error::{FlipError, FlipResult};

pub const DEFAULT_KEYCHAIN_SERVICE: &str = "flip";
pub const KEYCHAIN_ACCOUNT_LOCAL_KEY: &str = "localKey";

pub trait KeychainBackend: Send + Sync {
    fn get_kek(&self) -> FlipResult<Option<Zeroizing<[u8; 32]>>>;
    fn set_kek(&self, kek: &[u8; 32]) -> FlipResult<()>;
    fn delete_kek(&self) -> FlipResult<()>;
    fn is_available(&self) -> bool;
}

fn default_service_name() -> String {
    std::env::var("FLIP_KEYCHAIN_SERVICE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_KEYCHAIN_SERVICE.to_string())
}

/// Select the native OS keychain backend for the current platform:
/// - macOS: Apple Keychain (`security-framework`)
/// - Windows: Windows Credential Manager (`advapi32.dll` `CredReadW`/`CredWriteW`/`CredDeleteW`)
/// - Linux: Freedesktop Secret Service (`secret-tool`, falls back cleanly to passphrase mode if headless)
pub fn platform_keychain_backend() -> Arc<dyn KeychainBackend> {
    if std::env::var("FLIP_DISABLE_KEYCHAIN")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        return Arc::new(UnavailableKeychain);
    }

    #[cfg(target_os = "macos")]
    {
        Arc::new(MacOsKeychain::new_default())
    }
    #[cfg(target_os = "windows")]
    {
        Arc::new(WindowsCredentialKeychain::new_default())
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(LinuxSecretServiceKeychain::new_default())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Arc::new(UnavailableKeychain)
    }
}

/// Production macOS Keychain backend — stores ONLY the single 32B KEK (`flip/localKey`, §7.6).
pub struct MacOsKeychain {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    service: String,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    account: String,
}

impl MacOsKeychain {
    pub fn new_default() -> Self {
        Self {
            service: default_service_name(),
            account: KEYCHAIN_ACCOUNT_LOCAL_KEY.to_string(),
        }
    }

    pub fn with_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: KEYCHAIN_ACCOUNT_LOCAL_KEY.to_string(),
        }
    }
}

#[cfg(target_os = "macos")]
impl KeychainBackend for MacOsKeychain {
    fn get_kek(&self) -> FlipResult<Option<Zeroizing<[u8; 32]>>> {
        use security_framework::passwords::get_generic_password;
        match get_generic_password(&self.service, &self.account) {
            Ok(bytes) => {
                if bytes.len() != 32 {
                    return Err(FlipError::Keychain(format!(
                        "keychain item {}/{} has unexpected length {}",
                        self.service,
                        self.account,
                        bytes.len()
                    )));
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&bytes);
                Ok(Some(key))
            }
            Err(e) => {
                // errSecItemNotFound = -25300
                if e.code() == -25300 {
                    Ok(None)
                } else {
                    Err(FlipError::Keychain(format!(
                        "keychain read failed (code={}): {}",
                        e.code(),
                        e
                    )))
                }
            }
        }
    }

    fn set_kek(&self, kek: &[u8; 32]) -> FlipResult<()> {
        use security_framework::passwords::set_generic_password;
        set_generic_password(&self.service, &self.account, kek).map_err(|e| {
            FlipError::Keychain(format!("keychain write failed (code={}): {}", e.code(), e))
        })
    }

    fn delete_kek(&self) -> FlipResult<()> {
        use security_framework::passwords::delete_generic_password;
        match delete_generic_password(&self.service, &self.account) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == -25300 => Ok(()),
            Err(e) => Err(FlipError::Keychain(format!(
                "keychain delete failed (code={}): {}",
                e.code(),
                e
            ))),
        }
    }

    fn is_available(&self) -> bool {
        true
    }
}

#[cfg(not(target_os = "macos"))]
impl KeychainBackend for MacOsKeychain {
    fn get_kek(&self) -> FlipResult<Option<Zeroizing<[u8; 32]>>> {
        Err(FlipError::Keychain(
            "macOS Keychain unavailable on this platform".into(),
        ))
    }
    fn set_kek(&self, _kek: &[u8; 32]) -> FlipResult<()> {
        Err(FlipError::Keychain(
            "macOS Keychain unavailable on this platform".into(),
        ))
    }
    fn delete_kek(&self) -> FlipResult<()> {
        Ok(())
    }
    fn is_available(&self) -> bool {
        false
    }
}

/// Production Windows Credential Manager backend — stores ONLY the 32B KEK under `flip/localKey`
/// using Win32 `advapi32.dll` (`CredReadW`/`CredWriteW`/`CredDeleteW`).
pub struct WindowsCredentialKeychain {
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    service: String,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    account: String,
}

impl WindowsCredentialKeychain {
    pub fn new_default() -> Self {
        Self {
            service: default_service_name(),
            account: KEYCHAIN_ACCOUNT_LOCAL_KEY.to_string(),
        }
    }

    pub fn with_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: KEYCHAIN_ACCOUNT_LOCAL_KEY.to_string(),
        }
    }
}

#[cfg(target_os = "windows")]
#[allow(non_camel_case_types, clippy::upper_case_acronyms)]
mod wincred_ffi {
    use std::ffi::c_void;

    pub const CRED_TYPE_GENERIC: u32 = 1;
    pub const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
    pub const ERROR_NOT_FOUND: u32 = 1168;

    #[repr(C)]
    pub struct FILETIME {
        pub dw_low_date_time: u32,
        pub dw_high_date_time: u32,
    }

    #[repr(C)]
    pub struct CREDENTIALW {
        pub flags: u32,
        pub cred_type: u32,
        pub target_name: *mut u16,
        pub comment: *mut u16,
        pub last_written: FILETIME,
        pub credential_blob_size: u32,
        pub credential_blob: *mut u8,
        pub persist: u32,
        pub attribute_count: u32,
        pub attributes: *mut c_void,
        pub target_alias: *mut u16,
        pub user_name: *mut u16,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        pub fn CredReadW(
            target_name: *const u16,
            cred_type: u32,
            flags: u32,
            credential: *mut *mut CREDENTIALW,
        ) -> i32;
        pub fn CredWriteW(credential: *const CREDENTIALW, flags: u32) -> i32;
        pub fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
        pub fn CredFree(buffer: *mut c_void);
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn GetLastError() -> u32;
    }

    pub fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[cfg(target_os = "windows")]
impl KeychainBackend for WindowsCredentialKeychain {
    fn get_kek(&self) -> FlipResult<Option<Zeroizing<[u8; 32]>>> {
        use std::ffi::c_void;
        use wincred_ffi::*;

        let target = to_wide_nul(&format!("{}/{}", self.service, self.account));
        let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: `target` is NUL-terminated UTF-16 and `cred_ptr` is a valid out-pointer.
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(None);
            }
            return Err(FlipError::Keychain(format!(
                "Windows Credential Manager read failed (Win32 error {err})"
            )));
        }

        let res = (|| -> FlipResult<Option<Zeroizing<[u8; 32]>>> {
            // SAFETY: `cred_ptr` is non-null on success and remains valid until `CredFree`.
            let cred = unsafe { &*cred_ptr };
            if cred.credential_blob.is_null() || cred.credential_blob_size != 32 {
                return Err(FlipError::Keychain(format!(
                    "Windows Credential Manager item {}/{} has unexpected length {}",
                    self.service, self.account, cred.credential_blob_size
                )));
            }
            let slice = unsafe {
                std::slice::from_raw_parts(cred.credential_blob, cred.credential_blob_size as usize)
            };
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(slice);
            Ok(Some(key))
        })();

        // SAFETY: `cred_ptr` was allocated by `CredReadW` and must be freed with `CredFree`.
        unsafe { CredFree(cred_ptr.cast::<c_void>()) };
        res
    }

    fn set_kek(&self, kek: &[u8; 32]) -> FlipResult<()> {
        use wincred_ffi::*;

        let mut target = to_wide_nul(&format!("{}/{}", self.service, self.account));
        let mut user = to_wide_nul(&self.account);
        let mut comment = to_wide_nul("Flip Local Vault KEK (32 bytes)");
        let mut blob = Zeroizing::new(*kek);

        let cred = CREDENTIALW {
            flags: 0,
            cred_type: CRED_TYPE_GENERIC,
            target_name: target.as_mut_ptr(),
            comment: comment.as_mut_ptr(),
            last_written: FILETIME {
                dw_low_date_time: 0,
                dw_high_date_time: 0,
            },
            credential_blob_size: 32,
            credential_blob: blob.as_mut_ptr(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: std::ptr::null_mut(),
            target_alias: std::ptr::null_mut(),
            user_name: user.as_mut_ptr(),
        };

        // SAFETY: All pointers in `cred` point to live stack/Vec buffers for the duration of `CredWriteW`.
        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(FlipError::Keychain(format!(
                "Windows Credential Manager write failed (Win32 error {err})"
            )));
        }
        Ok(())
    }

    fn delete_kek(&self) -> FlipResult<()> {
        use wincred_ffi::*;

        let target = to_wide_nul(&format!("{}/{}", self.service, self.account));
        // SAFETY: `target` is NUL-terminated UTF-16.
        let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(());
            }
            return Err(FlipError::Keychain(format!(
                "Windows Credential Manager delete failed (Win32 error {err})"
            )));
        }
        Ok(())
    }

    fn is_available(&self) -> bool {
        true
    }
}

#[cfg(not(target_os = "windows"))]
impl KeychainBackend for WindowsCredentialKeychain {
    fn get_kek(&self) -> FlipResult<Option<Zeroizing<[u8; 32]>>> {
        Err(FlipError::Keychain(
            "Windows Credential Manager unavailable on this platform".into(),
        ))
    }
    fn set_kek(&self, _kek: &[u8; 32]) -> FlipResult<()> {
        Err(FlipError::Keychain(
            "Windows Credential Manager unavailable on this platform".into(),
        ))
    }
    fn delete_kek(&self) -> FlipResult<()> {
        Ok(())
    }
    fn is_available(&self) -> bool {
        false
    }
}

/// Production Linux Freedesktop Secret Service backend (`secret-tool` over D-Bus).
/// Pipes the hex-encoded 32B KEK strictly over stdin (never passed on argv) and degrades
/// cleanly (`is_available() == false`) on headless servers/containers without D-Bus.
pub struct LinuxSecretServiceKeychain {
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    service: String,
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    account: String,
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    tool_path: Option<std::path::PathBuf>,
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    require_dbus_env: bool,
}

impl LinuxSecretServiceKeychain {
    pub fn new_default() -> Self {
        Self {
            service: default_service_name(),
            account: KEYCHAIN_ACCOUNT_LOCAL_KEY.to_string(),
            tool_path: None,
            require_dbus_env: true,
        }
    }

    pub fn with_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: KEYCHAIN_ACCOUNT_LOCAL_KEY.to_string(),
            tool_path: None,
            require_dbus_env: true,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_custom_tool(
        service: impl Into<String>,
        tool_path: std::path::PathBuf,
    ) -> Self {
        Self {
            service: service.into(),
            account: KEYCHAIN_ACCOUNT_LOCAL_KEY.to_string(),
            tool_path: Some(tool_path),
            require_dbus_env: false,
        }
    }

    #[cfg(any(target_os = "linux", test))]
    fn resolve_tool_path(&self) -> Option<std::path::PathBuf> {
        if let Some(ref custom) = self.tool_path {
            return custom.is_file().then(|| custom.clone());
        }
        let path_var = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("secret-tool");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    #[cfg(any(target_os = "linux", test))]
    fn has_session_dbus(&self) -> bool {
        if !self.require_dbus_env {
            return true;
        }
        if std::env::var("DBUS_SESSION_BUS_ADDRESS")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        {
            return true;
        }
        #[cfg(target_os = "linux")]
        {
            // Standard systemd user D-Bus socket fallback
            let uid = unsafe { libc::geteuid() };
            let sock = std::path::PathBuf::from(format!("/run/user/{uid}/bus"));
            sock.exists()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

#[cfg(any(target_os = "linux", test))]
impl KeychainBackend for LinuxSecretServiceKeychain {
    fn get_kek(&self) -> FlipResult<Option<Zeroizing<[u8; 32]>>> {
        use std::process::Command;

        if !self.has_session_dbus() {
            return Err(FlipError::Keychain(
                "Linux Secret Service D-Bus session is unavailable".into(),
            ));
        }
        let Some(tool) = self.resolve_tool_path() else {
            return Err(FlipError::Keychain(
                "`secret-tool` is not installed; install libsecret-tools or use local vault passphrase".into(),
            ));
        };
        let out = Command::new(&tool)
            .args(["lookup", "service", &self.service, "account", &self.account])
            .output()
            .map_err(|e| FlipError::Keychain(format!("secret-tool lookup failed to start: {e}")))?;

        let stdout_z = Zeroizing::new(String::from_utf8_lossy(&out.stdout).trim().to_string());
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            // secret-tool exits 1 with empty stdout/stderr when no matching secret exists
            if stdout_z.is_empty() && stderr.is_empty() {
                return Ok(None);
            }
            return Err(FlipError::Keychain(format!(
                "Linux Secret Service lookup failed: {stderr}"
            )));
        }
        if stdout_z.is_empty() {
            return Ok(None);
        }

        let decoded = Zeroizing::new(
            data_encoding::HEXLOWER_PERMISSIVE
                .decode(stdout_z.as_bytes())
                .map_err(|_| {
                    FlipError::Keychain(format!(
                        "Linux Secret Service item {}/{} is not valid hex",
                        self.service, self.account
                    ))
                })?,
        );
        if decoded.len() != 32 {
            return Err(FlipError::Keychain(format!(
                "Linux Secret Service item {}/{} has unexpected length {}",
                self.service,
                self.account,
                decoded.len()
            )));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&decoded);
        Ok(Some(key))
    }

    fn set_kek(&self, kek: &[u8; 32]) -> FlipResult<()> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        if !self.has_session_dbus() {
            return Err(FlipError::Keychain(
                "Linux Secret Service D-Bus session is unavailable".into(),
            ));
        }
        let Some(tool) = self.resolve_tool_path() else {
            return Err(FlipError::Keychain(
                "`secret-tool` is not installed; install libsecret-tools or use local vault passphrase".into(),
            ));
        };
        let encoded = Zeroizing::new(data_encoding::HEXLOWER.encode(kek));
        let mut child = Command::new(&tool)
            .args([
                "store",
                "--label=Flip Local Vault KEK",
                "service",
                &self.service,
                "account",
                &self.account,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| FlipError::Keychain(format!("secret-tool store failed to start: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(encoded.as_bytes())
                .map_err(|e| FlipError::Keychain(format!("secret-tool stdin write failed: {e}")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| FlipError::Keychain(format!("secret-tool store wait failed: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(FlipError::Keychain(format!(
                "Linux Secret Service write failed: {}",
                stderr.trim()
            )));
        }
        Ok(())
    }

    fn delete_kek(&self) -> FlipResult<()> {
        use std::process::Command;

        if !self.has_session_dbus() {
            return Ok(());
        }
        let Some(tool) = self.resolve_tool_path() else {
            return Ok(());
        };
        let out = Command::new(&tool)
            .args(["clear", "service", &self.service, "account", &self.account])
            .output()
            .map_err(|e| FlipError::Keychain(format!("secret-tool clear failed to start: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if !stderr.is_empty() {
                return Err(FlipError::Keychain(format!(
                    "Linux Secret Service delete failed: {stderr}"
                )));
            }
        }
        Ok(())
    }

    fn is_available(&self) -> bool {
        self.has_session_dbus() && self.resolve_tool_path().is_some()
    }
}

#[cfg(not(any(target_os = "linux", test)))]
impl KeychainBackend for LinuxSecretServiceKeychain {
    fn get_kek(&self) -> FlipResult<Option<Zeroizing<[u8; 32]>>> {
        Err(FlipError::Keychain(
            "Linux Secret Service unavailable on this platform".into(),
        ))
    }
    fn set_kek(&self, _kek: &[u8; 32]) -> FlipResult<()> {
        Err(FlipError::Keychain(
            "Linux Secret Service unavailable on this platform".into(),
        ))
    }
    fn delete_kek(&self) -> FlipResult<()> {
        Ok(())
    }
    fn is_available(&self) -> bool {
        false
    }
}

/// In-memory Keychain backend for unit/integration tests.
#[derive(Default)]
pub struct InMemoryKeychain {
    kek: Mutex<Option<Zeroizing<[u8; 32]>>>,
}

impl KeychainBackend for InMemoryKeychain {
    fn get_kek(&self) -> FlipResult<Option<Zeroizing<[u8; 32]>>> {
        Ok(self.kek.lock().unwrap().clone())
    }
    fn set_kek(&self, kek: &[u8; 32]) -> FlipResult<()> {
        *self.kek.lock().unwrap() = Some(Zeroizing::new(*kek));
        Ok(())
    }
    fn delete_kek(&self) -> FlipResult<()> {
        *self.kek.lock().unwrap() = None;
        Ok(())
    }
    fn is_available(&self) -> bool {
        true
    }
}

/// Mock unavailable Keychain backend for testing Argon2id passphrase fallback.
pub struct UnavailableKeychain;

impl KeychainBackend for UnavailableKeychain {
    fn get_kek(&self) -> FlipResult<Option<Zeroizing<[u8; 32]>>> {
        Err(FlipError::Keychain("keychain locked or unavailable".into()))
    }
    fn set_kek(&self, _kek: &[u8; 32]) -> FlipResult<()> {
        Err(FlipError::Keychain("keychain locked or unavailable".into()))
    }
    fn delete_kek(&self) -> FlipResult<()> {
        Ok(())
    }
    fn is_available(&self) -> bool {
        false
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::store::new_uuid_v7;

    #[test]
    fn linux_secret_service_roundtrip_pipes_secret_via_stdin_never_argv() {
        let dir = std::env::temp_dir().join(format!("flip-kc-test-{}", new_uuid_v7()));
        fs::create_dir_all(&dir).unwrap();
        let store_file = dir.join("secret.hex");
        let argv_log = dir.join("argv.log");
        let mock_tool = dir.join("mock-secret-tool.sh");

        let script = format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> "{argv}"
cmd="$1"
case "$cmd" in
  store)
    cat > "{store}"
    ;;
  lookup)
    if [ -f "{store}" ]; then
      cat "{store}"
    else
      exit 1
    fi
    ;;
  clear)
    rm -f "{store}"
    ;;
  *)
    exit 2
    ;;
esac
"#,
            argv = argv_log.display(),
            store = store_file.display()
        );
        fs::write(&mock_tool, script).unwrap();
        fs::set_permissions(&mock_tool, fs::Permissions::from_mode(0o700)).unwrap();

        let kc = LinuxSecretServiceKeychain::with_custom_tool("flip-test", mock_tool);
        assert!(kc.is_available());
        assert!(kc.get_kek().unwrap().is_none());

        let expected = [0xA5u8; 32];
        let expected_hex = data_encoding::HEXLOWER.encode(&expected);
        kc.set_kek(&expected).unwrap();

        // Secret MUST NEVER appear in CLI argv!
        let logged_argv = fs::read_to_string(&argv_log).unwrap();
        assert!(!logged_argv.contains(&expected_hex));

        // Roundtrip lookup matches exact 32 bytes
        let got = kc.get_kek().unwrap().expect("stored KEK must be found");
        assert_eq!(&*got, &expected);

        // Corrupted length is rejected
        fs::write(&store_file, "deadbeef").unwrap();
        assert!(kc.get_kek().is_err());

        // Clear removes entry cleanly
        kc.delete_kek().unwrap();
        assert!(kc.get_kek().unwrap().is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
