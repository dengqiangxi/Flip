use std::sync::Mutex;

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

/// Production macOS Keychain backend — stores ONLY the single 32B KEK (`flip/localKey`, §7.6).
pub struct MacOsKeychain {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    service: String,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    account: String,
}

impl MacOsKeychain {
    pub fn new_default() -> Self {
        let service = std::env::var("FLIP_KEYCHAIN_SERVICE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_KEYCHAIN_SERVICE.to_string());
        Self {
            service,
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
