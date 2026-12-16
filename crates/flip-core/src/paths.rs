use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use crate::error::{FlipError, FlipResult};

#[derive(Debug, Clone)]
pub struct FlipPaths {
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub lock_path: PathBuf,
    pub logs_dir: PathBuf,
    pub recordings_dir: PathBuf,
}

impl FlipPaths {
    /// Resolve application data directory (`~/Library/Application Support/flip` on macOS,
    /// overridable via `FLIP_DATA_DIR` for tests/CLI).
    pub fn resolve() -> FlipResult<Self> {
        let data_dir = if let Ok(custom) = std::env::var("FLIP_DATA_DIR")
            && !custom.trim().is_empty()
        {
            PathBuf::from(custom)
        } else {
            dirs::data_dir()
                .ok_or_else(|| FlipError::Storage("cannot locate user data directory".into()))?
                .join("flip")
        };
        Ok(Self::from_data_dir(data_dir))
    }

    pub fn from_data_dir(data_dir: PathBuf) -> Self {
        let db_path = data_dir.join("flip.db");
        let lock_path = data_dir.join("flip.lock");
        let logs_dir = data_dir.join("logs");
        let recordings_dir = data_dir.join("recordings");
        Self {
            data_dir,
            db_path,
            lock_path,
            logs_dir,
            recordings_dir,
        }
    }

    /// Ensure required directories exist with strict 0700 permissions (§7.6).
    pub fn ensure_dirs(&self) -> FlipResult<()> {
        for dir in [&self.data_dir, &self.logs_dir, &self.recordings_dir] {
            fs::create_dir_all(dir)?;
            set_mode_0700(dir)?;
        }
        Ok(())
    }
}

#[cfg(unix)]
pub fn set_mode_0700(path: &Path) -> FlipResult<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
pub fn set_mode_0700(_path: &Path) -> FlipResult<()> {
    Ok(())
}

#[cfg(unix)]
pub fn set_mode_0600(path: &Path) -> FlipResult<()> {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn set_mode_0600(_path: &Path) -> FlipResult<()> {
    Ok(())
}

/// Process-level non-blocking advisory lock (`flock`) protecting concurrent CLI/GUI writes (§7.2).
pub struct AdvisoryLock {
    file: File,
}

impl AdvisoryLock {
    pub fn try_acquire(lock_path: &Path) -> FlipResult<Self> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(lock_path)?;
        set_mode_0600(lock_path)?;

        #[cfg(unix)]
        {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                return Err(FlipError::LockConflict(format!(
                    "another flip instance holds lock at {}",
                    lock_path.display()
                )));
            }
        }
        Ok(Self { file })
    }
}

impl Drop for AdvisoryLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}
