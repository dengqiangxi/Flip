use std::fs::{self, File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use uuid::Uuid;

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
            #[cfg(windows)]
            let base = dirs::data_local_dir();
            #[cfg(not(windows))]
            let base = dirs::data_dir();
            base.ok_or_else(|| FlipError::Storage("cannot locate user data directory".into()))?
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

pub fn reject_unsafe_dest(dest: &Path) -> FlipResult<()> {
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() {
            return Err(FlipError::InvalidArgument(format!(
                "refusing to write through symlink: {}",
                dest.display()
            )));
        }
        if meta.is_dir() {
            return Err(FlipError::InvalidArgument(format!(
                "destination is a directory: {}",
                dest.display()
            )));
        }
    }
    Ok(())
}

/// Atomically write sensitive bytes to `dest` with `0600` permissions, refusing symlinks & dirs.
pub fn write_atomic_0600(dest: &Path, bytes: &[u8]) -> FlipResult<u64> {
    reject_unsafe_dest(dest)?;
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension(format!("flip-tmp-{}", Uuid::now_v7()));
    {
        let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
    }
    set_mode_0600(&tmp)?;
    fs::rename(&tmp, dest)?;
    set_mode_0600(dest)?;
    Ok(bytes.len() as u64)
}

/// Process-level non-blocking advisory lock (`flock`) protecting concurrent CLI/GUI writes (§7.2).
pub struct AdvisoryLock {
    #[cfg_attr(not(unix), allow(dead_code))]
    file: File,
}

impl AdvisoryLock {
    pub fn try_acquire(lock_path: &Path) -> FlipResult<Self> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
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
        #[cfg(windows)]
        file.try_lock().map_err(|e| {
            FlipError::LockConflict(format!(
                "cannot acquire Flip lock at {}: {e}",
                lock_path.display()
            ))
        })?;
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
