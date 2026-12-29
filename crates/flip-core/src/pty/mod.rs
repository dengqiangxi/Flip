pub mod buffer;

use std::io::{Read, Write};
use std::path::Path;

use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};
use crate::shell_integration::scripts::LocalIntegrationAssets;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalPtyOptions {
    pub shell: Option<String>,
    pub cwd: Option<String>,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default)]
    pub bash_rcfile: Option<String>,
    #[serde(default = "default_true")]
    pub enable_shell_integration: bool,
    #[serde(default)]
    pub skip_runtime_shells: bool,
    #[serde(default)]
    pub private_mode: bool,
    #[serde(skip)]
    pub integration_assets: Option<LocalIntegrationAssets>,
}

fn default_true() -> bool {
    true
}

fn default_cols() -> u16 {
    120
}

fn default_rows() -> u16 {
    34
}

impl Default for LocalPtyOptions {
    fn default() -> Self {
        Self {
            shell: None,
            cwd: None,
            cols: default_cols(),
            rows: default_rows(),
            env: Vec::new(),
            bash_rcfile: None,
            enable_shell_integration: false,
            skip_runtime_shells: false,
            private_mode: false,
            integration_assets: None,
        }
    }
}

pub struct SpawnedPty {
    pub master: Box<dyn MasterPty + Send>,
    pub reader: Box<dyn Read + Send>,
    pub writer: Box<dyn Write + Send>,
    pub child: Box<dyn Child + Send + Sync>,
    pub pid: Option<u32>,
    pub shell_path: String,
    pub master_fd: Option<i32>,
    pub runtime_init_cmd: Option<String>,
}

#[cfg(windows)]
pub fn detect_default_shell() -> String {
    list_available_shells()
        .into_iter()
        .next()
        .unwrap_or_else(|| r"C:\Windows\System32\cmd.exe".into())
}

#[cfg(windows)]
pub fn list_available_shells() -> Vec<String> {
    let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let system = Path::new(&windows).join("System32");
    [
        system.join(r"WindowsPowerShell\v1.0\powershell.exe"),
        system.join("cmd.exe"),
    ]
    .iter()
    .filter(|p| p.is_file())
    .map(|p| p.display().to_string())
    .collect()
}

#[cfg(unix)]
pub fn detect_default_shell() -> String {
    if let Ok(shell) = std::env::var("SHELL")
        && !shell.trim().is_empty()
        && Path::new(&shell).is_file()
    {
        return shell;
    }
    for candidate in ["/bin/zsh", "/opt/homebrew/bin/bash", "/bin/bash", "/bin/sh"] {
        if Path::new(candidate).is_file() {
            return candidate.to_string();
        }
    }
    "/bin/sh".to_string()
}

#[cfg(unix)]
pub fn list_available_shells() -> Vec<String> {
    let candidates = [
        "/bin/zsh",
        "/opt/homebrew/bin/zsh",
        "/opt/homebrew/bin/bash",
        "/bin/bash",
        "/opt/homebrew/bin/fish",
        "/usr/local/bin/fish",
        "/bin/sh",
        "/bin/tcsh",
    ];
    let mut out = Vec::new();
    for path in candidates {
        if Path::new(path).is_file() && !out.iter().any(|p| p == path) {
            out.push(path.to_string());
        }
    }
    let default = detect_default_shell();
    if !out.iter().any(|p| p == &default) && Path::new(&default).is_file() {
        out.insert(0, default);
    }
    out
}

/// Spawn a local PTY following the E2.1 verified macOS login-shell launch matrix:
/// - Default / zsh / POSIX shells: `CommandBuilder::new_default_prog()` + `SHELL=<path>`,
///   which sets `argv[0] = -<shell>` (login shell) while preserving `ZDOTDIR`/`XDG_DATA_DIRS`/`FLIP_*`.
/// - Bash with explicit `--rcfile`: `CommandBuilder::new(bash)` + `--rcfile <file> -i` +
///   `FLIP_SIMULATE_SHELL_LOGIN=1` (works on both Bash 5.3 and macOS Bash 3.2).
pub fn spawn_local_pty(opts: &LocalPtyOptions) -> FlipResult<SpawnedPty> {
    let cols = opts.cols.clamp(2, 1000);
    let rows = opts.rows.clamp(1, 500);

    let shell_path = opts
        .shell
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(detect_default_shell);

    if !Path::new(&shell_path).is_file() {
        return Err(FlipError::Pty(format!(
            "shell executable not found: {shell_path}"
        )));
    }

    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| FlipError::Pty(format!("openpty failed: {e}")))?;

    let shell_name = Path::new(&shell_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let is_bash = shell_name == "bash";
    let effective_bash_rc = opts.bash_rcfile.clone().or_else(|| {
        if is_bash && opts.enable_shell_integration {
            opts.integration_assets
                .as_ref()
                .map(|a| a.bash_rcfile.display().to_string())
        } else {
            None
        }
    });

    let mut runtime_init_cmd: Option<String> = None;

    let mut cmd = if is_bash && let Some(ref rcfile) = effective_bash_rc {
        let mut c = CommandBuilder::new(&shell_path);
        c.args(["--rcfile", rcfile.as_str(), "-i"]);
        c.env("FLIP_SIMULATE_SHELL_LOGIN", "1");
        c.env("BASH_SILENCE_DEPRECATION_WARNING", "1");
        c
    } else {
        #[cfg(unix)]
        let mut c = CommandBuilder::new_default_prog();
        #[cfg(windows)]
        let mut c = CommandBuilder::new(&shell_path);
        c.env("SHELL", &shell_path);
        c
    };

    if opts.enable_shell_integration
        && let Some(ref assets) = opts.integration_assets
    {
        match shell_name {
            "zsh" => {
                if let Ok(orig) = std::env::var("ZDOTDIR")
                    && !orig.is_empty()
                {
                    cmd.env("FLIP_ORIGINAL_ZDOTDIR", orig);
                }
                cmd.env("ZDOTDIR", assets.zsh_zdotdir.display().to_string());
            }
            "fish" => {
                let prefix = assets.fish_xdg_data.display().to_string();
                let next_xdg = match std::env::var("XDG_DATA_DIRS") {
                    Ok(existing) if !existing.is_empty() => format!("{prefix}:{existing}"),
                    _ => format!("{prefix}:/usr/local/share:/usr/share"),
                };
                cmd.env("XDG_DATA_DIRS", next_xdg);
            }
            "sh" | "dash" | "ash" | "ksh" if !opts.skip_runtime_shells => {
                runtime_init_cmd = Some(format!(". '{}'\n", assets.sh_rcfile.display()));
            }
            "tcsh" | "csh" if !opts.skip_runtime_shells => {
                runtime_init_cmd = Some(format!("source '{}'\n", assets.tcsh_rcfile.display()));
            }
            _ => {}
        }
    }

    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    cmd.env("TERM_PROGRAM", "flip");
    cmd.env("TERM_PROGRAM_VERSION", env!("CARGO_PKG_VERSION"));
    if std::env::var_os("LANG").is_none() {
        cmd.env("LANG", "en_US.UTF-8");
    }

    if let Some(ref cwd) = opts.cwd
        && Path::new(cwd).is_dir()
    {
        cmd.cwd(cwd);
    } else if let Some(home) = dirs::home_dir()
        && home.is_dir()
    {
        cmd.cwd(home);
    }

    for (k, v) in &opts.env {
        cmd.env(k, v);
    }

    let child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| FlipError::Pty(format!("failed to spawn shell {shell_path}: {e}")))?;
    drop(pair.slave);

    let pid = child.process_id();
    #[cfg(unix)]
    let master_fd = pair.master.as_raw_fd();
    #[cfg(windows)]
    let master_fd = None;
    let reader = pair
        .master
        .try_clone_reader()
        .map_err(|e| FlipError::Pty(format!("failed to clone PTY reader: {e}")))?;
    let writer = pair
        .master
        .take_writer()
        .map_err(|e| FlipError::Pty(format!("failed to take PTY writer: {e}")))?;

    Ok(SpawnedPty {
        master: pair.master,
        reader,
        writer,
        child,
        pid,
        shell_path,
        master_fd,
        runtime_init_cmd,
    })
}

/// Spawn an arbitrary CLI program inside a full PTY (used for Mosh, Docker exec, and Kubernetes exec).
pub fn spawn_command_pty(
    program: &str,
    args: &[String],
    env: &[(String, String)],
    cwd: Option<&str>,
    cols: u16,
    rows: u16,
) -> FlipResult<SpawnedPty> {
    let cols = cols.clamp(2, 1000);
    let rows = rows.clamp(1, 500);

    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| FlipError::Pty(format!("failed to open PTY: {e}")))?;

    let mut cmd = CommandBuilder::new(program);
    for a in args {
        cmd.arg(a);
    }
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    cmd.env("TERM_PROGRAM", "flip");
    cmd.env("TERM_PROGRAM_VERSION", env!("CARGO_PKG_VERSION"));
    if std::env::var_os("LANG").is_none() {
        cmd.env("LANG", "en_US.UTF-8");
    }
    if let Some(dir) = cwd
        && Path::new(dir).is_dir()
    {
        cmd.cwd(dir);
    } else if let Some(home) = dirs::home_dir()
        && home.is_dir()
    {
        cmd.cwd(home);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }

    let child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| FlipError::Pty(format!("failed to spawn command {program}: {e}")))?;
    drop(pair.slave);

    let pid = child.process_id();
    #[cfg(unix)]
    let master_fd = pair.master.as_raw_fd();
    #[cfg(windows)]
    let master_fd = None;
    let reader = pair
        .master
        .try_clone_reader()
        .map_err(|e| FlipError::Pty(format!("failed to clone PTY reader: {e}")))?;
    let writer = pair
        .master
        .take_writer()
        .map_err(|e| FlipError::Pty(format!("failed to take PTY writer: {e}")))?;

    Ok(SpawnedPty {
        master: pair.master,
        reader,
        writer,
        child,
        pid,
        shell_path: program.to_string(),
        master_fd,
        runtime_init_cmd: None,
    })
}

/// Detect active password prompt via macOS/POSIX `termios`: `!ECHO && ICANON` (verified in E2.2;
/// interactive shell line editors clear both `ECHO` and `ICANON`, whereas `stty -echo` / `sudo`
/// keep `ICANON` set while clearing `ECHO`).
#[cfg(unix)]
pub fn is_password_prompt_fd(fd: i32) -> bool {
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut t) != 0 {
            return false;
        }
        (t.c_lflag & libc::ECHO) == 0 && (t.c_lflag & libc::ICANON) != 0
    }
}

#[cfg(not(unix))]
pub fn is_password_prompt_fd(_fd: i32) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn spawn_zsh_login_shell_preserves_env_and_supports_resize() {
        if !Path::new("/bin/zsh").is_file() {
            return;
        }
        let mut pty = spawn_local_pty(&LocalPtyOptions {
            shell: Some("/bin/zsh".into()),
            cols: 80,
            rows: 24,
            env: vec![("FLIP_TEST_ENV".into(), "PRESERVED_OK".into())],
            ..Default::default()
        })
        .unwrap();

        pty.master
            .resize(PtySize {
                rows: 40,
                cols: 132,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();

        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let mut reader = pty.reader;
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });

        std::thread::sleep(Duration::from_millis(120));
        pty.writer
            .write_all(
                b"printf 'LOGIN=%s ENV=%s SIZE=%s __DONE_%s__\\n' \"$([[ -o login ]] && echo yes || echo no)\" \"$FLIP_TEST_ENV\" \"$(stty size)\" OK\nexit\n",
            )
            .unwrap();
        pty.writer.flush().unwrap();

        let deadline = Instant::now() + Duration::from_secs(4);
        let mut out = Vec::new();
        while Instant::now() < deadline {
            if let Ok(chunk) = rx.recv_timeout(Duration::from_millis(80)) {
                out.extend_from_slice(&chunk);
                if String::from_utf8_lossy(&out).contains("__DONE_OK__") {
                    break;
                }
            }
        }
        let _ = pty.child.kill();
        let _ = pty.child.wait();

        let text = String::from_utf8_lossy(&out);
        assert!(
            text.contains("LOGIN=yes"),
            "expected login zsh, got: {text}"
        );
        assert!(text.contains("ENV=PRESERVED_OK"), "env missing: {text}");
        assert!(text.contains("SIZE=40 132"), "resize not applied: {text}");
    }

    #[test]
    fn password_prompt_termios_detects_noecho_icanon() {
        let mut pty = spawn_local_pty(&LocalPtyOptions {
            shell: Some("/bin/sh".into()),
            cols: 80,
            rows: 24,
            ..Default::default()
        })
        .unwrap();
        let fd = pty.master_fd.unwrap();
        let mut reader = pty.reader;
        std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
            }
        });

        std::thread::sleep(Duration::from_millis(100));
        pty.writer
            .write_all(b"stty -echo\nsleep 0.5\nstty echo\nexit\n")
            .unwrap();
        pty.writer.flush().unwrap();

        let mut detected = false;
        for _ in 0..25 {
            if is_password_prompt_fd(fd) {
                detected = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = pty.child.kill();
        let _ = pty.child.wait();
        assert!(
            detected,
            "expected !ECHO && ICANON password prompt detection"
        );
    }
}
