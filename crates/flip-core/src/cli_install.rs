use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};

pub const SYSTEM_CLI_PATH: &str = "/usr/local/bin/flip";
pub const APP_BUNDLE_EXE_PATH: &str = "/Applications/Flip.app/Contents/MacOS/Flip";
const FALLBACK_APP_BUNDLE_EXE_PATHS: &[&str] = &[
    "/Applications/Flip.app/Contents/MacOS/Flip",
    "/Applications/Flip.app/Contents/MacOS/flip",
    "/Applications/flip.app/Contents/MacOS/flip",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliInstallScope {
    System,
    User,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeSignStatus {
    pub signed: bool,
    /// "fixed" | "ad_hoc" | "unsigned" | "unknown"
    pub kind: String,
    pub identifier: Option<String>,
    pub authority: Option<String>,
    pub team_identifier: Option<String>,
    pub designated_requirement: Option<String>,
    pub keychain_acl_stable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliTargetStatus {
    pub scope: CliInstallScope,
    pub path: String,
    pub exists: bool,
    pub is_symlink: bool,
    pub points_to: Option<String>,
    pub target_exists: bool,
    pub matches_recommended_exe: bool,
    pub dir_in_path: bool,
    pub needs_admin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliInstallStatus {
    pub current_exe_path: String,
    pub running_from_app_bundle: bool,
    pub app_bundle_installed: bool,
    pub app_bundle_exe_path: Option<String>,
    pub recommended_exe_path: String,
    pub system_target: CliTargetStatus,
    pub user_target: CliTargetStatus,
    pub resolved_in_path: Option<String>,
    pub code_sign: CodeSignStatus,
}

pub fn user_cli_path() -> FlipResult<PathBuf> {
    let home = dirs::home_dir()
        .ok_or_else(|| FlipError::Storage("cannot determine user home directory".into()))?;
    Ok(home.join(".local").join("bin").join("flip"))
}

fn dir_in_env_path(dir: &Path) -> bool {
    let Ok(path_var) = std::env::var("PATH") else {
        return false;
    };
    let norm = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    std::env::split_paths(&path_var).any(|entry| {
        if entry == dir {
            return true;
        }
        fs::canonicalize(&entry).map(|c| c == norm).unwrap_or(false)
    })
}

fn resolve_flip_in_path() -> Option<String> {
    let path_var = std::env::var("PATH").ok()?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join("flip");
        if candidate.is_file() {
            return Some(candidate.display().to_string());
        }
    }
    None
}

fn dir_is_writable(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let Ok(c) = CString::new(dir.as_os_str().as_bytes()) {
            return unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0;
        }
        false
    }
    #[cfg(not(unix))]
    {
        dir.exists()
    }
}

fn paths_match(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn inspect_target(
    scope: CliInstallScope,
    target_path: &Path,
    recommended_exe: &Path,
) -> CliTargetStatus {
    let meta = fs::symlink_metadata(target_path).ok();
    let exists = meta.is_some();
    let is_symlink = meta
        .as_ref()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let points_to = if is_symlink {
        fs::read_link(target_path).ok().map(|link| {
            if link.is_relative() {
                target_path
                    .parent()
                    .unwrap_or_else(|| Path::new("/"))
                    .join(link)
            } else {
                link
            }
        })
    } else {
        None
    };
    let target_exists = if let Some(ref dest) = points_to {
        dest.is_file()
    } else {
        exists && target_path.is_file()
    };
    let matches_recommended_exe = if let Some(ref dest) = points_to {
        paths_match(dest, recommended_exe)
    } else if exists {
        paths_match(target_path, recommended_exe)
    } else {
        false
    };
    let parent = target_path.parent().unwrap_or_else(|| Path::new("/"));
    let dir_in_path = dir_in_env_path(parent);
    let needs_admin = if parent.exists() {
        !dir_is_writable(parent)
    } else {
        matches!(scope, CliInstallScope::System)
    };

    CliTargetStatus {
        scope,
        path: target_path.display().to_string(),
        exists,
        is_symlink,
        points_to: points_to.map(|p| p.display().to_string()),
        target_exists,
        matches_recommended_exe,
        dir_in_path,
        needs_admin,
    }
}

/// Parse `codesign -dv --verbose=2` (stderr) and `codesign -dr -` (stdout) output.
pub fn parse_codesign_outputs(dv_stderr: &str, dr_stdout: &str, dv_ok: bool) -> CodeSignStatus {
    if !dv_ok {
        return CodeSignStatus {
            signed: false,
            kind: "unsigned".into(),
            identifier: None,
            authority: None,
            team_identifier: None,
            designated_requirement: None,
            keychain_acl_stable: false,
        };
    }

    let mut identifier: Option<String> = None;
    let mut authority: Option<String> = None;
    let mut team_identifier: Option<String> = None;
    let mut signature_kind = String::new();

    for line in dv_stderr.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Identifier=") {
            identifier = Some(val.trim().to_string());
        } else if let Some(val) = trimmed.strip_prefix("Authority=") {
            if authority.is_none() {
                authority = Some(val.trim().to_string());
            }
        } else if let Some(val) = trimmed.strip_prefix("TeamIdentifier=") {
            let v = val.trim();
            if !v.is_empty() && v != "not set" {
                team_identifier = Some(v.to_string());
            }
        } else if let Some(val) = trimmed.strip_prefix("Signature=") {
            signature_kind = val.trim().to_ascii_lowercase();
        }
    }

    let designated_requirement = dr_stdout
        .lines()
        .find_map(|l| {
            let t = l.trim().trim_start_matches('#').trim();
            t.strip_prefix("designated => ")
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty());

    let is_adhoc = signature_kind.contains("adhoc")
        || (authority.is_none()
            && designated_requirement
                .as_deref()
                .map(|r| r.contains("cdhash"))
                .unwrap_or(true));

    let kind = if is_adhoc {
        "ad_hoc".to_string()
    } else {
        "fixed".to_string()
    };

    // Keychain ACL stays stable across rebuilds when signed with a fixed certificate (not cdhash-only ad-hoc).
    let keychain_acl_stable = kind == "fixed"
        && designated_requirement
            .as_deref()
            .map(|r| !r.contains("cdhash"))
            .unwrap_or(true);

    CodeSignStatus {
        signed: true,
        kind,
        identifier,
        authority,
        team_identifier,
        designated_requirement,
        keychain_acl_stable,
    }
}

pub fn inspect_code_sign(exe: &Path) -> CodeSignStatus {
    #[cfg(target_os = "macos")]
    {
        let dv = Command::new("/usr/bin/codesign")
            .args(["-dv", "--verbose=2"])
            .arg(exe)
            .output();
        let dr = Command::new("/usr/bin/codesign")
            .args(["-dr", "-"])
            .arg(exe)
            .output();
        match dv {
            Ok(dv_out) => {
                let dv_stderr = String::from_utf8_lossy(&dv_out.stderr);
                let dr_combined = dr
                    .ok()
                    .map(|o| {
                        format!(
                            "{}\n{}",
                            String::from_utf8_lossy(&o.stdout),
                            String::from_utf8_lossy(&o.stderr)
                        )
                    })
                    .unwrap_or_default();
                parse_codesign_outputs(&dv_stderr, &dr_combined, dv_out.status.success())
            }
            Err(_) => CodeSignStatus {
                signed: false,
                kind: "unknown".into(),
                identifier: None,
                authority: None,
                team_identifier: None,
                designated_requirement: None,
                keychain_acl_stable: false,
            },
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = exe;
        CodeSignStatus {
            signed: false,
            kind: "unknown".into(),
            identifier: None,
            authority: None,
            team_identifier: None,
            designated_requirement: None,
            keychain_acl_stable: false,
        }
    }
}

pub fn get_cli_install_status() -> FlipResult<CliInstallStatus> {
    let current_exe = std::env::current_exe()
        .map_err(|e| FlipError::Storage(format!("failed to resolve current executable: {e}")))?;
    let current_exe_canon = fs::canonicalize(&current_exe).unwrap_or(current_exe);
    let current_str = current_exe_canon.display().to_string();
    let running_from_app_bundle = current_str.contains(".app/Contents/MacOS/");

    let app_bundle_exe = FALLBACK_APP_BUNDLE_EXE_PATHS
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file());
    let app_bundle_installed = app_bundle_exe.is_some();

    let recommended_exe = if running_from_app_bundle {
        current_exe_canon.clone()
    } else if let Some(ref bundle_exe) = app_bundle_exe {
        bundle_exe.clone()
    } else {
        current_exe_canon.clone()
    };

    let sys_path = PathBuf::from(SYSTEM_CLI_PATH);
    let usr_path = user_cli_path()?;

    let system_target = inspect_target(CliInstallScope::System, &sys_path, &recommended_exe);
    let user_target = inspect_target(CliInstallScope::User, &usr_path, &recommended_exe);
    let resolved_in_path = resolve_flip_in_path();
    let code_sign = inspect_code_sign(&current_exe_canon);

    Ok(CliInstallStatus {
        current_exe_path: current_str,
        running_from_app_bundle,
        app_bundle_installed,
        app_bundle_exe_path: app_bundle_exe.map(|p| p.display().to_string()),
        recommended_exe_path: recommended_exe.display().to_string(),
        system_target,
        user_target,
        resolved_in_path,
        code_sign,
    })
}

fn posix_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

#[cfg(target_os = "macos")]
fn applescript_escape(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

fn run_elevated_shell(shell_cmd: &str) -> FlipResult<()> {
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "do shell script \"{}\" with administrator privileges",
            applescript_escape(shell_cmd)
        );
        let out = Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .output()
            .map_err(|e| {
                FlipError::Storage(format!("failed to invoke macOS authorization: {e}"))
            })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if stderr.contains("User canceled") || stderr.contains("-128") {
                return Err(FlipError::InvalidArgument(
                    "已取消管理员授权，未修改 /usr/local/bin/flip".into(),
                ));
            }
            return Err(FlipError::Storage(format!(
                "管理员授权命令执行失败: {stderr}"
            )));
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = shell_cmd;
        Err(FlipError::Storage(
            "elevated install is only supported on macOS; install to ~/.local/bin/flip or run with sudo".into(),
        ))
    }
}

pub fn install_symlink_at(
    target_link: &Path,
    exe_path: &Path,
    allow_elevation: bool,
) -> FlipResult<()> {
    if !cfg!(unix) {
        return Err(FlipError::Storage(
            "On Windows add the folder containing flip-cli.exe to PATH".into(),
        ));
    }
    if !exe_path.is_file() {
        return Err(FlipError::InvalidArgument(format!(
            "executable does not exist: {}",
            exe_path.display()
        )));
    }
    let exe_canon = fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf());
    if exe_canon.to_string_lossy().contains(['\n', '\r', '\0']) {
        return Err(FlipError::InvalidArgument(
            "invalid control character in executable path".into(),
        ));
    }

    if let Ok(meta) = fs::symlink_metadata(target_link)
        && !meta.file_type().is_symlink()
    {
        return Err(FlipError::InvalidArgument(format!(
            "refusing to overwrite existing non-symlink file at {}",
            target_link.display()
        )));
    }

    let parent = target_link
        .parent()
        .ok_or_else(|| FlipError::InvalidArgument("invalid target path".into()))?;

    let can_write_directly = if parent.exists() {
        dir_is_writable(parent)
    } else {
        parent
            .ancestors()
            .skip(1)
            .find(|p| p.exists())
            .map(dir_is_writable)
            .unwrap_or(false)
    };

    if can_write_directly {
        fs::create_dir_all(parent)?;
        if fs::symlink_metadata(target_link).is_ok() {
            fs::remove_file(target_link)?;
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&exe_canon, target_link)?;
        return Ok(());
    }

    if !allow_elevation {
        return Err(FlipError::Storage(format!(
            "permission denied writing to {}; try ~/.local/bin/flip or run with sudo",
            parent.display()
        )));
    }

    let cmd = format!(
        "/bin/mkdir -p {} && /bin/ln -sfn {} {}",
        posix_single_quote(&parent.display().to_string()),
        posix_single_quote(&exe_canon.display().to_string()),
        posix_single_quote(&target_link.display().to_string()),
    );
    run_elevated_shell(&cmd)
}

pub fn uninstall_symlink_at(target_link: &Path, allow_elevation: bool) -> FlipResult<()> {
    if !cfg!(unix) {
        return Err(FlipError::Storage(
            "Removing a CLI symlink requires Unix".into(),
        ));
    }
    let Ok(meta) = fs::symlink_metadata(target_link) else {
        return Ok(());
    };
    if !meta.file_type().is_symlink() {
        return Err(FlipError::InvalidArgument(format!(
            "refusing to delete non-symlink file at {}",
            target_link.display()
        )));
    }
    if let Ok(dest) = fs::read_link(target_link) {
        let name = dest
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if !name.eq_ignore_ascii_case("flip")
            && !dest.to_string_lossy().to_ascii_lowercase().contains("flip")
        {
            return Err(FlipError::InvalidArgument(format!(
                "refusing to delete symlink pointing to non-flip target: {}",
                dest.display()
            )));
        }
    }

    let parent = target_link.parent().unwrap_or_else(|| Path::new("/"));
    if dir_is_writable(parent) {
        fs::remove_file(target_link)?;
        return Ok(());
    }

    if !allow_elevation {
        return Err(FlipError::Storage(format!(
            "permission denied removing {}",
            target_link.display()
        )));
    }

    let cmd = format!(
        "/bin/rm -f {}",
        posix_single_quote(&target_link.display().to_string())
    );
    run_elevated_shell(&cmd)
}

pub fn install_cli_entry(
    scope: CliInstallScope,
    exe_override: Option<&Path>,
) -> FlipResult<CliInstallStatus> {
    let status = get_cli_install_status()?;
    let source_exe = exe_override
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(&status.recommended_exe_path));
    let target_link = match scope {
        CliInstallScope::System => PathBuf::from(SYSTEM_CLI_PATH),
        CliInstallScope::User => user_cli_path()?,
    };
    install_symlink_at(
        &target_link,
        &source_exe,
        matches!(scope, CliInstallScope::System),
    )?;
    get_cli_install_status()
}

pub fn uninstall_cli_entry(scope: CliInstallScope) -> FlipResult<CliInstallStatus> {
    let target_link = match scope {
        CliInstallScope::System => PathBuf::from(SYSTEM_CLI_PATH),
        CliInstallScope::User => user_cli_path()?,
    };
    uninstall_symlink_at(&target_link, matches!(scope, CliInstallScope::System))?;
    get_cli_install_status()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symlink_install_update_and_uninstall_guard_regular_files() {
        let tmp =
            std::env::temp_dir().join(format!("flip-cli-inst-{}", crate::store::new_uuid_v7()));
        fs::create_dir_all(&tmp).unwrap();
        let fake_exe = tmp
            .join("Flip.app")
            .join("Contents")
            .join("MacOS")
            .join("Flip");
        fs::create_dir_all(fake_exe.parent().unwrap()).unwrap();
        fs::write(&fake_exe, b"#!/bin/sh\necho ok\n").unwrap();

        let link_path = tmp.join("bin").join("flip");
        install_symlink_at(&link_path, &fake_exe, false).unwrap();
        assert!(
            fs::symlink_metadata(&link_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::canonicalize(&link_path).unwrap(),
            fs::canonicalize(&fake_exe).unwrap()
        );

        // Uninstall removes flip symlink cleanly
        uninstall_symlink_at(&link_path, false).unwrap();
        assert!(fs::symlink_metadata(&link_path).is_err());

        // Refuses to overwrite a non-symlink regular file
        let regular_path = tmp.join("bin").join("flip");
        fs::write(&regular_path, b"other binary").unwrap();
        assert!(install_symlink_at(&regular_path, &fake_exe, false).is_err());
        assert!(uninstall_symlink_at(&regular_path, false).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parse_codesign_distinguishes_fixed_cert_from_adhoc() {
        let adhoc_dv = "Executable=/tmp/flip\nIdentifier=flip-555\nFormat=Mach-O thin (arm64)\nSignature=adhoc\nTeamIdentifier=not set\n";
        let adhoc_dr = "# designated => cdhash H\"deadbeef\"\n";
        let s1 = parse_codesign_outputs(adhoc_dv, adhoc_dr, true);
        assert!(s1.signed);
        assert_eq!(s1.kind, "ad_hoc");
        assert_eq!(
            s1.designated_requirement.as_deref(),
            Some("cdhash H\"deadbeef\"")
        );
        assert!(!s1.keychain_acl_stable);

        let fixed_dv = "Executable=/Applications/Flip.app/Contents/MacOS/Flip\nIdentifier=com.flip.terminal\nAuthority=Flip Code Signing\nTeamIdentifier=not set\n";
        let fixed_dr = "designated => identifier \"com.flip.terminal\" and certificate leaf[subject.CN] = \"Flip Code Signing\"\n";
        let s2 = parse_codesign_outputs(fixed_dv, fixed_dr, true);
        assert!(s2.signed);
        assert_eq!(s2.kind, "fixed");
        assert_eq!(s2.identifier.as_deref(), Some("com.flip.terminal"));
        assert_eq!(s2.authority.as_deref(), Some("Flip Code Signing"));
        assert!(s2.keychain_acl_stable);
    }
}
