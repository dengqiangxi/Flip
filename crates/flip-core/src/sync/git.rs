use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{FlipError, FlipResult};
use crate::paths::set_mode_0600;
use crate::store::new_uuid_v7;
use crate::store::settings::{GitSyncConfig, SyncTransportKind};

use super::{PushOutcome, RemoteBundleMeta, SyncTransport, ensure_dir_0700, sha256_file};

/// Validate a Git repository URL or local bare path (rejects option injection and control chars).
pub fn validate_git_repo_url(raw: &str) -> FlipResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(FlipError::InvalidArgument(
            "Git repository URL must not be empty".into(),
        ));
    }
    if trimmed.len() > 1024 {
        return Err(FlipError::InvalidArgument(
            "Git repository URL exceeds 1024 bytes".into(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(FlipError::InvalidArgument(
            "Git repository URL must not start with '-'".into(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(FlipError::InvalidArgument(
            "Git repository URL must not contain control characters".into(),
        ));
    }
    // Reject embedded cleartext credentials in HTTPS URLs (tokens belong in encrypted Vault)
    if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
    {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains('@') {
            return Err(FlipError::InvalidArgument(
                "Do not embed credentials inside the Git URL; store the HTTPS token in Flip's encrypted Vault instead.".into(),
            ));
        }
    }
    // Allow https://, ssh://, git@host:path, file://, or absolute local bare repo paths
    let allowed = trimmed.starts_with("https://")
        || trimmed.starts_with("ssh://")
        || trimmed.starts_with("file://")
        || (trimmed.contains(':') && !trimmed.contains("://") && !trimmed.contains(' '))
        || Path::new(trimmed).is_absolute();
    if !allowed {
        return Err(FlipError::InvalidArgument(
            "Git repository URL must use https://, ssh://, git@host:repo, file://, or an absolute local repository path".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate a Git branch name safely (rejects flags, whitespace, `..`, and control characters).
pub fn validate_git_branch(raw: &str) -> FlipResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(FlipError::InvalidArgument(
            "Git branch name must be 1..=128 characters".into(),
        ));
    }
    if trimmed.starts_with('-')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.ends_with(".lock")
        || trimmed.contains("..")
        || trimmed.contains("@{")
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '~' | '^' | ':' | '?' | '*' | '[')
        })
    {
        return Err(FlipError::InvalidArgument(format!(
            "Invalid Git branch name '{trimmed}'"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate a relative repository file path (no traversal, no absolute path, no `.git` segment).
pub fn validate_relative_repo_path(raw: &str) -> FlipResult<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(FlipError::InvalidArgument(
            "Repository file path must be 1..=512 characters".into(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) || trimmed.contains('\\') {
        return Err(FlipError::InvalidArgument(
            "Repository file path must use forward slashes without control characters".into(),
        ));
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        return Err(FlipError::InvalidArgument(
            "Repository file path must be relative to repository root".into(),
        ));
    }
    let mut normalized = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.eq_ignore_ascii_case(".git") {
                    return Err(FlipError::InvalidArgument(
                        "Repository file path must not reference .git".into(),
                    ));
                }
                normalized.push(seg);
            }
            Component::CurDir => {}
            _ => {
                return Err(FlipError::InvalidArgument(format!(
                    "Repository file path '{trimmed}' must not traverse parent directories"
                )));
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(FlipError::InvalidArgument(
            "Repository file path must not be empty".into(),
        ));
    }
    Ok(normalized)
}

fn expand_tilde_path(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

/// RAII temporary `GIT_ASKPASS` script so HTTPS tokens are never embedded in URLs or `.git/config`.
pub struct GitAuthEnvGuard {
    askpass_path: Option<PathBuf>,
    ssh_command: Option<String>,
    username: Option<String>,
    token: Option<Zeroizing<String>>,
}

impl GitAuthEnvGuard {
    pub fn prepare(
        work_root: &Path,
        ssh_key_path: Option<&str>,
        username: Option<&str>,
        token: Option<&str>,
    ) -> FlipResult<Self> {
        let ssh_command = if let Some(key_raw) =
            ssh_key_path.map(str::trim).filter(|s| !s.is_empty())
        {
            if key_raw.chars().any(|c| c.is_control()) {
                return Err(FlipError::InvalidArgument(
                    "SSH key path must not contain control characters".into(),
                ));
            }
            let key_path = expand_tilde_path(key_raw);
            if !key_path.is_file() {
                return Err(FlipError::NotFound(format!(
                    "SSH key file not found: {}",
                    key_path.display()
                )));
            }
            let escaped = key_path.display().to_string().replace('\'', "'\\''");
            Some(format!(
                "ssh -i '{escaped}' -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new"
            ))
        } else {
            None
        };

        let tok_opt = token.map(str::trim).filter(|s| !s.is_empty());
        let askpass_path = if tok_opt.is_some() {
            ensure_dir_0700(work_root)?;
            #[cfg(windows)]
            let script_path = work_root.join(format!(".flip-askpass-{}.cmd", new_uuid_v7()));
            #[cfg(not(windows))]
            let script_path = work_root.join(format!(".flip-askpass-{}.sh", new_uuid_v7()));

            // On Windows, delegate directly to PowerShell reading env vars so cmd.exe never expands
            // batch metacharacters (&, |, ^, %, !) inside Git prompts or PAT tokens.
            #[cfg(windows)]
            let script_body = "@echo off\r\npowershell.exe -NoProfile -NonInteractive -Command \"if ($args[0] -match '(?i)username') { [Console]::Out.WriteLine($env:FLIP_GIT_USERNAME) } else { [Console]::Out.WriteLine($env:FLIP_GIT_TOKEN) }\" %*\r\n";
            #[cfg(not(windows))]
            let script_body = "#!/bin/sh\ncase \"$1\" in\n  *Username*|*username*) printf '%s\\n' \"$FLIP_GIT_USERNAME\" ;;\n  *) printf '%s\\n' \"$FLIP_GIT_TOKEN\" ;;\nesac\n";

            fs::write(&script_path, script_body)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700))?;
            }
            Some(script_path)
        } else {
            None
        };

        Ok(Self {
            askpass_path,
            ssh_command,
            username: username
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            token: tok_opt.map(|s| Zeroizing::new(s.to_string())),
        })
    }

    pub fn apply_to(&self, cmd: &mut Command) {
        cmd.env("GIT_TERMINAL_PROMPT", "0");
        cmd.env("GCM_INTERACTIVE", "never");
        if let Some(ref ssh_cmd) = self.ssh_command {
            cmd.env("GIT_SSH_COMMAND", ssh_cmd);
        }
        if let Some(ref askpass) = self.askpass_path {
            cmd.env("GIT_ASKPASS", askpass);
            cmd.env("SSH_ASKPASS_REQUIRE", "never");
            cmd.env(
                "FLIP_GIT_USERNAME",
                self.username.as_deref().unwrap_or("x-access-token"),
            );
            if let Some(ref tok) = self.token {
                cmd.env("FLIP_GIT_TOKEN", tok.as_str());
            }
        }
    }
}

impl Drop for GitAuthEnvGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.askpass_path {
            let _ = fs::remove_file(p);
        }
    }
}

pub fn run_git_cmd(
    cwd: Option<&Path>,
    args: &[&str],
    auth: &GitAuthEnvGuard,
) -> FlipResult<String> {
    let mut cmd = Command::new("git");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.args(args);
    auth.apply_to(&mut cmd);
    let out = cmd.output().map_err(|e| {
        FlipError::Storage(format!(
            "failed to invoke `git` CLI (ensure git is installed and in PATH): {e}"
        ))
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        let safe_detail = crate::redact::redact_text(detail, &[]).redacted_text;
        return Err(FlipError::Storage(format!(
            "git {} failed: {}",
            args.first().copied().unwrap_or("command"),
            safe_detail
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Derive a deterministic cache directory name from `(repo_url, branch)` so switching repos stays isolated.
pub fn repo_cache_dir(base_dir: &Path, namespace: &str, repo_url: &str, branch: &str) -> PathBuf {
    let mut h = Sha256::new();
    h.update(namespace.as_bytes());
    h.update(b"\0");
    h.update(repo_url.as_bytes());
    h.update(b"\0");
    h.update(branch.as_bytes());
    let hex = HEXLOWER.encode(&h.finalize());
    base_dir.join("sync").join(namespace).join(&hex[..16])
}

/// Ensure a local shallow Git checkout exists and is fetched to `origin/<branch>`.
/// Returns `(remote_branch_exists, head_commit_sha)`.
pub fn ensure_git_checkout_fetched(
    worktree_dir: &Path,
    repo_url: &str,
    branch: &str,
    auth: &GitAuthEnvGuard,
) -> FlipResult<(bool, Option<String>)> {
    ensure_dir_0700(worktree_dir)?;
    if !worktree_dir.join(".git").exists() {
        run_git_cmd(Some(worktree_dir), &["init", "-q"], auth)?;
        run_git_cmd(
            Some(worktree_dir),
            &["remote", "add", "origin", "--", repo_url],
            auth,
        )?;
    } else {
        let _ = run_git_cmd(
            Some(worktree_dir),
            &["remote", "set-url", "origin", "--", repo_url],
            auth,
        );
    }

    // Probe remote branch via `git ls-remote --heads origin <branch>`
    let ref_pattern = format!("refs/heads/{branch}");
    let ls_out = run_git_cmd(
        Some(worktree_dir),
        &["ls-remote", "--heads", "origin", "--", &ref_pattern],
        auth,
    )?;
    let remote_commit = ls_out
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if remote_commit.is_some() {
        let refspec = format!("+refs/heads/{branch}:refs/remotes/origin/{branch}");
        run_git_cmd(
            Some(worktree_dir),
            &["fetch", "--depth", "1", "origin", &refspec],
            auth,
        )?;
        let remote_ref = format!("refs/remotes/origin/{branch}");
        // Force-reset and clean the managed cache worktree so leftovers from a prior interrupted run never block sync.
        run_git_cmd(
            Some(worktree_dir),
            &["checkout", "-f", "-B", branch, &remote_ref],
            auth,
        )?;
        let _ = run_git_cmd(Some(worktree_dir), &["clean", "-fdq"], auth);
        Ok((true, remote_commit))
    } else {
        // Brand-new empty repo or uncreated branch: prepare clean orphan checkout
        let _ = run_git_cmd(Some(worktree_dir), &["checkout", "--orphan", branch], auth);
        let _ = run_git_cmd(Some(worktree_dir), &["clean", "-fdq"], auth);
        Ok((false, None))
    }
}

pub struct GitSyncTransport {
    config: GitSyncConfig,
    token: Option<Zeroizing<String>>,
    data_dir: PathBuf,
}

impl GitSyncTransport {
    pub fn new(
        config: GitSyncConfig,
        token: Option<Zeroizing<String>>,
        data_dir: PathBuf,
    ) -> FlipResult<Self> {
        let repo_url = validate_git_repo_url(&config.repo_url)?;
        let branch = validate_git_branch(&config.branch)?;
        let file_path = validate_relative_repo_path(&config.file_path)?;
        Ok(Self {
            config: GitSyncConfig {
                repo_url,
                branch,
                file_path: file_path.to_string_lossy().replace('\\', "/"),
                ssh_key_path: config.ssh_key_path,
                username: config.username,
            },
            token,
            data_dir,
        })
    }

    fn worktree_dir(&self) -> PathBuf {
        repo_cache_dir(
            &self.data_dir,
            "git-sync",
            &self.config.repo_url,
            &self.config.branch,
        )
    }

    fn auth_guard(&self) -> FlipResult<GitAuthEnvGuard> {
        let root = self.data_dir.join("sync");
        GitAuthEnvGuard::prepare(
            &root,
            self.config.ssh_key_path.as_deref(),
            self.config.username.as_deref(),
            self.token.as_deref().map(String::as_str),
        )
    }

    fn inspect_fetched(
        &self,
        worktree: &Path,
        branch_exists: bool,
        commit_sha: Option<String>,
    ) -> FlipResult<RemoteBundleMeta> {
        if !branch_exists {
            return Ok(RemoteBundleMeta {
                exists: false,
                bytes: 0,
                sha256: None,
                updated_at: None,
                location_label: self.location_label(),
            });
        }
        let target = worktree.join(&self.config.file_path);
        match fs::symlink_metadata(&target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RemoteBundleMeta {
                exists: false,
                bytes: 0,
                sha256: None,
                updated_at: commit_sha,
                location_label: self.location_label(),
            }),
            Err(e) => Err(e.into()),
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                Err(FlipError::Storage(format!(
                    "Refusing symlink or non-regular sync bundle at '{}'",
                    self.config.file_path
                )))
            }
            Ok(_) => {
                let (sha, bytes) = sha256_file(&target)?;
                Ok(RemoteBundleMeta {
                    exists: true,
                    bytes,
                    sha256: Some(sha),
                    updated_at: commit_sha,
                    location_label: self.location_label(),
                })
            }
        }
    }
}

impl SyncTransport for GitSyncTransport {
    fn kind(&self) -> SyncTransportKind {
        SyncTransportKind::Git
    }

    fn location_label(&self) -> String {
        format!(
            "git:{}#{} ({})",
            self.config.repo_url, self.config.branch, self.config.file_path
        )
    }

    fn inspect(&self) -> FlipResult<RemoteBundleMeta> {
        let auth = self.auth_guard()?;
        let wt = self.worktree_dir();
        let (exists, commit) =
            ensure_git_checkout_fetched(&wt, &self.config.repo_url, &self.config.branch, &auth)?;
        self.inspect_fetched(&wt, exists, commit)
    }

    fn download_to(&self, local_dest: &Path) -> FlipResult<RemoteBundleMeta> {
        let auth = self.auth_guard()?;
        let wt = self.worktree_dir();
        let (exists, commit) =
            ensure_git_checkout_fetched(&wt, &self.config.repo_url, &self.config.branch, &auth)?;
        let meta = self.inspect_fetched(&wt, exists, commit)?;
        if !meta.exists {
            return Err(FlipError::NotFound(format!(
                "no sync bundle found at {}",
                self.location_label()
            )));
        }
        let src = wt.join(&self.config.file_path);
        fs::copy(&src, local_dest)?;
        set_mode_0600(local_dest)?;
        Ok(meta)
    }

    fn upload_from(
        &self,
        local_src: &Path,
        expected_remote_sha: Option<&str>,
        last_known_sha: Option<&str>,
    ) -> FlipResult<PushOutcome> {
        let auth = self.auth_guard()?;
        let wt = self.worktree_dir();
        let (exists, commit) =
            ensure_git_checkout_fetched(&wt, &self.config.repo_url, &self.config.branch, &auth)?;
        let current = self.inspect_fetched(&wt, exists, commit)?;
        if current.sha256.as_deref() != expected_remote_sha {
            return Err(FlipError::Storage(
                "Remote Git sync bundle changed concurrently. Retry sync.".into(),
            ));
        }

        let target = wt.join(&self.config.file_path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut conflict_backup_path = None;
        if let Some(ref cur_sha) = current.sha256
            && last_known_sha != Some(cur_sha.as_str())
        {
            let conflict_name = format!("flip-sync.conflict-{}.flip", new_uuid_v7());
            let conflict_rel = target
                .parent()
                .and_then(|p| p.strip_prefix(&wt).ok())
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.join(&conflict_name))
                .unwrap_or_else(|| PathBuf::from(&conflict_name));
            let conflict_abs = wt.join(&conflict_rel);
            fs::copy(&target, &conflict_abs)?;
            let conflict_rel_str = conflict_rel.to_string_lossy().replace('\\', "/");
            run_git_cmd(Some(&wt), &["add", "--", &conflict_rel_str], &auth)?;
            conflict_backup_path = Some(conflict_rel_str);
        }

        fs::copy(local_src, &target)?;
        let (new_sha, new_bytes) = sha256_file(&target)?;
        run_git_cmd(Some(&wt), &["add", "--", &self.config.file_path], &auth)?;

        // Only commit if staged diff is non-empty
        let has_staged_changes = Command::new("git")
            .current_dir(&wt)
            .args(["diff", "--cached", "--quiet"])
            .status()
            .map(|s| !s.success())
            .unwrap_or(true);

        if has_staged_changes {
            let msg = format!(
                "flip-sync: update {} ({})",
                self.config.file_path,
                &new_sha[..12]
            );
            run_git_cmd(
                Some(&wt),
                &[
                    "-c",
                    "user.name=Flip Sync",
                    "-c",
                    "user.email=sync@flip.local",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-q",
                    "-m",
                    &msg,
                ],
                &auth,
            )?;
            let push_ref = format!("HEAD:refs/heads/{}", self.config.branch);
            run_git_cmd(Some(&wt), &["push", "-q", "origin", &push_ref], &auth)?;
        }

        Ok(PushOutcome {
            location_label: self.location_label(),
            sha256: new_sha,
            bytes: new_bytes,
            conflict_backup_path,
        })
    }
}
