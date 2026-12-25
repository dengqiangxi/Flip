use std::fs;
use std::path::{Path, PathBuf};

use crate::error::FlipResult;
use crate::paths::{set_mode_0600, set_mode_0700};

/// 4-file ZDOTDIR relay preserving user's real `~/.zshenv` / `~/.zprofile` / `~/.zshrc` / `~/.zlogin`
/// and restoring `ZDOTDIR` cleanly (§6.5).
pub const ZSH_ENV_RELAY: &str = r#"
_FLIP_ZDOTDIR="${ZDOTDIR:-}"
if [[ -n "${FLIP_ORIGINAL_ZDOTDIR:-}" ]]; then
  export ZDOTDIR="$FLIP_ORIGINAL_ZDOTDIR"
else
  unset ZDOTDIR
fi
_flip_user_zdot="${ZDOTDIR:-$HOME}"
[[ -f "${_flip_user_zdot}/.zshenv" ]] && builtin source "${_flip_user_zdot}/.zshenv"
if [[ -o interactive ]]; then
  export ZDOTDIR="$_FLIP_ZDOTDIR"
fi
"#;

pub const ZSH_PROFILE_RELAY: &str = r#"
_flip_user_zdot="${FLIP_ORIGINAL_ZDOTDIR:-$HOME}"
[[ -f "${_flip_user_zdot}/.zprofile" ]] && builtin source "${_flip_user_zdot}/.zprofile"
"#;

pub const ZSH_RC_INTEGRATION: &str = r#"
if [[ -n "${FLIP_ORIGINAL_ZDOTDIR:-}" ]]; then
  export ZDOTDIR="$FLIP_ORIGINAL_ZDOTDIR"
else
  unset ZDOTDIR
fi
_flip_user_zdot="${ZDOTDIR:-$HOME}"
if [[ -n "${_FLIP_ZDOTDIR:-}" ]]; then
  [[ "${HISTFILE:-}" == "${_FLIP_ZDOTDIR}"/* ]] && HISTFILE="${_flip_user_zdot}/.zsh_history"
  [[ "${SHELL_SESSION_DIR:-}" == "${_FLIP_ZDOTDIR}"/* ]] && SHELL_SESSION_DIR="${_flip_user_zdot}/.zsh_sessions"
fi
[[ -f "${_flip_user_zdot}/.zshrc" ]] && builtin source "${_flip_user_zdot}/.zshrc"

if [[ -z "${_FLIP_INTEGRATION_LOADED:-}" ]]; then
  _FLIP_INTEGRATION_LOADED=1
  _flip_cmd_running=0
  _flip_b64() {
    printf '%s' "$1" | base64 | tr -d '\r\n'
  }
  _flip_preexec() {
    _flip_cmd_running=1
    local b64
    b64="$(_flip_b64 "$1")"
    printf '\033]1337;SetUserVar=flip_shell=enNo\007'
    printf '\033]1337;SetUserVar=flip_command=%s\007' "$b64"
    printf '\033]133;C\007'
  }
  _flip_precmd() {
    local exit_code=$?
    if [[ $_flip_cmd_running -eq 1 ]]; then
      printf '\033]133;D;%d\007' "$exit_code"
      _flip_cmd_running=0
    fi
    printf '\033]7;file://%s%s\007' "${HOST:-localhost}" "$PWD"
    printf '\033]133;A\007'
  }
  autoload -Uz add-zsh-hook
  add-zsh-hook preexec _flip_preexec
  add-zsh-hook precmd _flip_precmd
  precmd_functions=(_flip_precmd ${precmd_functions:#_flip_precmd})
  PS1=$'%{\e]133;B\a%}'"${PS1}"
fi
"#;

pub const ZSH_LOGIN_RELAY: &str = r#"
_flip_user_zdot="${FLIP_ORIGINAL_ZDOTDIR:-$HOME}"
[[ -f "${_flip_user_zdot}/.zlogin" ]] && builtin source "${_flip_user_zdot}/.zlogin"
"#;

pub const BASH_RC_INTEGRATION: &str = r#"
if [ "${FLIP_SIMULATE_SHELL_LOGIN:-0}" = "1" ]; then
  [ -f /etc/profile ] && . /etc/profile
  if [ -f "$HOME/.bash_profile" ]; then
    . "$HOME/.bash_profile"
  elif [ -f "$HOME/.bash_login" ]; then
    . "$HOME/.bash_login"
  elif [ -f "$HOME/.profile" ]; then
    . "$HOME/.profile"
  fi
fi
[ -f "$HOME/.bashrc" ] && . "$HOME/.bashrc"

if [ -z "${_FLIP_INTEGRATION_LOADED:-}" ]; then
  _FLIP_INTEGRATION_LOADED=1
  _flip_in_prompt=1
  _flip_cmd_running=0
  _flip_b64() {
    printf '%s' "$1" | base64 | tr -d '\r\n'
  }
  _flip_preexec() {
    [ "$_flip_in_prompt" = "1" ] && return
    case "$BASH_COMMAND" in
      _flip_precmd*|*__flip_*) return ;;
    esac
    if [ "$_flip_cmd_running" = "0" ]; then
      _flip_cmd_running=1
      local b64
      b64="$(_flip_b64 "$BASH_COMMAND")"
      printf '\033]1337;SetUserVar=flip_shell=YmFzaA==\007'
      printf '\033]1337;SetUserVar=flip_command=%s\007' "$b64"
      printf '\033]133;C\007'
    fi
  }
  _flip_precmd() {
    local exit_code=$?
    _flip_in_prompt=1
    if [ "$_flip_cmd_running" = "1" ]; then
      printf '\033]133;D;%d\007' "$exit_code"
      _flip_cmd_running=0
    fi
    printf '\033]7;file://%s%s\007' "${HOSTNAME:-localhost}" "$PWD"
    printf '\033]133;A\007'
    _flip_in_prompt=0
  }
  trap '_flip_preexec' DEBUG
  if [ -n "${PROMPT_COMMAND:-}" ]; then
    PROMPT_COMMAND="_flip_precmd; ${PROMPT_COMMAND}"
  else
    PROMPT_COMMAND="_flip_precmd"
  fi
fi
"#;

pub const FISH_INTEGRATION: &str = r#"
if status is-interactive; and not set -q _FLIP_INTEGRATION_LOADED
  set -g _FLIP_INTEGRATION_LOADED 1
  function _flip_preexec --on-event fish_preexec
    set -l b64 (printf '%s' "$argv[1]" | base64 | tr -d '\r\n')
    printf '\033]1337;SetUserVar=flip_shell=ZmlzaA==\007'
    printf '\033]1337;SetUserVar=flip_command=%s\007' "$b64"
    printf '\033]133;C\007'
  end
  function _flip_postexec --on-event fish_postexec
    printf '\033]133;D;%d\007' $status
  end
  function _flip_prompt --on-event fish_prompt
    printf '\033]7;file://%s%s\007\033]133;A\007' (hostname) "$PWD"
  end
end
"#;

pub const SH_INTEGRATION: &str = r#"
_flip_emit_cwd() {
  printf '\033]7;file://localhost%s\007\033]133;A\007' "$PWD"
}
PS1='$(_flip_emit_cwd)$ '
_flip_emit_cwd
"#;

pub const TCSH_INTEGRATION: &str = r#"
alias precmd 'printf "\033]7;file://localhost%s\007\033]133;A\007" "$cwd"'
"#;

#[derive(Debug, Clone)]
pub struct LocalIntegrationAssets {
    pub zsh_zdotdir: PathBuf,
    pub bash_rcfile: PathBuf,
    pub fish_xdg_data: PathBuf,
    pub sh_rcfile: PathBuf,
    pub tcsh_rcfile: PathBuf,
}

/// Write local shell integration scripts under `<data_dir>/shell-integration/` (0700/0600).
pub fn ensure_local_integration_assets(data_dir: &Path) -> FlipResult<LocalIntegrationAssets> {
    let base = data_dir.join("shell-integration");
    let zsh_dir = base.join("zsh");
    let bash_dir = base.join("bash");
    let fish_dir = base.join("fish").join("fish").join("vendor_conf.d");
    let sh_dir = base.join("sh");
    let tcsh_dir = base.join("tcsh");

    for d in [&base, &zsh_dir, &bash_dir, &fish_dir, &sh_dir, &tcsh_dir] {
        fs::create_dir_all(d)?;
        set_mode_0700(d)?;
    }

    let write_script = |p: &Path, body: &str| -> FlipResult<()> {
        if fs::read_to_string(p).ok().as_deref() != Some(body) {
            fs::write(p, body)?;
            set_mode_0600(p)?;
        }
        Ok(())
    };

    write_script(&zsh_dir.join(".zshenv"), ZSH_ENV_RELAY)?;
    write_script(&zsh_dir.join(".zprofile"), ZSH_PROFILE_RELAY)?;
    write_script(&zsh_dir.join(".zshrc"), ZSH_RC_INTEGRATION)?;
    write_script(&zsh_dir.join(".zlogin"), ZSH_LOGIN_RELAY)?;

    let bash_rcfile = bash_dir.join("bashrc.sh");
    write_script(&bash_rcfile, BASH_RC_INTEGRATION)?;

    write_script(&fish_dir.join("flip.fish"), FISH_INTEGRATION)?;

    let sh_rcfile = sh_dir.join("shrc.sh");
    write_script(&sh_rcfile, SH_INTEGRATION)?;

    let tcsh_rcfile = tcsh_dir.join(".tcshrc");
    write_script(&tcsh_rcfile, TCSH_INTEGRATION)?;

    Ok(LocalIntegrationAssets {
        zsh_zdotdir: zsh_dir,
        bash_rcfile,
        fish_xdg_data: base.join("fish"),
        sh_rcfile,
        tcsh_rcfile,
    })
}

/// Compact minified remote SSH bootstrap (< 700 bytes, strictly under 1024B POSIX MAX_CANON, E5.5).
pub fn remote_bootstrap_oneliner(shell_kind: &str) -> Option<String> {
    let raw = match shell_kind {
        "zsh" => concat!(
            "[[ -z $_F ]]&&{ _F=1;_fc=0;printf '\\e]1337;SetUserVar=flip_shell=enNo\\a';",
            "_fx(){ _fc=1;printf '\\e]1337;SetUserVar=flip_command=%s\\a\\e]133;C\\a' \"$(printf %s \"$1\"|base64|tr -d '\\r\\n')\";};",
            "_fp(){ local e=$?;((_fc))&&{ printf '\\e]133;D;%d\\a' $e;_fc=0;};printf '\\e]7;file://%s%s\\a\\e]133;A\\a' \"${HOST:-localhost}\" \"$PWD\";};",
            "autoload -Uz add-zsh-hook;add-zsh-hook preexec _fx;add-zsh-hook precmd _fp;}"
        ),
        "bash" => concat!(
            "[ -z \"$_F\" ]&&{ _F=1;_fi=1;_fc=0;",
            "_fx(){ [ $_fi = 1 ]&&return;case $BASH_COMMAND in _fp*|_fi=0)return;;esac;",
            "[ $_fc = 0 ]&&{ _fc=1;printf '\\e]1337;SetUserVar=flip_command=%s\\a\\e]133;C\\a' \"$(printf %s \"$BASH_COMMAND\"|base64|tr -d '\\r\\n')\";};};",
            "_fp(){ local e=$?;_fi=1;[ $_fc = 1 ]&&{ printf '\\e]133;D;%d\\a' $e;_fc=0;};printf '\\e]7;file://%s%s\\a\\e]133;A\\a' \"$HOSTNAME\" \"$PWD\";};",
            "trap _fx DEBUG;PROMPT_COMMAND=\"_fp;${PROMPT_COMMAND:+${PROMPT_COMMAND%;};}_fi=0\";}"
        ),
        "fish" => concat!(
            "if not set -q _F;set -g _F 1;printf '\\e]1337;SetUserVar=flip_shell=ZmlzaA==\\a';",
            "function _fx --on-event fish_preexec;printf '\\e]1337;SetUserVar=flip_command=%s\\a\\e]133;C\\a' (printf %s \"$argv[1]\"|base64|tr -d '\\r\\n');end;",
            "function _fd --on-event fish_postexec;printf '\\e]133;D;%d\\a' $status;end;",
            "function _fp --on-event fish_prompt;printf '\\e]7;file://%s%s\\a\\e]133;A\\a' (hostname) \"$PWD\";end;_fp;end"
        ),
        _ => return None,
    };
    let b64 = data_encoding::BASE64.encode(raw.as_bytes());
    if shell_kind == "fish" {
        Some(format!(" printf %s '{b64}'|base64 -d|source"))
    } else {
        Some(format!(
            " eval \"$(printf %s '{b64}'|(base64 -d||base64 -D)2>/dev/null)\""
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_bootstrap_oneliners_stay_well_under_max_canon() {
        for sh in ["zsh", "bash", "fish"] {
            let line = remote_bootstrap_oneliner(sh).expect("supported shell");
            assert!(
                line.len() < 700,
                "{sh} bootstrap one-liner too long ({} bytes, limit <700 / MAX_CANON 1024)",
                line.len()
            );
            assert!(!line.contains('\n'), "{sh} bootstrap must be single-line");
        }
        assert!(remote_bootstrap_oneliner("sh").is_none());
    }

    #[test]
    fn remote_bootstrap_scripts_pass_bash_and_zsh_syntax_check() {
        use std::process::Command;

        for (sh, bin) in [("bash", "/bin/bash"), ("zsh", "/bin/zsh")] {
            if !Path::new(bin).is_file() {
                continue;
            }
            let line = remote_bootstrap_oneliner(sh).unwrap();
            let start = line.find('\'').unwrap() + 1;
            let end = line[start..].find('\'').unwrap() + start;
            let decoded = data_encoding::BASE64
                .decode(&line.as_bytes()[start..end])
                .expect("valid base64");
            let script = String::from_utf8(decoded).expect("valid utf8");
            let out = Command::new(bin)
                .args(["-n", "-c", &script])
                .output()
                .expect("shell syntax check runs");
            assert!(
                out.status.success(),
                "{sh} syntax check failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
