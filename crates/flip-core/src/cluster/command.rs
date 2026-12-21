//! Display-only shell command lexer & wrapper stripper for Cluster Command Lenses (v0.4.0 M4).
//!
//! # SECURITY INVARIANT (Display-Only)
//! This parser exists **exclusively** to choose a structured visualization lens for command
//! outputs (e.g. `df`, `docker ps`, `kubectl get`, `systemctl`, `ss`, `free`, `ps`).
//! It MUST NEVER be used to classify command safety, exempt approvals, infer read-only behavior,
//! or make security/governance decisions.

use serde::{Deserialize, Serialize};

/// Supported visualization lenses for multi-host cluster output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterLensKind {
    DiskUsage,
    DockerPs,
    KubectlPods,
    KubectlResources,
    SystemctlServices,
    ListeningPorts,
    MemoryUsage,
    ProcessList,
    JsonDocument,
    JournalctlLogs,
    OpenFiles,
    GitStatus,
    GitLog,
    GitDiff,
    TerraformPlan,
    HelmReleases,
    NetworkDiag,
    Custom,
}

impl ClusterLensKind {
    pub fn title(self) -> &'static str {
        match self {
            ClusterLensKind::DiskUsage => "Disk Usage (df)",
            ClusterLensKind::DockerPs => "Containers (docker ps)",
            ClusterLensKind::KubectlPods => "Kubernetes Pods",
            ClusterLensKind::KubectlResources => "Kubernetes Resources",
            ClusterLensKind::SystemctlServices => "Systemd Services",
            ClusterLensKind::ListeningPorts => "Listening Ports (ss)",
            ClusterLensKind::MemoryUsage => "Memory Usage (free)",
            ClusterLensKind::ProcessList => "Process List (ps)",
            ClusterLensKind::JsonDocument => "JSON Data",
            ClusterLensKind::JournalctlLogs => "Systemd Journal (journalctl)",
            ClusterLensKind::OpenFiles => "Open Files / Sockets (lsof)",
            ClusterLensKind::GitStatus => "Git Status",
            ClusterLensKind::GitLog => "Git Log",
            ClusterLensKind::GitDiff => "Git Diff",
            ClusterLensKind::TerraformPlan => "Terraform Plan",
            ClusterLensKind::HelmReleases => "Helm Releases",
            ClusterLensKind::NetworkDiag => "Network Diagnostics (ping / dig)",
            ClusterLensKind::Custom => "Custom Lens",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSimpleCommand {
    /// Basename of the unwrapped executable (e.g. `/usr/bin/docker` -> `docker`).
    pub program: String,
    /// Arguments passed to `program`.
    pub args: Vec<String>,
    /// Wrapper prefixes stripped for display detection (e.g. `["sudo", "env"]`).
    pub stripped_wrappers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedCommandIntent {
    Empty,
    Simple(ParsedSimpleCommand),
    UnsupportedCompound { reason: String },
}

fn is_valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_env_assignment(tok: &str) -> bool {
    if let Some((k, _)) = tok.split_once('=') {
        is_valid_env_name(k)
    } else {
        false
    }
}

fn program_basename(tok: &str) -> &str {
    tok.rsplit('/').next().unwrap_or(tok)
}

/// Tokenize a single simple POSIX shell command for display lens identification.
///
/// Rejects pipelines (`|`), logical chains (`&&`, `||`), lists (`;`, `&`, newlines),
/// redirections (`>`, `<`), and command substitutions (`$(...)`, backticks).
pub fn parse_display_command(raw: &str) -> ParsedCommandIntent {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ParsedCommandIntent::Empty;
    }

    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = trimmed.chars().peekable();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }

        if in_double {
            match c {
                '"' => {
                    in_double = false;
                }
                '\\' => {
                    if let Some(next) = chars.next() {
                        if matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                            cur.push(next);
                        } else {
                            cur.push('\\');
                            cur.push(next);
                        }
                    } else {
                        return ParsedCommandIntent::UnsupportedCompound {
                            reason: "unterminated escape in double quotes".into(),
                        };
                    }
                }
                '`' => {
                    return ParsedCommandIntent::UnsupportedCompound {
                        reason: "backtick command substitution not supported for lens".into(),
                    };
                }
                '$' if chars.peek() == Some(&'(') => {
                    return ParsedCommandIntent::UnsupportedCompound {
                        reason: "subshell expansion $(...) not supported for lens".into(),
                    };
                }
                other => cur.push(other),
            }
            continue;
        }

        // Unquoted context
        match c {
            '\'' => {
                in_single = true;
                in_token = true;
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    if next != '\n' {
                        cur.push(next);
                        in_token = true;
                    }
                }
            }
            ' ' | '\t' => {
                if in_token {
                    tokens.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            '\n' | '\r' => {
                return ParsedCommandIntent::UnsupportedCompound {
                    reason: "multi-line command not supported for structured lens".into(),
                };
            }
            '|' | ';' | '&' | '>' | '<' | '`' => {
                return ParsedCommandIntent::UnsupportedCompound {
                    reason: format!("shell operator '{c}' not supported for structured lens"),
                };
            }
            '$' if chars.peek() == Some(&'(') => {
                return ParsedCommandIntent::UnsupportedCompound {
                    reason: "subshell expansion $(...) not supported for structured lens".into(),
                };
            }
            '(' | ')' => {
                return ParsedCommandIntent::UnsupportedCompound {
                    reason: "subshell grouping not supported for structured lens".into(),
                };
            }
            '#' if !in_token => {
                // Trailing shell comment
                break;
            }
            other => {
                cur.push(other);
                in_token = true;
            }
        }
    }

    if in_single || in_double {
        return ParsedCommandIntent::UnsupportedCompound {
            reason: "unterminated quote in command".into(),
        };
    }
    if in_token {
        tokens.push(cur);
    }

    if tokens.is_empty() {
        return ParsedCommandIntent::Empty;
    }

    // Strip leading environment variable assignments and common transparent wrappers.
    let mut idx = 0usize;
    let mut wrappers = Vec::new();
    for _ in 0..10 {
        while idx < tokens.len() && is_env_assignment(&tokens[idx]) {
            idx += 1;
        }
        if idx >= tokens.len() {
            return ParsedCommandIntent::Empty;
        }
        let base = program_basename(&tokens[idx]);
        match base {
            "sudo" => {
                wrappers.push("sudo".into());
                idx += 1;
                while idx < tokens.len() {
                    let arg = tokens[idx].as_str();
                    if arg == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(arg, "-u" | "-g" | "-C" | "-p" | "-r" | "-t" | "-h" | "-T" | "-U") {
                        idx = (idx + 2).min(tokens.len());
                    } else if arg.starts_with('-') && arg.len() > 1 {
                        idx += 1;
                    } else if is_env_assignment(arg) {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "env" => {
                wrappers.push("env".into());
                idx += 1;
                while idx < tokens.len() {
                    let arg = tokens[idx].as_str();
                    if arg == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(arg, "-u" | "-C" | "-S" | "--unset" | "--chdir") {
                        idx = (idx + 2).min(tokens.len());
                    } else if arg.starts_with('-') && arg.len() > 1 {
                        idx += 1;
                    } else if is_env_assignment(arg) {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "nohup" => {
                wrappers.push("nohup".into());
                idx += 1;
            }
            "time" => {
                wrappers.push("time".into());
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    if tokens[idx] == "--" {
                        idx += 1;
                        break;
                    }
                    idx += 1;
                }
            }
            "command" => {
                wrappers.push("command".into());
                idx += 1;
                while idx < tokens.len() && matches!(tokens[idx].as_str(), "-p" | "--") {
                    let stop = tokens[idx] == "--";
                    idx += 1;
                    if stop {
                        break;
                    }
                }
            }
            "nice" => {
                wrappers.push("nice".into());
                idx += 1;
                while idx < tokens.len() {
                    let arg = tokens[idx].as_str();
                    if arg == "-n" || arg == "--adjustment" {
                        idx = (idx + 2).min(tokens.len());
                    } else if arg.starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "timeout" => {
                wrappers.push("timeout".into());
                idx += 1;
                while idx < tokens.len() {
                    let arg = tokens[idx].as_str();
                    if arg == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(arg, "-s" | "-k" | "--signal" | "--kill-after") {
                        idx = (idx + 2).min(tokens.len());
                    } else if arg.starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
                // Skip required duration argument of `timeout`
                if idx < tokens.len() {
                    idx += 1;
                }
            }
            _ => break,
        }
    }

    if idx >= tokens.len() {
        return ParsedCommandIntent::Empty;
    }

    let program = program_basename(&tokens[idx]).to_ascii_lowercase();
    let args = tokens[idx + 1..].to_vec();
    ParsedCommandIntent::Simple(ParsedSimpleCommand {
        program,
        args,
        stripped_wrappers: wrappers,
    })
}

fn has_short_flag(args: &[String], needle: char) -> bool {
    args.iter().any(|a| {
        a.starts_with('-') && !a.starts_with("--") && a.len() > 1 && a[1..].contains(needle)
    })
}

/// Identify a structured visualization lens from a command line (display-only).
pub fn detect_display_lens(raw: &str) -> Option<ClusterLensKind> {
    let ParsedCommandIntent::Simple(cmd) = parse_display_command(raw) else {
        return None;
    };

    match cmd.program.as_str() {
        "df" => Some(ClusterLensKind::DiskUsage),
        "docker" | "podman" | "nerdctl" => {
            // Skip global flags like `-H ...` or `--context ...`
            let mut i = 0;
            while i < cmd.args.len() {
                let a = cmd.args[i].as_str();
                if matches!(a, "-H" | "--host" | "-c" | "--context" | "--config") {
                    i += 2;
                } else if a.starts_with('-') {
                    i += 1;
                } else {
                    break;
                }
            }
            let sub = cmd.args.get(i).map(String::as_str);
            let sub2 = cmd.args.get(i + 1).map(String::as_str);
            if sub == Some("ps")
                || (sub == Some("container") && matches!(sub2, Some("ls" | "list" | "ps")))
            {
                Some(ClusterLensKind::DockerPs)
            } else {
                None
            }
        }
        "kubectl" | "oc" | "k" => {
            let mut i = 0;
            while i < cmd.args.len() {
                let a = cmd.args[i].as_str();
                if matches!(
                    a,
                    "-n" | "--namespace" | "--context" | "--kubeconfig" | "--cluster" | "--user"
                ) {
                    i += 2;
                } else if a.starts_with('-') {
                    i += 1;
                } else {
                    break;
                }
            }
            if cmd.args.get(i).map(String::as_str) != Some("get") {
                return None;
            }
            // Find first non-flag resource name after `get`
            let mut j = i + 1;
            while j < cmd.args.len() {
                let a = cmd.args[j].as_str();
                if matches!(a, "-n" | "--namespace" | "-l" | "--selector" | "-o" | "--output") {
                    j += 2;
                } else if a.starts_with('-') {
                    j += 1;
                } else {
                    break;
                }
            }
            let resource = cmd.args.get(j).map(|s| s.to_ascii_lowercase());
            match resource.as_deref() {
                Some("pod" | "pods" | "po") => Some(ClusterLensKind::KubectlPods),
                Some(_) => Some(ClusterLensKind::KubectlResources),
                None => None,
            }
        }
        "systemctl" => {
            let has_list_units = cmd.args.iter().any(|a| a == "list-units");
            if has_list_units {
                Some(ClusterLensKind::SystemctlServices)
            } else {
                None
            }
        }
        "ss" => {
            if has_short_flag(&cmd.args, 'l')
                || cmd.args.iter().any(|a| a == "--listening")
                || has_short_flag(&cmd.args, 't')
                || has_short_flag(&cmd.args, 'u')
            {
                Some(ClusterLensKind::ListeningPorts)
            } else {
                None
            }
        }
        "free" => Some(ClusterLensKind::MemoryUsage),
        "ps" => Some(ClusterLensKind::ProcessList),
        "journalctl" => Some(ClusterLensKind::JournalctlLogs),
        "lsof" => Some(ClusterLensKind::OpenFiles),
        "git" => {
            let mut i = 0;
            while i < cmd.args.len() {
                let a = cmd.args[i].as_str();
                if matches!(
                    a,
                    "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env"
                ) {
                    i += 2;
                } else if a.starts_with('-') {
                    i += 1;
                } else {
                    break;
                }
            }
            match cmd.args.get(i).map(String::as_str) {
                Some("status") => Some(ClusterLensKind::GitStatus),
                Some("log") => Some(ClusterLensKind::GitLog),
                Some("diff" | "show") => Some(ClusterLensKind::GitDiff),
                _ => None,
            }
        }
        "diff" => Some(ClusterLensKind::GitDiff),
        "terraform" | "tofu" => {
            let mut i = 0;
            while i < cmd.args.len() {
                let a = cmd.args[i].as_str();
                if a == "-chdir" {
                    i += 2;
                } else if a.starts_with('-') {
                    i += 1;
                } else {
                    break;
                }
            }
            if cmd.args.get(i).map(String::as_str) == Some("plan") {
                Some(ClusterLensKind::TerraformPlan)
            } else {
                None
            }
        }
        "helm" => {
            let mut i = 0;
            while i < cmd.args.len() {
                let a = cmd.args[i].as_str();
                if matches!(
                    a,
                    "-n" | "--namespace" | "--kube-context" | "--kubeconfig" | "--kube-apiserver"
                ) {
                    i += 2;
                } else if a.starts_with('-') {
                    i += 1;
                } else {
                    break;
                }
            }
            if matches!(cmd.args.get(i).map(String::as_str), Some("list" | "ls")) {
                Some(ClusterLensKind::HelmReleases)
            } else {
                None
            }
        }
        "ping" | "ping6" | "dig" => Some(ClusterLensKind::NetworkDiag),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_wrappers_env_and_paths_for_display_lens() {
        assert_eq!(
            detect_display_lens("LC_ALL=C sudo -n -u root /usr/bin/docker ps -a --format '{{json .}}'"),
            Some(ClusterLensKind::DockerPs)
        );
        assert_eq!(
            detect_display_lens("timeout 5 env TZ=UTC df -Pk"),
            Some(ClusterLensKind::DiskUsage)
        );
        assert_eq!(
            detect_display_lens("kubectl --context prod -n kube-system get pods -o json"),
            Some(ClusterLensKind::KubectlPods)
        );
        assert_eq!(
            detect_display_lens("sudo systemctl list-units --type=service --output=json"),
            Some(ClusterLensKind::SystemctlServices)
        );
        assert_eq!(
            detect_display_lens("sudo ss -tlnp"),
            Some(ClusterLensKind::ListeningPorts)
        );
        assert_eq!(detect_display_lens("free -m"), Some(ClusterLensKind::MemoryUsage));
        assert_eq!(detect_display_lens("ps aux"), Some(ClusterLensKind::ProcessList));
    }

    #[test]
    fn declines_pipes_redirections_chains_and_subshells() {
        assert!(matches!(
            parse_display_command("docker ps | grep nginx"),
            ParsedCommandIntent::UnsupportedCompound { .. }
        ));
        assert!(matches!(
            parse_display_command("df -h && free -m"),
            ParsedCommandIntent::UnsupportedCompound { .. }
        ));
        assert!(matches!(
            parse_display_command("ps aux > /tmp/out.txt"),
            ParsedCommandIntent::UnsupportedCompound { .. }
        ));
        assert!(matches!(
            parse_display_command("echo \"$(whoami)\""),
            ParsedCommandIntent::UnsupportedCompound { .. }
        ));
        assert_eq!(detect_display_lens("docker ps | wc -l"), None);
    }

    #[test]
    fn keeps_quoted_format_strings_intact() {
        let parsed = parse_display_command("docker ps --format '{{json .}}'");
        match parsed {
            ParsedCommandIntent::Simple(cmd) => {
                assert_eq!(cmd.program, "docker");
                assert_eq!(cmd.args, vec!["ps", "--format", "{{json .}}"]);
            }
            other => panic!("expected Simple command, got {other:?}"),
        }
    }
}
