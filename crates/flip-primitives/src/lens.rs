//! Display-only lens metadata types and bounded regex validators shared between
//! `store` settings and `cluster` / `shell_integration` modules.

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::error::{FlipError, FlipResult};

pub const MAX_CUSTOM_LENS_RULES: usize = 32;
pub const MAX_CUSTOM_LENS_TOTAL_JSON_BYTES: usize = 64 * 1024;
pub const CUSTOM_LENS_REGEX_SIZE_LIMIT: usize = 256 * 1024;
pub const CUSTOM_LENS_DFA_SIZE_LIMIT: usize = 256 * 1024;
pub const MAX_CUSTOM_LENS_COLUMNS: usize = 16;
pub const MAX_CUSTOM_LENS_ANOMALY_RULES: usize = 16;

/// Supported visualization lenses for multi-host cluster and single-pane command output.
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

fn default_custom_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomLensParserKind {
    RegexRows,
    DelimitedTable,
    JsonArray,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomLensDelimiter {
    Whitespace,
    Tab,
    Comma,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomLensSeverity {
    Warn,
    Danger,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomLensColumn {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default)]
    pub numeric: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomLensAnomalyRule {
    pub column_index: usize,
    pub match_regex: String,
    pub severity: CustomLensSeverity,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomLensRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_custom_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub override_builtin: bool,
    pub command_pattern: String,
    pub parser_kind: CustomLensParserKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delimiter: Option<CustomLensDelimiter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_delimiter: Option<String>,
    #[serde(default)]
    pub has_header: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_columns: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_path: Option<String>,
    #[serde(default)]
    pub columns: Vec<CustomLensColumn>,
    #[serde(default)]
    pub anomaly_rules: Vec<CustomLensAnomalyRule>,
}

pub fn compile_bounded_regex(pattern: &str, field_name: &str) -> FlipResult<Regex> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err(FlipError::InvalidArgument(format!(
            "Custom lens {field_name} cannot be empty"
        )));
    }
    RegexBuilder::new(trimmed)
        .size_limit(CUSTOM_LENS_REGEX_SIZE_LIMIT)
        .dfa_size_limit(CUSTOM_LENS_DFA_SIZE_LIMIT)
        .build()
        .map_err(|e| {
            FlipError::InvalidArgument(format!(
                "Invalid or oversized regex in {field_name}: {e}"
            ))
        })
}

pub fn validate_custom_lens_rule(rule: &CustomLensRule) -> FlipResult<()> {
    if rule.id.trim().is_empty() || rule.id.len() > 80 {
        return Err(FlipError::InvalidArgument(
            "Custom lens rule id must be 1..=80 characters".into(),
        ));
    }
    if rule.name.trim().is_empty() || rule.name.len() > 80 {
        return Err(FlipError::InvalidArgument(
            "Custom lens rule name must be 1..=80 characters".into(),
        ));
    }
    compile_bounded_regex(&rule.command_pattern, "commandPattern")?;

    if rule.columns.len() > MAX_CUSTOM_LENS_COLUMNS {
        return Err(FlipError::InvalidArgument(format!(
            "Custom lens '{}' exceeds max {} columns",
            rule.name, MAX_CUSTOM_LENS_COLUMNS
        )));
    }
    if rule.anomaly_rules.len() > MAX_CUSTOM_LENS_ANOMALY_RULES {
        return Err(FlipError::InvalidArgument(format!(
            "Custom lens '{}' exceeds max {} anomaly rules",
            rule.name, MAX_CUSTOM_LENS_ANOMALY_RULES
        )));
    }

    match rule.parser_kind {
        CustomLensParserKind::RegexRows => {
            let pat = rule.row_regex.as_deref().unwrap_or("");
            let re = compile_bounded_regex(pat, "rowRegex")?;
            if rule.columns.is_empty() {
                return Err(FlipError::InvalidArgument(format!(
                    "Custom lens '{}' (regex_rows) requires at least 1 column",
                    rule.name
                )));
            }
            let max_groups = re.captures_len();
            for col in &rule.columns {
                if col.label.trim().is_empty() {
                    return Err(FlipError::InvalidArgument(
                        "Custom lens column label cannot be empty".into(),
                    ));
                }
                let grp = col.group.unwrap_or(1);
                if grp == 0 || grp >= max_groups {
                    return Err(FlipError::InvalidArgument(format!(
                        "Custom lens '{}' column '{}' references capture group {grp}, but rowRegex defines {} capture group(s)",
                        rule.name,
                        col.label,
                        max_groups.saturating_sub(1)
                    )));
                }
            }
        }
        CustomLensParserKind::DelimitedTable => {
            if rule.delimiter == Some(CustomLensDelimiter::Custom) {
                let d = rule.custom_delimiter.as_deref().unwrap_or("");
                if d.is_empty() || d.chars().count() > 8 {
                    return Err(FlipError::InvalidArgument(
                        "Custom delimiter must be 1..=8 characters".into(),
                    ));
                }
            }
            if let Some(mc) = rule.max_columns
                && (mc == 0 || mc > MAX_CUSTOM_LENS_COLUMNS)
            {
                return Err(FlipError::InvalidArgument(format!(
                    "maxColumns must be 1..={MAX_CUSTOM_LENS_COLUMNS}"
                )));
            }
        }
        CustomLensParserKind::JsonArray => {
            if rule.columns.is_empty() {
                return Err(FlipError::InvalidArgument(format!(
                    "Custom lens '{}' (json_array) requires at least 1 column",
                    rule.name
                )));
            }
            for col in &rule.columns {
                if col.label.trim().is_empty() {
                    return Err(FlipError::InvalidArgument(
                        "Custom lens column label cannot be empty".into(),
                    ));
                }
                if col.path.as_deref().unwrap_or("").trim().is_empty() {
                    return Err(FlipError::InvalidArgument(format!(
                        "Custom lens '{}' column '{}' requires a JSON field path",
                        rule.name, col.label
                    )));
                }
            }
        }
    }

    for (idx, ar) in rule.anomaly_rules.iter().enumerate() {
        if ar.column_index >= MAX_CUSTOM_LENS_COLUMNS {
            return Err(FlipError::InvalidArgument(format!(
                "Custom lens '{}' anomalyRules[{idx}].columnIndex ({}) must be < {}",
                rule.name, ar.column_index, MAX_CUSTOM_LENS_COLUMNS
            )));
        }
        compile_bounded_regex(&ar.match_regex, &format!("anomalyRules[{idx}].matchRegex"))?;
    }

    Ok(())
}

pub fn validate_custom_lens_rules(rules: &[CustomLensRule]) -> FlipResult<()> {
    if rules.len() > MAX_CUSTOM_LENS_RULES {
        return Err(FlipError::InvalidArgument(format!(
            "At most {MAX_CUSTOM_LENS_RULES} custom lens rules are allowed"
        )));
    }
    let json_bytes = serde_json::to_vec(rules)
        .map_err(|e| FlipError::InvalidArgument(format!("Failed to serialize custom lenses: {e}")))?;
    if json_bytes.len() > MAX_CUSTOM_LENS_TOTAL_JSON_BYTES {
        return Err(FlipError::InvalidArgument(format!(
            "Custom lenses payload ({} bytes) exceeds {} byte limit",
            json_bytes.len(),
            MAX_CUSTOM_LENS_TOTAL_JSON_BYTES
        )));
    }
    let mut ids = std::collections::HashSet::with_capacity(rules.len());
    for rule in rules {
        if !ids.insert(rule.id.as_str()) {
            return Err(FlipError::InvalidArgument(format!(
                "Duplicate custom lens rule id '{}'",
                rule.id
            )));
        }
        validate_custom_lens_rule(rule)?;
    }
    Ok(())
}
