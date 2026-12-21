//! Linear-time declarative custom Command Lenses (v0.5.1 M2).
//!
//! # Security & Performance Invariants
//! 1. **Display-only**: Custom lenses ONLY transform already-redacted, non-truncated, exit-0
//!    outputs for UI table visualization. They NEVER influence approvals or safety policies.
//! 2. **Zero ReDoS**: Every regex compiles via Rust `regex::RegexBuilder` (Thompson NFA / lazy
//!    DFA, mathematically guaranteed O(n) execution) with strict compile-time NFA/DFA size caps.
//! 3. **Bounded config**: At most 32 rules and 64 KiB serialized JSON in `AppSettings`.

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cluster::ClusterParseStatus;
use crate::cluster::command::{ClusterLensKind, ParsedCommandIntent, parse_display_command};
use crate::cluster::structured::{
    StructuredColumn, StructuredRow, StructuredRowSeverity, StructuredTable,
};
use crate::error::{FlipError, FlipResult};
use crate::redact::redact_text;
use crate::store::entities::HostEnvironment;

pub const MAX_CUSTOM_LENS_RULES: usize = 32;
pub const MAX_CUSTOM_LENS_TOTAL_JSON_BYTES: usize = 64 * 1024;
pub const CUSTOM_LENS_REGEX_SIZE_LIMIT: usize = 256 * 1024;
pub const CUSTOM_LENS_DFA_SIZE_LIMIT: usize = 256 * 1024;
pub const MAX_CUSTOM_LENS_COLUMNS: usize = 16;
pub const MAX_CUSTOM_LENS_ANOMALY_RULES: usize = 16;
const MAX_CUSTOM_ROWS_PER_HOST: usize = 300;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomLensTestResult {
    pub command_matched: bool,
    pub parse_status: ClusterParseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<StructuredTable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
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

fn normalized_command_for_match(raw: &str) -> (String, String) {
    let trimmed = raw.trim().to_string();
    let stripped = match parse_display_command(&trimmed) {
        ParsedCommandIntent::Simple(cmd) => {
            if cmd.args.is_empty() {
                cmd.program
            } else {
                format!("{} {}", cmd.program, cmd.args.join(" "))
            }
        }
        _ => trimmed.clone(),
    };
    (stripped, trimmed)
}

pub fn command_matches_custom_rule(command: &str, rule: &CustomLensRule) -> bool {
    let Ok(re) = compile_bounded_regex(&rule.command_pattern, "commandPattern") else {
        return false;
    };
    let (stripped, raw) = normalized_command_for_match(command);
    re.is_match(&stripped) || (raw != stripped && re.is_match(&raw))
}

pub fn find_matching_custom_rule<'a>(
    command: &str,
    rules: &'a [CustomLensRule],
    override_builtin_only: bool,
) -> Option<&'a CustomLensRule> {
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        if override_builtin_only && !rule.override_builtin {
            continue;
        }
        if !override_builtin_only && rule.override_builtin {
            continue;
        }
        if command_matches_custom_rule(command, rule) {
            return Some(rule);
        }
    }
    None
}

fn safe_cell(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    redact_text(trimmed, &[]).redacted_text
}

fn make_col(idx: usize, label: &str, numeric: bool) -> StructuredColumn {
    StructuredColumn {
        key: format!("c{idx}"),
        label: label.trim().to_string(),
        align: if numeric { "right" } else { "left" }.into(),
        numeric,
    }
}

fn json_path_get<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Some(root);
    }
    let mut cur = root;
    for seg in trimmed.split('.') {
        if seg.is_empty() {
            continue;
        }
        match cur {
            Value::Object(map) => cur = map.get(seg)?,
            Value::Array(arr) => {
                let idx = seg.parse::<usize>().ok()?;
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn json_scalar(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(arr) => format!("[{} items]", arr.len()),
        Value::Object(map) => format!("{{{} keys}}", map.len()),
    }
}

fn apply_anomaly_rules(
    cells: &[String],
    compiled_anomalies: &[(usize, Regex, CustomLensSeverity, String)],
) -> (StructuredRowSeverity, Option<String>) {
    let mut sev = StructuredRowSeverity::Normal;
    let mut reason: Option<String> = None;

    for (col_idx, re, rule_sev, rule_reason) in compiled_anomalies {
        let Some(val) = cells.get(*col_idx) else {
            continue;
        };
        if !re.is_match(val) {
            continue;
        }
        let target_sev = match rule_sev {
            CustomLensSeverity::Warn => StructuredRowSeverity::Warn,
            CustomLensSeverity::Danger => StructuredRowSeverity::Danger,
        };
        let upgrades = matches!(
            (sev, target_sev),
            (StructuredRowSeverity::Normal, _)
                | (StructuredRowSeverity::Warn, StructuredRowSeverity::Danger)
        );
        if upgrades {
            sev = target_sev;
            reason = if rule_reason.trim().is_empty() {
                Some(format!("Matched anomaly pattern on column {}", col_idx + 1))
            } else {
                Some(rule_reason.trim().to_string())
            };
        }
    }
    (sev, reason)
}

fn split_delimited_line(
    line: &str,
    delimiter: CustomLensDelimiter,
    custom_delim: Option<&str>,
    max_cols: usize,
) -> Vec<String> {
    let cap = max_cols.clamp(1, MAX_CUSTOM_LENS_COLUMNS);
    match delimiter {
        CustomLensDelimiter::Whitespace => {
            let mut out = Vec::new();
            let mut rest = line.trim();
            for _ in 0..cap.saturating_sub(1) {
                rest = rest.trim_start();
                if rest.is_empty() {
                    break;
                }
                if let Some(pos) = rest.find(char::is_whitespace) {
                    out.push(rest[..pos].to_string());
                    rest = &rest[pos..];
                } else {
                    out.push(rest.to_string());
                    rest = "";
                    break;
                }
            }
            rest = rest.trim();
            if !rest.is_empty() {
                out.push(rest.to_string());
            }
            out
        }
        CustomLensDelimiter::Tab => line
            .splitn(cap, '\t')
            .map(|s| s.trim().to_string())
            .collect(),
        CustomLensDelimiter::Comma => line
            .splitn(cap, ',')
            .map(|s| s.trim().trim_matches('"').to_string())
            .collect(),
        CustomLensDelimiter::Custom => {
            let d = custom_delim.unwrap_or("|");
            line.splitn(cap, d)
                .map(|s| s.trim().to_string())
                .collect()
        }
    }
}

pub type CustomParsedRows = (
    Vec<StructuredColumn>,
    Vec<(StructuredRowSeverity, Option<String>, Vec<String>)>,
);

pub fn parse_single_host_with_custom_rule(
    rule: &CustomLensRule,
    stdout: &str,
) -> Option<CustomParsedRows> {
    let compiled_anomalies: Vec<(usize, Regex, CustomLensSeverity, String)> = rule
        .anomaly_rules
        .iter()
        .filter_map(|ar| {
            compile_bounded_regex(&ar.match_regex, "anomaly")
                .ok()
                .map(|re| (ar.column_index, re, ar.severity, ar.reason.clone()))
        })
        .collect();

    match rule.parser_kind {
        CustomLensParserKind::RegexRows => {
            let pat = rule.row_regex.as_deref()?;
            let re = compile_bounded_regex(pat, "rowRegex").ok()?;
            if rule.columns.is_empty() {
                return None;
            }
            let columns: Vec<StructuredColumn> = rule
                .columns
                .iter()
                .enumerate()
                .map(|(i, c)| make_col(i, &c.label, c.numeric))
                .collect();
            let mut rows = Vec::new();
            for line in stdout.lines() {
                if rows.len() >= MAX_CUSTOM_ROWS_PER_HOST {
                    break;
                }
                let trimmed = line.trim_end_matches('\r');
                if trimmed.trim().is_empty() {
                    continue;
                }
                let Some(caps) = re.captures(trimmed) else {
                    continue;
                };
                let cells: Vec<String> = rule
                    .columns
                    .iter()
                    .map(|c| {
                        let g = c.group.unwrap_or(1);
                        caps.get(g)
                            .map(|m| safe_cell(m.as_str()))
                            .unwrap_or_default()
                    })
                    .collect();
                let (sev, reason) = apply_anomaly_rules(&cells, &compiled_anomalies);
                rows.push((sev, reason, cells));
            }
            if rows.is_empty() {
                return None;
            }
            Some((columns, rows))
        }
        CustomLensParserKind::DelimitedTable => {
            let delim = rule.delimiter.unwrap_or(CustomLensDelimiter::Whitespace);
            let lines: Vec<&str> = stdout
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            if lines.is_empty() {
                return None;
            }
            let max_cols = rule
                .max_columns
                .or_else(|| (!rule.columns.is_empty()).then_some(rule.columns.len()))
                .unwrap_or(8)
                .clamp(1, MAX_CUSTOM_LENS_COLUMNS);

            let (columns, data_start) = if rule.has_header {
                if lines.len() < 2 {
                    return None;
                }
                let hdr_cells = split_delimited_line(
                    lines[0],
                    delim,
                    rule.custom_delimiter.as_deref(),
                    max_cols,
                );
                if hdr_cells.is_empty() {
                    return None;
                }
                let cols = hdr_cells
                    .iter()
                    .enumerate()
                    .map(|(i, h)| {
                        let custom_col = rule.columns.get(i);
                        let label = custom_col
                            .map(|c| c.label.as_str())
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or(h.as_str());
                        make_col(i, label, custom_col.is_some_and(|c| c.numeric))
                    })
                    .collect::<Vec<_>>();
                (cols, 1usize)
            } else {
                let first_cells = split_delimited_line(
                    lines[0],
                    delim,
                    rule.custom_delimiter.as_deref(),
                    max_cols,
                );
                let col_count = if !rule.columns.is_empty() {
                    rule.columns.len()
                } else {
                    first_cells.len()
                };
                if col_count == 0 {
                    return None;
                }
                let cols = (0..col_count)
                    .map(|i| {
                        if let Some(c) = rule.columns.get(i) {
                            make_col(i, &c.label, c.numeric)
                        } else {
                            make_col(i, &format!("Col {}", i + 1), false)
                        }
                    })
                    .collect::<Vec<_>>();
                (cols, 0usize)
            };

            let expected = columns.len();
            let mut rows = Vec::new();
            for line in lines.iter().skip(data_start).take(MAX_CUSTOM_ROWS_PER_HOST) {
                let mut cells = split_delimited_line(
                    line,
                    delim,
                    rule.custom_delimiter.as_deref(),
                    expected,
                )
                .into_iter()
                .map(|c| safe_cell(&c))
                .collect::<Vec<_>>();
                if cells.is_empty() {
                    continue;
                }
                cells.resize(expected, String::new());
                let (sev, reason) = apply_anomaly_rules(&cells, &compiled_anomalies);
                rows.push((sev, reason, cells));
            }
            if rows.is_empty() {
                return None;
            }
            Some((columns, rows))
        }
        CustomLensParserKind::JsonArray => {
            if rule.columns.is_empty() {
                return None;
            }
            let trimmed = stdout.trim();
            let items: Vec<Value> = if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                let target = if let Some(ref rp) = rule.root_path
                    && !rp.trim().is_empty()
                {
                    json_path_get(&val, rp)?
                } else {
                    &val
                };
                match target {
                    Value::Array(arr) => arr.clone(),
                    Value::Object(_) => vec![target.clone()],
                    _ => return None,
                }
            } else {
                // Support NDJSON lines cleanly
                let mut nd = Vec::new();
                for line in trimmed.lines().take(MAX_CUSTOM_ROWS_PER_HOST) {
                    let lt = line.trim();
                    if lt.is_empty() {
                        continue;
                    }
                    let Ok(v) = serde_json::from_str::<Value>(lt) else {
                        return None;
                    };
                    nd.push(v);
                }
                if nd.is_empty() {
                    return None;
                }
                nd
            };

            let columns: Vec<StructuredColumn> = rule
                .columns
                .iter()
                .enumerate()
                .map(|(i, c)| make_col(i, &c.label, c.numeric))
                .collect();
            let mut rows = Vec::new();
            for item in items.iter().take(MAX_CUSTOM_ROWS_PER_HOST) {
                let cells: Vec<String> = rule
                    .columns
                    .iter()
                    .map(|c| {
                        let p = c.path.as_deref().unwrap_or("");
                        json_path_get(item, p)
                            .map(|v| safe_cell(&json_scalar(v)))
                            .unwrap_or_default()
                    })
                    .collect();
                let (sev, reason) = apply_anomaly_rules(&cells, &compiled_anomalies);
                rows.push((sev, reason, cells));
            }
            if rows.is_empty() {
                return None;
            }
            Some((columns, rows))
        }
    }
}

/// Live-preview a declarative custom lens rule against sample command + sample output (Settings UI).
pub fn test_custom_lens_rule(
    rule: &CustomLensRule,
    sample_command: &str,
    sample_output: &str,
) -> FlipResult<CustomLensTestResult> {
    validate_custom_lens_rule(rule)?;
    let command_matched = command_matches_custom_rule(sample_command, rule);
    let redacted = redact_text(sample_output, &[]).redacted_text;
    let Some((columns, parsed_rows)) = parse_single_host_with_custom_rule(rule, &redacted) else {
        return Ok(CustomLensTestResult {
            command_matched,
            parse_status: ClusterParseStatus::FallbackRaw,
            table: None,
            message: Some(if command_matched {
                "Command matched, but parser produced 0 rows (will safely fall back to raw output)."
                    .into()
            } else {
                "Command pattern did not match sample command, and parser produced 0 rows.".into()
            }),
        });
    };

    let expected_cols = columns.len();
    let rows: Vec<StructuredRow> = parsed_rows
        .into_iter()
        .map(|(severity, anomaly_reason, mut cells)| {
            cells.resize(expected_cols, String::new());
            StructuredRow {
                host_label: String::new(),
                target_key: String::new(),
                environment: HostEnvironment::Unknown,
                severity,
                anomaly_reason,
                cells,
            }
        })
        .collect();
    let anomaly_row_count = rows
        .iter()
        .filter(|r| matches!(r.severity, StructuredRowSeverity::Warn | StructuredRowSeverity::Danger))
        .count();

    let table = StructuredTable {
        lens: ClusterLensKind::Custom,
        title: rule.name.clone(),
        columns,
        rows,
        parsed_host_count: 1,
        fallback_host_count: 0,
        skipped_incomplete_hosts: Vec::new(),
        anomaly_row_count,
    };

    Ok(CustomLensTestResult {
        command_matched,
        parse_status: ClusterParseStatus::Parsed,
        table: Some(table),
        message: if command_matched {
            None
        } else {
            Some("Parser matched sample output, but commandPattern did not match sampleCommand.".into())
        },
    })
}
