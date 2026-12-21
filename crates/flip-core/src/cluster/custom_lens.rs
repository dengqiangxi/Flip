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

/// Curated built-in ops template for declarative Custom Command Lenses (v0.5.2 M3).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomLensTemplate {
    pub id: String,
    pub category: String,
    pub description_zh: String,
    pub description_en: String,
    pub sample_command: String,
    pub sample_output: String,
    pub rule: CustomLensRule,
}

/// Return 8 curated, ReDoS-safe, display-only ops Custom Lens templates.
/// Every template has `override_builtin = false`, a stable `tpl-*` ID for idempotent import,
/// and verified sample inputs covered by automated tests.
pub fn builtin_custom_lens_templates() -> Vec<CustomLensTemplate> {
    vec![
        CustomLensTemplate {
            id: "tpl-nginx-test".into(),
            category: "Web / Proxy".into(),
            description_zh: "解析 nginx -t / -T 配置语法与校验结果，高亮 error/emerg 与 test failed。".into(),
            description_en: "Parse nginx -t / -T config checks and highlight syntax or test failures.".into(),
            sample_command: "nginx -t".into(),
            sample_output: "nginx: [warn] conflicting server name \"api.internal\" on 0.0.0.0:80\nnginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful\n".into(),
            rule: CustomLensRule {
                id: "tpl-nginx-test".into(),
                name: "Nginx Config Test".into(),
                enabled: true,
                override_builtin: false,
                command_pattern: r"(?i)\bnginx\b.*\s-[tT]\b".into(),
                parser_kind: CustomLensParserKind::RegexRows,
                row_regex: Some(r"^nginx:\s*(?:\[(\w+)\]\s*)?(.+)$".into()),
                delimiter: None,
                custom_delimiter: None,
                has_header: false,
                max_columns: None,
                root_path: None,
                columns: vec![
                    CustomLensColumn { label: "Level".into(), group: Some(1), path: None, numeric: false },
                    CustomLensColumn { label: "Message".into(), group: Some(2), path: None, numeric: false },
                ],
                anomaly_rules: vec![
                    CustomLensAnomalyRule {
                        column_index: 0,
                        match_regex: r"(?i)^(?:emerg|alert|crit|error)$".into(),
                        severity: CustomLensSeverity::Danger,
                        reason: "Nginx error".into(),
                    },
                    CustomLensAnomalyRule {
                        column_index: 0,
                        match_regex: r"(?i)^warn$".into(),
                        severity: CustomLensSeverity::Warn,
                        reason: "Nginx warning".into(),
                    },
                    CustomLensAnomalyRule {
                        column_index: 1,
                        match_regex: r"(?i)test failed|syntax is not ok".into(),
                        severity: CustomLensSeverity::Danger,
                        reason: "Config test failed".into(),
                    },
                ],
            },
        },
        CustomLensTemplate {
            id: "tpl-redis-info".into(),
            category: "Cache / DB".into(),
            description_zh: "提取 redis-cli info 核心健康指标（内存、碎片率、连接数、复制状态、拒绝连接）。".into(),
            description_en: "Extract key health metrics from redis-cli info (memory, fragmentation, clients, replication).".into(),
            sample_command: "redis-cli info".into(),
            sample_output: "# Server\nredis_version:7.2.4\nuptime_in_days:42\n# Clients\nconnected_clients:128\nblocked_clients:0\n# Memory\nused_memory_human:1.42G\nmem_fragmentation_ratio:1.18\n# Stats\ninstantaneous_ops_per_sec:8420\nrejected_connections:0\nevicted_keys:0\n# Replication\nrole:replica\nmaster_link_status:down\n# Keyspace\ndb0:keys=48210,expires=1200,avg_ttl=360000\n".into(),
            rule: CustomLensRule {
                id: "tpl-redis-info".into(),
                name: "Redis Info Health".into(),
                enabled: true,
                override_builtin: false,
                command_pattern: r"(?i)\bredis-cli\b.*\binfo\b".into(),
                parser_kind: CustomLensParserKind::RegexRows,
                row_regex: Some(r"^(redis_version|uptime_in_days|connected_clients|blocked_clients|used_memory_human|mem_fragmentation_ratio|instantaneous_ops_per_sec|rejected_connections|evicted_keys|keyspace_hits|keyspace_misses|role|master_link_status|db\d+):([^\r\n]+)$".into()),
                delimiter: None,
                custom_delimiter: None,
                has_header: false,
                max_columns: None,
                root_path: None,
                columns: vec![
                    CustomLensColumn { label: "Metric".into(), group: Some(1), path: None, numeric: false },
                    CustomLensColumn { label: "Value".into(), group: Some(2), path: None, numeric: false },
                ],
                anomaly_rules: vec![
                    CustomLensAnomalyRule {
                        column_index: 1,
                        match_regex: r"(?i)^down$".into(),
                        severity: CustomLensSeverity::Danger,
                        reason: "Replication link down".into(),
                    },
                ],
            },
        },
        CustomLensTemplate {
            id: "tpl-mysql-processlist".into(),
            category: "Cache / DB".into(),
            description_zh: "解析批处理模式 mysql SHOW PROCESSLIST 制表符输出，标记锁等待与超长慢查询（≥300s）。".into(),
            description_en: "Parse tab-delimited mysql SHOW PROCESSLIST output; flags metadata locks and queries >= 300s.".into(),
            sample_command: "mysql -e \"SHOW PROCESSLIST\"".into(),
            sample_output: "Id\tUser\tHost\tdb\tCommand\tTime\tState\tInfo\n101\tapp\t10.0.1.5:41200\torders\tQuery\t412\tWaiting for table metadata lock\tALTER TABLE orders ADD COLUMN tag VARCHAR(32)\n102\tapp\t10.0.1.6:41208\torders\tSleep\t3\t\tNULL\n".into(),
            rule: CustomLensRule {
                id: "tpl-mysql-processlist".into(),
                name: "MySQL Processlist".into(),
                enabled: true,
                override_builtin: false,
                command_pattern: r"(?i)\bmysql\b.*processlist".into(),
                parser_kind: CustomLensParserKind::DelimitedTable,
                row_regex: None,
                delimiter: Some(CustomLensDelimiter::Tab),
                custom_delimiter: None,
                has_header: true,
                max_columns: Some(8),
                root_path: None,
                columns: vec![],
                anomaly_rules: vec![
                    CustomLensAnomalyRule {
                        column_index: 5,
                        match_regex: r"^(?:[3-9]\d{2}|\d{4,})$".into(),
                        severity: CustomLensSeverity::Danger,
                        reason: "Long-running query (>=300s)".into(),
                    },
                    CustomLensAnomalyRule {
                        column_index: 6,
                        match_regex: r"(?i)locked|metadata lock|waiting for".into(),
                        severity: CustomLensSeverity::Warn,
                        reason: "Lock contention".into(),
                    },
                ],
            },
        },
        CustomLensTemplate {
            id: "tpl-jvm-jps".into(),
            category: "JVM / Runtime".into(),
            description_zh: "解析 jps -lvm Java 进程列表（PID / 主类 / 启动参数）。".into(),
            description_en: "Parse jps -lvm Java process table (PID, main class, JVM flags).".into(),
            sample_command: "jps -lvm".into(),
            sample_output: "14820 org.springframework.boot.loader.JarLauncher -Xms2g -Xmx2g\n19204 sun.tools.jps.Jps -lvm\n".into(),
            rule: CustomLensRule {
                id: "tpl-jvm-jps".into(),
                name: "JVM Processes (jps)".into(),
                enabled: true,
                override_builtin: false,
                command_pattern: r"(?i)\bjps\b".into(),
                parser_kind: CustomLensParserKind::RegexRows,
                row_regex: Some(r"^(\d+)\s+(\S+)(?:\s+(.*))?$".into()),
                delimiter: None,
                custom_delimiter: None,
                has_header: false,
                max_columns: None,
                root_path: None,
                columns: vec![
                    CustomLensColumn { label: "PID".into(), group: Some(1), path: None, numeric: true },
                    CustomLensColumn { label: "MainClass".into(), group: Some(2), path: None, numeric: false },
                    CustomLensColumn { label: "Args".into(), group: Some(3), path: None, numeric: false },
                ],
                anomaly_rules: vec![],
            },
        },
        CustomLensTemplate {
            id: "tpl-jvm-jstat-gc".into(),
            category: "JVM / Runtime".into(),
            description_zh: "解析 jstat -gcutil 堆内存与 GC 统计表，Old 区 ≥85% 标黄、≥90% 标红。".into(),
            description_en: "Parse jstat -gcutil heap and GC utilization table; flags Old gen >= 85% / >= 90%.".into(),
            sample_command: "jstat -gcutil 14820".into(),
            sample_output: "  S0     S1     E      O      M     CCS    YGC     YGCT    FGC    FGCT     GCT\n  0.00  42.10  61.50  93.40  95.12  91.05   1420   18.420    14    6.812   25.232\n".into(),
            rule: CustomLensRule {
                id: "tpl-jvm-jstat-gc".into(),
                name: "JVM GC Util (jstat)".into(),
                enabled: true,
                override_builtin: false,
                command_pattern: r"(?i)\bjstat\b.*-gcutil".into(),
                parser_kind: CustomLensParserKind::DelimitedTable,
                row_regex: None,
                delimiter: Some(CustomLensDelimiter::Whitespace),
                custom_delimiter: None,
                has_header: true,
                max_columns: Some(11),
                root_path: None,
                columns: vec![],
                anomaly_rules: vec![
                    CustomLensAnomalyRule {
                        column_index: 3,
                        match_regex: r"^(?:9\d|100)(?:\.\d+)?$".into(),
                        severity: CustomLensSeverity::Danger,
                        reason: "Old gen >= 90%".into(),
                    },
                    CustomLensAnomalyRule {
                        column_index: 3,
                        match_regex: r"^8[5-9](?:\.\d+)?$".into(),
                        severity: CustomLensSeverity::Warn,
                        reason: "Old gen >= 85%".into(),
                    },
                ],
            },
        },
        CustomLensTemplate {
            id: "tpl-supervisor-status".into(),
            category: "Process".into(),
            description_zh: "解析 supervisorctl status 守护进程状态，FATAL/BACKOFF/EXITED 标红、STOPPED 标黄。".into(),
            description_en: "Parse supervisorctl status daemon table; highlights FATAL/BACKOFF/EXITED and STOPPED.".into(),
            sample_command: "supervisorctl status".into(),
            sample_output: "api-gateway                      RUNNING   pid 4102, uptime 14 days, 3:12:08\nworker-billing                   FATAL     Exited too quickly (process log may have details)\nbeat-scheduler                   STOPPED   Dec 20 09:11 AM\n".into(),
            rule: CustomLensRule {
                id: "tpl-supervisor-status".into(),
                name: "Supervisor Status".into(),
                enabled: true,
                override_builtin: false,
                command_pattern: r"(?i)\bsupervisorctl\b.*\bstatus\b".into(),
                parser_kind: CustomLensParserKind::RegexRows,
                row_regex: Some(r"^(\S+)\s+(RUNNING|STOPPED|STARTING|BACKOFF|STOPPING|EXITED|FATAL|UNKNOWN)\s+(.*)$".into()),
                delimiter: None,
                custom_delimiter: None,
                has_header: false,
                max_columns: None,
                root_path: None,
                columns: vec![
                    CustomLensColumn { label: "Program".into(), group: Some(1), path: None, numeric: false },
                    CustomLensColumn { label: "State".into(), group: Some(2), path: None, numeric: false },
                    CustomLensColumn { label: "Detail".into(), group: Some(3), path: None, numeric: false },
                ],
                anomaly_rules: vec![
                    CustomLensAnomalyRule {
                        column_index: 1,
                        match_regex: r"^(?:FATAL|BACKOFF|EXITED|UNKNOWN)$".into(),
                        severity: CustomLensSeverity::Danger,
                        reason: "Supervisor process crashed".into(),
                    },
                    CustomLensAnomalyRule {
                        column_index: 1,
                        match_regex: r"^(?:STOPPED|STOPPING)$".into(),
                        severity: CustomLensSeverity::Warn,
                        reason: "Supervisor process stopped".into(),
                    },
                ],
            },
        },
        CustomLensTemplate {
            id: "tpl-crontab-list".into(),
            category: "System".into(),
            description_zh: "解析 crontab -l 定时任务表（自动忽略注释行与空行），拆分 Cron 表达式与执行命令。".into(),
            description_en: "Parse crontab -l schedule entries into Schedule and Command columns (skips comments).".into(),
            sample_command: "crontab -l".into(),
            sample_output: "# Nightly backup\n0 2 * * * /usr/local/bin/backup.sh --full\n@reboot /opt/agent/start.sh\n*/5 * * * * /usr/bin/curl -sf http://127.0.0.1:8080/healthz >/dev/null\n".into(),
            rule: CustomLensRule {
                id: "tpl-crontab-list".into(),
                name: "Crontab Schedules".into(),
                enabled: true,
                override_builtin: false,
                command_pattern: r"(?i)\bcrontab\b.*\s-l\b".into(),
                parser_kind: CustomLensParserKind::RegexRows,
                row_regex: Some(r"^(@\S+|\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(.+)$".into()),
                delimiter: None,
                custom_delimiter: None,
                has_header: false,
                max_columns: None,
                root_path: None,
                columns: vec![
                    CustomLensColumn { label: "Schedule".into(), group: Some(1), path: None, numeric: false },
                    CustomLensColumn { label: "Command".into(), group: Some(2), path: None, numeric: false },
                ],
                anomaly_rules: vec![],
            },
        },
        CustomLensTemplate {
            id: "tpl-systemd-timers".into(),
            category: "System".into(),
            description_zh: "解析 systemctl list-timers 定时单元清单（触发时间 / Timer / 关联 Service）。".into(),
            description_en: "Parse systemctl list-timers output into Schedule, Timer, and Activates columns.".into(),
            sample_command: "systemctl list-timers --all".into(),
            sample_output: "NEXT                        LEFT          LAST                        PASSED       UNIT                         ACTIVATES\nMon 2026-12-21 15:00:00 UTC 1h 12min left Mon 2026-12-21 14:00:00 UTC 48min ago    logrotate.timer              logrotate.service\nTue 2026-12-22 03:10:00 UTC 13h left      Mon 2026-12-21 03:10:00 UTC 11h ago      certbot-renew.timer          certbot-renew.service\n".into(),
            rule: CustomLensRule {
                id: "tpl-systemd-timers".into(),
                name: "Systemd Timers".into(),
                enabled: true,
                override_builtin: false,
                command_pattern: r"(?i)\bsystemctl\b.*\blist-timers\b".into(),
                parser_kind: CustomLensParserKind::RegexRows,
                row_regex: Some(r"^(.+?)\s{2,}(\S+\.timer)\s+(\S+)$".into()),
                delimiter: None,
                custom_delimiter: None,
                has_header: false,
                max_columns: None,
                root_path: None,
                columns: vec![
                    CustomLensColumn { label: "Next / Last".into(), group: Some(1), path: None, numeric: false },
                    CustomLensColumn { label: "Timer".into(), group: Some(2), path: None, numeric: false },
                    CustomLensColumn { label: "Activates".into(), group: Some(3), path: None, numeric: false },
                ],
                anomaly_rules: vec![],
            },
        },
    ]
}
