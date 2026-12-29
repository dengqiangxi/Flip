use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionHit {
    pub kind: String,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionResult {
    pub redacted_text: String,
    pub had_secrets: bool,
    pub hits: Vec<RedactionHit>,
}

fn re_pem_full() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .expect("valid pem_full regex")
    })
}

fn re_pem_truncated() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$")
            .expect("valid pem_truncated regex")
    })
}

fn re_url_creds() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(https?|postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|amqp|amqps|ftp|sftp)://([^:@/\s\x22']+):([^@/\s\x22']+)@",
        )
        .expect("valid url_creds regex")
    })
}

fn re_http_auth() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?im)\b((?:Proxy-)?Authorization)\s*:\s*(Bearer|Basic|Token|Digest)\s+([^\r\n\s\x22']+)")
            .expect("valid http_auth regex")
    })
}

fn re_http_sensitive_header() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?im)\b(Cookie|Set-Cookie|X-Api-Key|X-Auth-Token)\s*:\s*([^\r\n]+)")
            .expect("valid http_sensitive_header regex")
    })
}

fn re_api_key_prefix() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b",
        )
        .expect("valid api_key_prefix regex")
    })
}

fn re_jwt() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
            .expect("valid jwt regex")
    })
}

fn re_curl_user() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(\b(?:curl|wget)\b[^\r\n]*?\s+(?:-u|--user)(?:=|\s+))(['\x22]?)([^:\s'\x22]+):([^\s'\x22]+)(['\x22]?)",
        )
        .expect("valid curl_user regex")
    })
}

fn re_mysql_pass() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(\b(?:mysql|mariadb|mysqldump)\b[^\r\n]*?\s+-p)([^\s;|&'\x22]+)")
            .expect("valid mysql_pass regex")
    })
}

fn re_redis_auth() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(\bredis-cli\b[^\r\n]*?\s+-a\s+)(\x22[^\x22]+\x22|'[^']+'|[^\s;|&]+)")
            .expect("valid redis_auth regex")
    })
}

fn re_sshpass() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(\bsshpass\b[^\r\n]*?\s+-p\s+)(\x22[^\x22]+\x22|'[^']+'|[^\s;|&]+)")
            .expect("valid sshpass regex")
    })
}

fn re_cli_long_secret_flag() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(--(?:password|passwd|token|secret|api-key|apikey|access-token|auth-token|passphrase|private-key)(?:=|\s+))(\x22[^\x22]*\x22|'[^']*'|[^\s;&|\r\n]+)",
        )
        .expect("valid cli_long_secret_flag regex")
    })
}

fn re_json_secret() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(
        r#"(?im)("[A-Z0-9_.-]*(?:PASS(?:WORD|WD|PHRASE)?|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIALS?|MYSQL_PWD|PGPASSWORD|AUTHORIZATION|COOKIE)"\s*:\s*)("(?:[^"\\\r\n]|\\.)*(?:"|\\?\r?$)|[0-9.e+-]+)"#
    ).expect("valid JSON secret regex"))
}

fn re_kv_secret() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b([A-Z0-9_]*(?:PASS(?:WORD|WD)?|SECRET|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL|MYSQL_PWD|PGPASSWORD))\s*([:=])\s*(\$\{secret:[^}\s]+\}|\x22[^\x22]*\x22|'[^']*'|[^\s;&|\r\n,}\]]+)",
        )
        .expect("valid kv_secret regex")
    })
}

fn is_safe_placeholder_value(raw_val: &str) -> bool {
    let unquoted = raw_val.trim().trim_matches('"').trim_matches('\'').trim();
    if unquoted.is_empty() {
        return true;
    }
    if unquoted.starts_with("[REDACTED") || unquoted == "***" {
        return true;
    }
    // Allow Flip vault named secret references `${secret:NAME}`
    if unquoted.starts_with("${secret:") && unquoted.ends_with('}') {
        return true;
    }
    false
}

fn record_hit(counts: &mut BTreeMap<&'static str, usize>, kind: &'static str) {
    *counts.entry(kind).or_insert(0) += 1;
}

/// Redact sensitive material across arbitrary multi-line text (commands, terminal selections,
/// logs, MCP payloads, external tool outputs) while preserving structure and context.
pub fn redact_text(input: &str, extra_literals: &[&str]) -> RedactionResult {
    let mut text = input.to_string();
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();

    // 1a. Full multi-line PEM private key blocks
    text = re_pem_full()
        .replace_all(&text, |_caps: &regex::Captures<'_>| {
            record_hit(&mut counts, "pem_private_key");
            "[REDACTED:PRIVATE_KEY]"
        })
        .into_owned();

    // 1b. Unclosed / truncated PEM private key blocks (conservatively mask to end of text)
    text = re_pem_truncated()
        .replace_all(&text, |_caps: &regex::Captures<'_>| {
            record_hit(&mut counts, "pem_private_key");
            "[REDACTED:PRIVATE_KEY_TRUNCATED]"
        })
        .into_owned();

    // Protect quoted JSON fields before any other rule can split an escaped string.
    text = re_json_secret()
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            if is_safe_placeholder_value(&caps[2]) {
                return caps[0].to_string();
            }
            record_hit(&mut counts, "kv_secret");
            format!("{}\"[REDACTED:KV_SECRET]\"", &caps[1])
        })
        .into_owned();

    // 2. URL embedded credentials (http/postgres/mysql/redis/mongodb/amqp/ftp/sftp)
    text = re_url_creds()
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let pass = &caps[3];
            if is_safe_placeholder_value(pass) {
                caps[0].to_string()
            } else {
                record_hit(&mut counts, "url_credentials");
                format!("{}://{}:[REDACTED:URL_PASS]@", &caps[1], &caps[2])
            }
        })
        .into_owned();

    // 3a. HTTP Authorization / Proxy-Authorization headers
    text = re_http_auth()
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let cred = &caps[3];
            if is_safe_placeholder_value(cred) {
                caps[0].to_string()
            } else {
                record_hit(&mut counts, "http_auth_header");
                format!("{}: {} [REDACTED:AUTH_HEADER]", &caps[1], &caps[2])
            }
        })
        .into_owned();

    // 3b. Cookie / Set-Cookie / X-Api-Key / X-Auth-Token headers
    text = re_http_sensitive_header()
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let val = &caps[2];
            if is_safe_placeholder_value(val) {
                caps[0].to_string()
            } else {
                record_hit(&mut counts, "http_auth_header");
                format!("{}: [REDACTED:AUTH_HEADER]", &caps[1])
            }
        })
        .into_owned();

    // 4. High-confidence vendor API keys & tokens
    text = re_api_key_prefix()
        .replace_all(&text, |_caps: &regex::Captures<'_>| {
            record_hit(&mut counts, "api_key_prefix");
            "[REDACTED:API_KEY]"
        })
        .into_owned();

    // 5. Three-segment JWTs
    text = re_jwt()
        .replace_all(&text, |_caps: &regex::Captures<'_>| {
            record_hit(&mut counts, "jwt");
            "[REDACTED:JWT]"
        })
        .into_owned();

    // 6. CLI secret flags (curl -u, mysql -p, redis-cli -a, sshpass -p, --password/--token/...)
    text = re_curl_user()
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let pass = &caps[4];
            if is_safe_placeholder_value(pass) {
                caps[0].to_string()
            } else {
                record_hit(&mut counts, "cli_secret_flag");
                format!(
                    "{}{}{}:[REDACTED:CLI_SECRET]{}",
                    &caps[1], &caps[2], &caps[3], &caps[5]
                )
            }
        })
        .into_owned();

    text = re_mysql_pass()
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let pass = &caps[2];
            if is_safe_placeholder_value(pass) {
                caps[0].to_string()
            } else {
                record_hit(&mut counts, "cli_secret_flag");
                format!("{}[REDACTED:CLI_SECRET]", &caps[1])
            }
        })
        .into_owned();

    text = re_redis_auth()
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let pass = &caps[2];
            if is_safe_placeholder_value(pass) {
                caps[0].to_string()
            } else {
                record_hit(&mut counts, "cli_secret_flag");
                format!("{}[REDACTED:CLI_SECRET]", &caps[1])
            }
        })
        .into_owned();

    text = re_sshpass()
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let pass = &caps[2];
            if is_safe_placeholder_value(pass) {
                caps[0].to_string()
            } else {
                record_hit(&mut counts, "cli_secret_flag");
                format!("{}[REDACTED:CLI_SECRET]", &caps[1])
            }
        })
        .into_owned();

    text = re_cli_long_secret_flag()
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let val = &caps[2];
            if is_safe_placeholder_value(val) {
                caps[0].to_string()
            } else {
                record_hit(&mut counts, "cli_secret_flag");
                format!("{}[REDACTED:CLI_SECRET]", &caps[1])
            }
        })
        .into_owned();

    // 7. Environment / config KEY=VALUE or KEY: VALUE assignments
    text = re_kv_secret()
        .replace_all(&text, |caps: &regex::Captures<'_>| {
            let val = &caps[3];
            if is_safe_placeholder_value(val) {
                caps[0].to_string()
            } else {
                record_hit(&mut counts, "kv_secret");
                format!("{}{}[REDACTED:KV_SECRET]", &caps[1], &caps[2])
            }
        })
        .into_owned();

    // 8. Caller-provided runtime secret literals (e.g. AI API key)
    for lit in extra_literals {
        if lit.is_empty() {
            continue;
        }
        let occurrences = text.matches(lit).count();
        if occurrences > 0 {
            text = text.replace(lit, "[REDACTED:SECRET]");
            *counts.entry("extra_literal").or_insert(0) += occurrences;
        }
    }

    let hits: Vec<RedactionHit> = counts
        .into_iter()
        .map(|(k, count)| RedactionHit {
            kind: k.to_string(),
            count,
        })
        .collect();
    let had_secrets = !hits.is_empty();

    RedactionResult {
        redacted_text: text,
        had_secrets,
        hits,
    }
}

/// Inspect a shell command for sensitive content. Returns redacted representation and hit summary.
pub fn inspect_command(cmd: &str) -> RedactionResult {
    redact_text(cmd, &[])
}

/// Determine whether a Snippet variable name represents a sensitive parameter that must not be
/// persisted in `localStorage` and should use password masking in UI inputs.
pub fn is_sensitive_var_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    let exact_token_sensitive = tokens.iter().any(|t| {
        matches!(
            *t,
            "pass"
                | "password"
                | "passwd"
                | "pwd"
                | "secret"
                | "token"
                | "key"
                | "apikey"
                | "auth"
                | "cookie"
                | "credential"
                | "credentials"
                | "passphrase"
                | "private"
                | "bearer"
                | "jwt"
        )
    });
    if exact_token_sensitive {
        return true;
    }
    lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("passphrase")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("apikey")
        || lower.contains("api_key")
        || lower.contains("access_key")
        || lower.contains("private_key")
        || lower.contains("credential")
        || lower.contains("cookie")
        || lower.ends_with("pass")
        || lower.ends_with("pwd")
        || lower.ends_with("key")
}

/// Truncate UTF-8 text to at most `max_bytes` without splitting a multi-byte UTF-8 sequence or
/// slicing through the middle of a `[REDACTED:...]` placeholder marker.
pub fn truncate_preserving_redaction(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_string(), false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    // Check if `cut` lands inside a `[REDACTED:...]` tag (even within the `[REDACTED` prefix)
    // and back up before `[` if so.
    let prefix = &text[..cut];
    if let Some(open_idx) = prefix.rfind('[') {
        let rest_from_open = &text[open_idx..];
        if rest_from_open.starts_with("[REDACTED")
            && let Some(close_rel) = rest_from_open.find(']')
        {
            let close_end = open_idx + close_rel + 1;
            if close_end > cut {
                cut = open_idx;
            }
        }
    }
    (text[..cut].to_string(), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_full_and_truncated_pem_private_keys() {
        let full = "before\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\nsecretline\n-----END OPENSSH PRIVATE KEY-----\nafter";
        let r = redact_text(full, &[]);
        assert!(r.had_secrets);
        assert_eq!(r.redacted_text, "before\n[REDACTED:PRIVATE_KEY]\nafter");
        assert!(!r.redacted_text.contains("secretline"));

        let truncated =
            "log header\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEApartialtruncated";
        let rt = redact_text(truncated, &[]);
        assert!(rt.had_secrets);
        assert_eq!(
            rt.redacted_text,
            "log header\n[REDACTED:PRIVATE_KEY_TRUNCATED]"
        );
        assert!(!rt.redacted_text.contains("MIIEpA"));
    }

    #[test]
    fn masks_json_log_credentials_without_breaking_json() {
        let input = r#"{"status":502,"db":{"password":"a\"b,c"},"x-api-key":"private","accessToken":12345}"#;
        let result = redact_text(input, &[]);
        let report: serde_json::Value = serde_json::from_str(&result.redacted_text).unwrap();
        assert_eq!(report["status"], 502);
        for value in [
            &report["db"]["password"],
            &report["x-api-key"],
            &report["accessToken"],
        ] {
            assert_eq!(value, "[REDACTED:KV_SECRET]");
        }
        assert!(
            !redact_text(r#"{"password":"cut short"#, &[])
                .redacted_text
                .contains("cut")
        );
    }

    #[test]
    fn redacts_urls_headers_api_keys_jwt_cli_flags_and_kv() {
        let sample = concat!(
            "postgres://admin:S3cr3tPass@db.internal:5432/prod\n",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456\n",
            "Proxy-Authorization: Basic dXNlcjpwYXNz\n",
            "Cookie: session_id=abc123; csrf=xyz\n",
            "AWS=AKIAIOSFODNN7EXAMPLE\n",
            "OPENAI=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n",
            "GH=ghp_1234567890abcdefghijklmnopqrstuvwx\n",
            "curl -s -u ops:MyCurlPass https://api.example.com\n",
            "mysql -uroot -pDbRoot99 prod\n",
            "redis-cli -a RedisSecret ping\n",
            "sshpass -p SshPass99 ssh root@host\n",
            "cli --password supersecret --token tok12345\n",
            "export REDIS_PASS=\"quoted_pass\"\n",
            "MYSQL_PWD=inline_pwd\n",
        );
        let r = redact_text(sample, &[]);
        assert!(r.had_secrets);
        for leaked in [
            "S3cr3tPass",
            "signature123456",
            "dXNlcjpwYXNz",
            "session_id=abc123",
            "AKIAIOSFODNN7EXAMPLE",
            "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
            "ghp_1234567890abcdefghijklmnopqrstuvwx",
            "MyCurlPass",
            "DbRoot99",
            "RedisSecret",
            "SshPass99",
            "supersecret",
            "tok12345",
            "quoted_pass",
            "inline_pwd",
        ] {
            assert!(
                !r.redacted_text.contains(leaked),
                "leaked secret '{leaked}' in:\n{}",
                r.redacted_text
            );
        }
        assert!(
            r.redacted_text
                .contains("postgres://admin:[REDACTED:URL_PASS]@db.internal:5432/prod")
        );
        assert!(
            r.redacted_text
                .contains("curl -s -u ops:[REDACTED:CLI_SECRET]")
        );
    }

    #[test]
    fn allows_vault_secret_refs_and_empty_values() {
        let safe = "API_KEY=${secret:OPENAI_KEY} PASSWORD=\"\" echo ok";
        let r = redact_text(safe, &[]);
        assert!(!r.had_secrets, "unexpected hits: {:?}", r.hits);
        assert_eq!(r.redacted_text, safe);
    }

    #[test]
    fn sensitive_var_names_detected_without_false_positives() {
        for s in [
            "password",
            "db_pass",
            "apiKey",
            "auth_token",
            "MY_SECRET",
            "cookie",
            "ssh_key",
        ] {
            assert!(is_sensitive_var_name(s), "expected sensitive: {s}");
        }
        for ok in [
            "namespace",
            "service",
            "port",
            "hostname",
            "keyboard_layout",
            "lines",
        ] {
            assert!(!is_sensitive_var_name(ok), "unexpected sensitive: {ok}");
        }
    }

    #[test]
    fn truncate_never_splits_redacted_marker() {
        let s = "hello [REDACTED:API_KEY] world";
        let (cut, truncated) = truncate_preserving_redaction(s, 14);
        assert!(truncated);
        assert_eq!(cut, "hello ");
    }
}
