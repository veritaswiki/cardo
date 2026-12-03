//! Mandatory all-path secret and PII redaction engine for Cardo logs, errors,
//! config diffs, diagnostic exports, and command outputs.

use anyhow::{Context, Result};
use regex::Regex;
use std::sync::LazyLock;

static SENSITIVE_JSON_KEYS: &[&str] = &[
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "probe_token",
    "auth_token",
    "bearer_token",
    "client_secret",
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "authorization",
    "proxy_authorization",
    "cookie",
    "set_cookie",
    "private_key",
    "jwt_secret",
    "csrf_secret",
    "code_verifier",
    "hmac_secret",
    "session_secret",
];

static PATTERNS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        // 1. Private key PEM blocks (PKCS#8 `BEGIN PRIVATE KEY` and algorithm-tagged variants)
        (
            Regex::new(
                r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
            )
            .expect("valid private key redaction regex"),
            "[REDACTED_PRIVATE_KEY]",
        ),
        // 2. JWT tokens (header.payload.signature)
        (
            Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
                .expect("valid jwt redaction regex"),
            "[REDACTED_JWT]",
        ),
        // 3. Bearer / Basic auth credentials
        (
            Regex::new(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._\-~+/]+=*")
                .expect("valid auth scheme redaction regex"),
            "${1} [REDACTED]",
        ),
        // 4. Sensitive HTTP header lines (Cookie, Set-Cookie, Authorization, X-Api-Key)
        (
            Regex::new(
                r"(?im)^((?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*)(.+)$",
            )
            .expect("valid header redaction regex"),
            "${1}[REDACTED]",
        ),
        // 5. URL userinfo credentials
        (
            Regex::new(r"([A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)")
                .expect("valid url userinfo redaction regex"),
            "${1}[REDACTED]${3}",
        ),
        // 6. Quoted secret fields (JSON/YAML/JS)
        (
            Regex::new(
                r#"(?i)(["']?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|probe[_-]?token|auth[_-]?token|client[_-]?secret|jwt[_-]?secret|csrf[_-]?secret|code[_-]?verifier|passphrase|token|secret|password|passwd|cookie|authorization)["']?\s*[:=]\s*["'])([^"']+)(["'])"#,
            )
            .expect("valid quoted secret redaction regex"),
            "${1}[REDACTED]${3}",
        ),
        // 7. Unquoted & query-string secret parameters
        (
            Regex::new(
                r#"(?i)(\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|probe[_-]?token|auth[_-]?token|client[_-]?secret|jwt[_-]?secret|csrf[_-]?secret|code[_-]?verifier|passphrase|token|secret|password|passwd|auth|cookie)\s*[:=]\s*)([^\s,&;'"`\}]+)"#,
            )
            .expect("valid unquoted secret redaction regex"),
            "${1}[REDACTED]",
        ),
        // 8. Well-known API key / token prefixes
        (
            Regex::new(
                r"\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_\-]{20,}|cf_[A-Za-z0-9_\-]{12,}|(?:sk|ops|tskey|cardo)[_-][A-Za-z0-9_\-]{12,})\b",
            )
            .expect("valid token prefix redaction regex"),
            "[REDACTED_TOKEN]",
        ),
        // 9. Email addresses
        (
            Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
                .expect("valid email redaction regex"),
            "[REDACTED_EMAIL]",
        ),
        // 10. International E.164-style phone numbers with separators (+CC XXX XXXX XXXX)
        (
            Regex::new(r"\+\d{1,3}[\s.-]\d{2,4}[\s.-]\d{3,4}[\s.-]\d{3,4}\b")
                .expect("valid international phone redaction regex"),
            "[REDACTED_PHONE]",
        ),
        // 11. 11-digit mobile numbers delimited from hashes/timestamps
        (
            Regex::new(r"(^|[^A-Za-z0-9_.-])(1[3-9]\d{9})($|[^A-Za-z0-9_.-])")
                .expect("valid mobile phone redaction regex"),
            "${1}[REDACTED_PHONE]${3}",
        ),
    ]
});

/// Compiles user-configured extra redaction regex patterns.
pub fn compile_extra_patterns(raw: &[String]) -> Result<Vec<Regex>> {
    raw.iter()
        .enumerate()
        .map(|(idx, pat)| {
            Regex::new(pat).with_context(|| format!("invalid extra redaction regex at index {idx}"))
        })
        .collect()
}

/// Scrubs credentials, JWTs, API keys, PEM blocks, sensitive headers, emails,
/// and phone numbers from arbitrary text.
pub fn redact_text(input: &str) -> String {
    let mut out = input.to_string();
    for (re, repl) in PATTERNS.iter() {
        out = re.replace_all(&out, *repl).into_owned();
    }
    out
}

/// Scrubs text using built-in rules plus caller-supplied compiled extra patterns.
pub fn redact_text_with_extra(input: &str, extra_patterns: &[Regex]) -> String {
    let mut out = redact_text(input);
    for re in extra_patterns {
        out = re.replace_all(&out, "[REDACTED_CUSTOM]").into_owned();
    }
    out
}

fn is_sensitive_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase().replace('-', "_");
    SENSITIVE_JSON_KEYS.contains(&normalized.as_str())
}

/// Recursively redacts sensitive keys and string payloads inside a JSON value in place.
pub fn redact_json_value(value: &mut serde_json::Value) {
    redact_json_value_with_extra(value, &[]);
}

/// Recursively redacts a JSON value using built-in rules and extra regex patterns.
pub fn redact_json_value_with_extra(value: &mut serde_json::Value, extra_patterns: &[Regex]) {
    match value {
        serde_json::Value::String(s) => {
            *s = redact_text_with_extra(s, extra_patterns);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value_with_extra(item, extra_patterns);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    match v {
                        serde_json::Value::String(s) => {
                            // Keep safe declarative references like `env:FOO` or `file:/...` visible.
                            let trimmed = s.trim();
                            if !(trimmed.starts_with("env:") || trimmed.starts_with("file:")) {
                                *s = "[REDACTED]".to_string();
                            }
                        }
                        serde_json::Value::Null => {}
                        other => {
                            *other = serde_json::Value::String("[REDACTED]".to_string());
                        }
                    }
                } else {
                    redact_json_value_with_extra(v, extra_patterns);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_unix_timestamps_while_redacting_phones_and_emails() {
        let email = ["alice", "example.com"].join("@");
        let mobile = ["138", "1234", "5678"].concat();
        let intl = ["+1", "415", "555", "0199"].join("-");
        let raw = format!("ts=1733221100 ms=1733221100123 email={email} tel={mobile} intl={intl}");
        let clean = redact_text(&raw);

        assert!(clean.contains("ts=1733221100"));
        assert!(clean.contains("ms=1733221100123"));
        assert!(!clean.contains(&email));
        assert!(!clean.contains(&mobile));
        assert!(!clean.contains("555-0199"));
        assert!(clean.contains("[REDACTED_EMAIL]"));
        assert!(clean.contains("[REDACTED_PHONE]"));
    }

    #[test]
    fn redacts_json_values_and_preserves_secret_refs() {
        let mut val = serde_json::json!({
            "api_key": "raw_value_should_hide",
            "token": "env:CARDO_ADMIN_TOKEN",
            "note": format!("contact {}", ["ops", "cardo.example"].join("@"))
        });
        redact_json_value(&mut val);
        assert_eq!(val["api_key"], "[REDACTED]");
        assert_eq!(val["token"], "env:CARDO_ADMIN_TOKEN");
        assert_eq!(val["note"], "contact [REDACTED_EMAIL]");
    }
}
