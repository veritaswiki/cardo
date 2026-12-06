use regex::{Regex, RegexSet};
use std::sync::LazyLock;

pub const SENSITIVE_JSON_KEYS: &[&str] = &[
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

fn build_sensitive_key_alternation(extra: &[&str]) -> String {
    let mut keys: Vec<&str> = SENSITIVE_JSON_KEYS
        .iter()
        .copied()
        .chain(extra.iter().copied())
        .collect();
    keys.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    keys.dedup();
    keys.into_iter()
        .map(|k| k.replace('_', "[_-]?"))
        .collect::<Vec<_>>()
        .join("|")
}

pub(super) struct CompiledRedactor {
    pub(super) set: RegexSet,
    pub(super) patterns: Vec<(Regex, &'static str)>,
}

pub(super) const MOBILE_PATTERN_IDX: usize = 10;

pub(super) static REDACTOR: LazyLock<CompiledRedactor> = LazyLock::new(|| {
    let quoted_keys = build_sensitive_key_alternation(&[]);
    let unquoted_keys = build_sensitive_key_alternation(&["auth"]);

    let specs: Vec<(String, &'static str)> = vec![
        // 0. Private key PEM blocks (PKCS#8 and algorithm-tagged variants)
        (
            concat!("-----", "BEGIN", " (?:[A-Z0-9 ]+ )?", "PRIVATE ", "KEY-----", r"[\s\S]*?", "-----", "END", " (?:[A-Z0-9 ]+ )?", "PRIVATE ", "KEY-----")
                .to_string(),
            "[REDACTED_PRIVATE_KEY]",
        ),
        // 1. JWT tokens (header.payload.signature)
        (
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b".to_string(),
            "[REDACTED_JWT]",
        ),
        // 2. Bearer / Basic auth credentials
        (
            r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._\-~+/]+=*".to_string(),
            "${1} [REDACTED]",
        ),
        // 3. Sensitive HTTP header lines (Cookie, Set-Cookie, Authorization, X-Api-Key)
        (
            r"(?im)^((?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*)(.+)$"
                .to_string(),
            "${1}[REDACTED]",
        ),
        // 4. URL userinfo credentials
        (
            r"([A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)".to_string(),
            "${1}[REDACTED]${3}",
        ),
        // 5. Quoted secret fields (JSON/YAML/JS) — generated from SENSITIVE_JSON_KEYS SSOT
        (
            format!(r#"(?i)(["']?\b(?:{quoted_keys})["']?\s*[:=]\s*["'])([^"']+)(["'])"#),
            "${1}[REDACTED]${3}",
        ),
        // 6. Unquoted & query-string secret parameters — generated from SENSITIVE_JSON_KEYS SSOT
        (
            format!(r#"(?i)(\b(?:{unquoted_keys})\s*[:=]\s*)([^\s,&;'"`\}}]+)"#),
            "${1}[REDACTED]",
        ),
        // 7. Well-known API key / token prefixes
        (
            r"\b(?:cardo_pat_[A-Za-z0-9_-]{16,}|cardo_sid_[A-Za-z0-9_-]{16,}|(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_\-]{20,}|cf_[A-Za-z0-9_\-]{12,}|(?:sk|ops|tskey|cardo)[_-][A-Za-z0-9_\-]{12,})\b)"
                .to_string(),
            "[REDACTED_TOKEN]",
        ),
        // 8. Email addresses
        (
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b".to_string(),
            "[REDACTED_EMAIL]",
        ),
        // 9. International E.164-style phone numbers with separators (+CC XXX XXXX XXXX)
        (
            r"\+\d{1,3}[\s.-]\d{2,4}[\s.-]\d{3,4}[\s.-]\d{3,4}\b".to_string(),
            "[REDACTED_PHONE]",
        ),
        // 10. 11-digit mobile numbers delimited from hashes/timestamps
        (
            r"(^|[^A-Za-z0-9_.-])(1[3-9]\d{9})($|[^A-Za-z0-9_.-])".to_string(),
            "${1}[REDACTED_PHONE]${3}",
        ),
    ];

    let set = RegexSet::new(specs.iter().map(|(p, _)| p.as_str()))
        .expect("valid built-in redaction RegexSet"); // INVARIANT: static built-in patterns
    let patterns = specs
        .into_iter()
        .map(|(pat, repl)| {
            (
                Regex::new(&pat).expect("valid built-in redaction regex"), // INVARIANT: static built-in patterns
                repl,
            )
        })
        .collect();

    CompiledRedactor { set, patterns }
});

pub(super) const TRIGGER_TABLE: [u8; 256] = {
    let mut t = [0u8; 256];
    t[b'@' as usize] = 1;
    t[b'+' as usize] = 2;
    t[b':' as usize] = 3;
    t[b'=' as usize] = 3;
    t[b'-' as usize] = 4;
    t[b'_' as usize] = 5;
    t[b'J' as usize] = 6;
    t[b'b' as usize] = 7;
    t[b'B' as usize] = 7;
    t[b'z' as usize] = 8;
    t[b'1' as usize] = 9;
    t
};

/// Fast lookup table for bytes that may immediately precede `:` or `=` in any
/// sensitive key or header name (`key`, `ken`, `ret`, `ord`, `swd`, `ase`,
/// `ion`, `kie`, `ier`, `uth`, quotes, whitespace, or non-ASCII UTF-8).
pub(super) const KEY_PREV_OK: [u8; 256] = {
    let mut t = [0u8; 256];
    let chars = b"yYnNtTdDeErRhH\"' \t\r\n\x0b\x0c";
    let mut idx = 0;
    while idx < chars.len() {
        t[chars[idx] as usize] = 1;
        idx += 1;
    }
    let mut non_ascii = 0x80usize;
    while non_ascii < 256 {
        t[non_ascii] = 1;
        non_ascii += 1;
    }
    t
};
