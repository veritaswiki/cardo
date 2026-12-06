//! Mandatory all-path secret and PII redaction engine for Cardo logs, errors,
//! config diffs, diagnostic exports, and command outputs.

use anyhow::{Context, Result};
use regex::{Regex, RegexSet};
use std::borrow::Cow;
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

struct CompiledRedactor {
    set: RegexSet,
    patterns: Vec<(Regex, &'static str)>,
}

const MOBILE_PATTERN_IDX: usize = 10;

static REDACTOR: LazyLock<CompiledRedactor> = LazyLock::new(|| {
    let quoted_keys = build_sensitive_key_alternation(&[]);
    let unquoted_keys = build_sensitive_key_alternation(&["auth"]);

    let specs: Vec<(String, &'static str)> = vec![
        // 0. Private key PEM blocks (PKCS#8 `BEGIN PRIVATE KEY` and algorithm-tagged variants)
        (
            r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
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

const TRIGGER_TABLE: [u8; 256] = {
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
const KEY_PREV_OK: [u8; 256] = {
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

#[inline(always)]
fn is_sensitive_key_suffix3(suf: [u8; 3]) -> bool {
    matches!(
        &suf,
        b"key" | b"ken" | b"ret" | b"ord" | b"swd" | b"ase" | b"ion" | b"kie" | b"ier" | b"uth"
    )
}

#[inline(always)]
fn has_11_digit_mobile_at(bytes: &[u8], i: usize) -> bool {
    let len = bytes.len();
    if i + 11 > len {
        return false;
    }
    let next = bytes[i + 1];
    if next >= 0x80 {
        return true;
    }
    if !(b'3'..=b'9').contains(&next) {
        return false;
    }
    // Fast rejection: the 11th byte of an ASCII 11-digit number (or any byte
    // within a multi-byte UTF-8 digit sequence) must be an ASCII digit or >=0x80.
    let tail = bytes[i + 10];
    if !tail.is_ascii_digit() && tail < 0x80 {
        return false;
    }
    let mut j = i + 2;
    let end = i + 11;
    while j < end {
        let bj = bytes[j];
        if bj >= 0x80 {
            return true;
        }
        if !bj.is_ascii_digit() {
            return false;
        }
        j += 1;
    }
    true
}

fn has_11_digit_mobile_trigger(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'1' && has_11_digit_mobile_at(bytes, i) {
            return true;
        }
        i += 1;
    }
    false
}

#[cold]
#[inline(never)]
fn check_key_suffix_slow(bytes: &[u8], i: usize) -> bool {
    let mut end = i;
    while end > 0 {
        let b = bytes[end - 1];
        if b.is_ascii_whitespace() || b == 0x0b {
            end -= 1;
        } else if b >= 0x80 {
            return true;
        } else {
            break;
        }
    }
    if end > 0 && matches!(bytes[end - 1], b'"' | b'\'') {
        end -= 1;
    }
    if end >= 3 {
        let a = bytes[end - 3];
        let b = bytes[end - 2];
        let c = bytes[end - 1];
        if (a | b | c) >= 0x80 {
            return true;
        }
        return is_sensitive_key_suffix3([a | 0x20, b | 0x20, c | 0x20]);
    }
    false
}

#[cold]
#[inline(never)]
fn check_hyphen_prefix_slow(bytes: &[u8], i: usize) -> bool {
    match [bytes[i - 2], bytes[i - 1]] {
        [b's', b'k'] => true,
        [b'p', b's'] => i >= 3 && bytes[i - 3] == b'o',
        [b'e', b'y'] => i >= 5 && bytes.get(i - 5..i) == Some(b"tskey".as_slice()),
        [b'd', b'o'] => i >= 5 && bytes.get(i - 5..i) == Some(b"cardo".as_slice()),
        [b'x', _] => i >= 4 && bytes[i - 4] == b'x' && bytes[i - 3] == b'o',
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn check_underscore_prefix_slow(bytes: &[u8], i: usize) -> bool {
    match [bytes[i - 2], bytes[i - 1]] {
        [b'c', b'f'] | [b's', b'k'] => true,
        [b'h', b'p'] | [b'h', b'o'] => i >= 3 && bytes[i - 3] == b'g',
        [b'p', b's'] => i >= 3 && bytes[i - 3] == b'o',
        [b'e', b'y'] => i >= 5 && bytes.get(i - 5..i) == Some(b"tskey".as_slice()),
        [b'd', b'o'] => i >= 5 && bytes.get(i - 5..i) == Some(b"cardo".as_slice()),
        [b'a', b't'] => i >= 10 && bytes.get(i - 10..i) == Some(b"github_pat".as_slice()),
        _ => false,
    }
}

/// Ultra-fast single-pass ASCII byte prefilter proving whether `input` can
/// possibly match ANY built-in redaction pattern (zero false negatives;
/// conservatively returns `true` when non-ASCII bytes could interact with
/// Unicode `\s`, `\d`, or case folding).
#[inline(always)]
fn might_contain_secret(input: &str) -> bool {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        let tag = TRIGGER_TABLE[bytes[i] as usize];
        if tag != 0 {
            match tag {
                // 1: `@` -> email or URL userinfo
                1 => return true,
                // 2: `+` -> international phone `+\d...`
                2 => {
                    if i + 1 < len && (bytes[i + 1].is_ascii_digit() || bytes[i + 1] >= 0x80) {
                        return true;
                    }
                }
                // 3: `:` or `=` -> headers, quoted/unquoted sensitive keys
                3 => {
                    if i > 0
                        && KEY_PREV_OK[bytes[i - 1] as usize] != 0
                        && check_key_suffix_slow(bytes, i)
                    {
                        return true;
                    }
                }
                // 4: `-` -> PEM `-----` or hyphenated token prefix (`sk-`, `ops-`, `tskey-`, `cardo-`, `xox?-`)
                4 => {
                    if i + 1 < len && bytes[i + 1] == b'-' {
                        return true;
                    }
                    if i >= 2
                        && i + 10 < len
                        && matches!(bytes[i - 2], b's' | b'p' | b'e' | b'd' | b'x')
                        && check_hyphen_prefix_slow(bytes, i)
                    {
                        return true;
                    }
                }
                // 5: `_` -> underscore token prefix (`ghp_`, `gho_`, `github_pat_`, `cf_`, `sk_`, `ops_`, `tskey_`, `cardo_`)
                5 => {
                    if i >= 2
                        && i + 12 < len
                        && matches!(bytes[i - 1], b'f' | b'k' | b'p' | b'o' | b's' | b'y' | b't')
                        && matches!(bytes[i - 2], b'c' | b's' | b'h' | b'p' | b'e' | b'd' | b'a')
                        && check_underscore_prefix_slow(bytes, i)
                    {
                        return true;
                    }
                }
                // 6: `J` -> JWT `eyJ...`
                6 => {
                    if i >= 2 && i + 23 < len && bytes[i - 2] == b'e' && bytes[i - 1] == b'y' {
                        return true;
                    }
                }
                // 7: `b`/`B` -> `Bearer ` / `Basic ` (case-insensitive)
                7 => {
                    if i + 6 <= len {
                        let b1 = bytes[i + 1];
                        let b1_low = b1 | 0x20;
                        if b1_low == b'e' || b1_low == b'a' || b1 >= 0x80 {
                            let b2 = bytes[i + 2];
                            if (b1 | b2) >= 0x80 {
                                return true;
                            }
                            if (i + 7 <= len
                                && bytes
                                    .get(i..i + 6)
                                    .is_some_and(|s| s.eq_ignore_ascii_case(b"bearer")))
                                || bytes
                                    .get(i..i + 5)
                                    .is_some_and(|s| s.eq_ignore_ascii_case(b"basic"))
                            {
                                return true;
                            }
                        }
                    }
                }
                // 8: `z` -> Google API key `AIza...`
                8 => {
                    if i >= 2
                        && i + 22 <= len
                        && bytes[i - 2] == b'A'
                        && bytes[i - 1] == b'I'
                        && bytes[i + 1] == b'a'
                    {
                        return true;
                    }
                }
                // 9: `1` -> 11-digit mobile `1[3-9]\d{9}`
                9 if has_11_digit_mobile_at(bytes, i) => return true,
                _ => {}
            }
        }
        i += 1;
    }

    false
}

/// Compiles user-configured extra redaction regex patterns.
pub fn compile_extra_patterns(raw: &[String]) -> Result<Vec<Regex>> {
    raw.iter()
        .enumerate()
        .map(|(idx, pat)| {
            Regex::new(pat).with_context(|| format!("invalid extra redaction regex at index {idx}"))
        })
        .collect()
}

/// Zero-allocation fast-path redaction returning `Cow::Borrowed(input)` when no
/// secret pattern matches, and `Cow::Owned` only when redaction actually occurs.
pub fn redact_text_cow(input: &str) -> Cow<'_, str> {
    if input.is_empty() || !might_contain_secret(input) {
        return Cow::Borrowed(input);
    }

    let redactor = &*REDACTOR;
    let matches = redactor.set.matches(input);
    if !matches.matched_any() {
        return Cow::Borrowed(input);
    }

    let mut out = Cow::Borrowed(input);
    for idx in matches.iter() {
        let (re, repl) = &redactor.patterns[idx];
        if let Cow::Owned(next) = re.replace_all(out.as_ref(), *repl) {
            out = Cow::Owned(next);
        }
    }

    // Preserve 100% sequential equivalence when an earlier replacement introduces
    // a delimiter (`]`) immediately adjacent to an 11-digit mobile number.
    if !matches.matched(MOBILE_PATTERN_IDX)
        && matches!(out, Cow::Owned(_))
        && has_11_digit_mobile_trigger(out.as_bytes())
    {
        let (re, repl) = &redactor.patterns[MOBILE_PATTERN_IDX];
        if let Cow::Owned(next) = re.replace_all(out.as_ref(), *repl) {
            out = Cow::Owned(next);
        }
    }

    out
}

/// Scrubs credentials, JWTs, API keys, PEM blocks, sensitive headers, emails,
/// and phone numbers from arbitrary text.
pub fn redact_text(input: &str) -> String {
    redact_text_cow(input).into_owned()
}

/// Scrubs text using built-in rules plus caller-supplied compiled extra patterns.
pub fn redact_text_with_extra(input: &str, extra_patterns: &[Regex]) -> String {
    let mut out = redact_text_cow(input);
    for re in extra_patterns {
        if let Cow::Owned(next) = re.replace_all(out.as_ref(), "[REDACTED_CUSTOM]") {
            out = Cow::Owned(next);
        }
    }
    out.into_owned()
}

fn is_sensitive_key(key: &str) -> bool {
    let trimmed = key.trim().as_bytes();
    SENSITIVE_JSON_KEYS.iter().any(|&candidate| {
        let cand = candidate.as_bytes();
        trimmed.len() == cand.len()
            && trimmed.iter().zip(cand.iter()).all(|(&a, &b)| {
                let norm = if a == b'-' {
                    b'_'
                } else {
                    a.to_ascii_lowercase()
                };
                norm == b
            })
    })
}

/// Recursively redacts sensitive keys and string payloads inside a JSON value in place.
pub fn redact_json_value(value: &mut serde_json::Value) {
    redact_json_value_with_extra(value, &[]);
}

/// Recursively redacts a JSON value using built-in rules and extra regex patterns.
pub fn redact_json_value_with_extra(value: &mut serde_json::Value, extra_patterns: &[Regex]) {
    match value {
        serde_json::Value::String(s) => {
            let mut out = redact_text_cow(s);
            for re in extra_patterns {
                if let Cow::Owned(next) = re.replace_all(out.as_ref(), "[REDACTED_CUSTOM]") {
                    out = Cow::Owned(next);
                }
            }
            if let Cow::Owned(next) = out {
                *s = next;
            }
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

    #[test]
    fn every_sensitive_json_key_is_redacted_in_json_and_unquoted_and_quoted_text() {
        let secret = "supersecretvalue123";
        for key in SENSITIVE_JSON_KEYS {
            // 1. JSON value redaction
            let mut val = serde_json::json!({ (*key): secret });
            redact_json_value(&mut val);
            assert_eq!(
                val[*key], "[REDACTED]",
                "redact_json_value missed SENSITIVE_JSON_KEYS entry '{key}'"
            );

            // 2. Unquoted key=value text redaction
            let unquoted = format!("ctx {key}={secret} ok=1");
            let clean_unquoted = redact_text(&unquoted);
            assert!(
                !clean_unquoted.contains(secret),
                "redact_text leaked unquoted '{key}={secret}' -> '{clean_unquoted}'"
            );
            assert!(
                clean_unquoted.contains("[REDACTED]") && clean_unquoted.contains("ok=1"),
                "unexpected redaction output for '{key}': '{clean_unquoted}'"
            );

            // 3. Hyphenated unquoted variant (e.g. hmac-secret=...)
            let hyphen_key = key.replace('_', "-");
            let hyphen_text = format!("ctx {hyphen_key}={secret}&ok=1");
            let clean_hyphen = redact_text(&hyphen_text);
            assert!(
                !clean_hyphen.contains(secret),
                "redact_text leaked hyphenated '{hyphen_key}={secret}' -> '{clean_hyphen}'"
            );

            // 4. Quoted JSON/YAML text redaction
            let quoted = format!(r#"{{"{key}": "{secret}"}}"#);
            let clean_quoted = redact_text(&quoted);
            assert!(
                !clean_quoted.contains(secret),
                "redact_text leaked quoted '{key}' -> '{clean_quoted}'"
            );
        }
    }

    fn sequential_reference_redact(input: &str) -> String {
        let mut out = input.to_string();
        for (re, repl) in &REDACTOR.patterns {
            out = re.replace_all(&out, *repl).into_owned();
        }
        out
    }

    #[test]
    fn fast_prefilter_and_regexset_match_full_sequential_pass_bit_for_bit() {
        // 1. Invariant: EVERY sensitive key & header suffix MUST be covered by is_sensitive_key_suffix3
        for key in SENSITIVE_JSON_KEYS.iter().copied().chain([
            "auth",
            "x-api-key",
            "proxy-authorization",
            "set-cookie",
        ]) {
            let b = key.as_bytes();
            assert!(b.len() >= 3, "key '{key}' shorter than 3 bytes");
            let suf = [
                b[b.len() - 3].to_ascii_lowercase(),
                b[b.len() - 2].to_ascii_lowercase(),
                b[b.len() - 1].to_ascii_lowercase(),
            ];
            assert!(
                is_sensitive_key_suffix3(suf),
                "prefilter suffix table missing suffix for key '{key}'"
            );
        }

        // 2. Verify clean benchmark lines short-circuit on the fast ASCII prefilter
        let clean_samples = [
            "",
            "POST /mcp/nmem-readonly tool=memory_search -> 200 ttft_ms=3 total_ms=9 bytes=1420 req=a1b2c3d4e5f6",
            "POST /mcp/nmem-readonly tool=memory_get -> 200 ttft_ms=2 total_ms=6 bytes=812 req=0f9e8d7c6b5a",
            "POST /v1/chat/completions alias=cardo/fast-lite -> upstream-fast-v1 (200) ttft_ms=14 total_ms=48 bytes=3120",
            "GET /api/network node=hub-main reachable=true active_streams=0 dropped_events=0 status=200",
            "ts=1733221100 ms=1733221100123 hash=1381234567890abcd",
            "INFO 中文状态正常 node=edge-01 latency=4ms",
        ];
        for s in clean_samples {
            assert_eq!(
                redact_text(s),
                sequential_reference_redact(s),
                "clean mismatch on: {s}"
            );
            assert!(
                matches!(redact_text_cow(s), Cow::Borrowed(_)),
                "clean line should borrow without allocating: {s}"
            );
        }

        // 3. Comprehensive equivalence corpus covering ALL 11 secret classes & tricky edge cases
        let jwt = [
            "eyJhbGciOiJSUzI1NiJ9",
            "eyJzdWIiOiJ1c2VyXzEyMyJ9",
            "signaturePartXYZ12345",
        ]
        .join(".");
        let pem = [
            "-----BEGIN ",
            "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnFakeTestPayload012345\n-----END ",
            "RSA PRIVATE KEY-----",
        ]
        .concat();
        let mobile = ["139", "8765", "4321"].concat();
        let intl = ["+44", "20", "7946", "0958"].join(" ");
        let email = ["ops.team+alerts", "cardo.example"].join("@");
        let sk_dash = ["sk", "-", "syntheticKeyValue012345"].concat();
        let sk_under = ["sk", "_", "syntheticKeyValue012345"].concat();
        let ghp = ["ghp", "_", "1234567890abcdefghij1234"].concat();
        let gho = ["gho", "_", "1234567890abcdefghij5678"].concat();
        let ghpat = ["github_pat", "_", "1234567890abcdefghij5678"].concat();
        let xox = ["xoxp", "-", "1234567890-abcdefghij"].concat();
        let aiza = ["AIza", "SyB1234567890abcdefghijklmno"].concat();
        let cf = ["cf", "_", "abcdef1234567890"].concat();
        let ops_tok = ["ops", "-", "abcdef1234567890"].concat();
        let tskey = ["tskey", "-", "auth-k1234567890abcdef"].concat();
        let cardo_tok = ["cardo", "_", "abcdef1234567890"].concat();
        let cardo_pat = ["cardo_pat_", "AbCdEf0123456789-_XYZ9876543210-"].concat();
        let cardo_sid = ["cardo_sid_", "ZyXwVu9876543210_-abcDEF0123456_"].concat();

        let mut cases: Vec<String> = vec![
            pem.clone(),
            format!("{pem}{mobile}"),
            jwt.clone(),
            "Authorization: Bearer synthetic_bearer_tok_001".to_string(),
            "authorization: bearer synthetic_lower_tok_002".to_string(),
            "BASIC dXNlcjpwYXNzMTIz".to_string(),
            "Proxy-Authorization: Basic dXNlcjpwYXNz".to_string(),
            "Cookie: sid=abc123; theme=dark".to_string(),
            "Set-Cookie: session=xyz987; HttpOnly".to_string(),
            "X-Api-Key: header_secret_value_001".to_string(),
            "Authorization: \"unclosed_quote".to_string(),
            "https://svc_user:my_super_pass@cardo.example:8443/path".to_string(),
            "GET /cb?auth=inline_auth_val&token=inline_tok_val&ok=1".to_string(),
            r#"{"API-KEY" : "upper_quoted_secret", "client_secret": "cs_val"}"#.to_string(),
            "'passphrase' = 'my-pass-phrase'".to_string(),
            format!(
                "tokens: {sk_dash} {sk_under} {ghp} {gho} {ghpat} {xox} {aiza} {cf} {ops_tok} {tskey} {cardo_tok} {cardo_pat} {cardo_sid}"
            ),
            format!("contact {email} or call {intl} / ({mobile})"),
            format!("mixed: Bearer tok_012345 jwt={jwt} email={email} key={sk_dash} tel={mobile}"),
            "not-a-secret: cardo/fast-lite sk-short xox-short eyJshort".to_string(),
            "unicode whitespace before colon: token\u{00A0}=\u{00A0}secret123".to_string(),
            "token\x0b=supersecret123".to_string(),
            "Authorization\x0b: raw_cred".to_string(),
        ];
        for key in SENSITIVE_JSON_KEYS {
            let hyphen = key.replace('_', "-");
            let upper = key.to_ascii_uppercase();
            cases.push(format!("{key}=val123456 ok"));
            cases.push(format!("{hyphen}: val123456 ok"));
            cases.push(format!(r#""{upper}" : "val123456""#));
        }

        for case in &cases {
            let fast = redact_text(case);
            let reference = sequential_reference_redact(case);
            assert_eq!(
                fast, reference,
                "bit-for-bit redaction divergence for input: {case}"
            );
        }
    }

    #[test]
    fn redacts_cardo_pat_and_cardo_sid_tokens_completely_without_leakage() {
        let pat = crate::crypto::generate_prefixed_token("cardo_pat");
        let sid = crate::crypto::generate_prefixed_token("cardo_sid");
        let pat_edge = ["cardo_pat_", "0123456789abcde-"].concat();
        let sid_edge = ["cardo_sid_", "fedcba987654321_"].concat();

        let raw =
            format!("auth pat={pat} sid={sid} edge1={pat_edge} edge2={sid_edge} trailing_ok=1");
        let clean = redact_text(&raw);
        for secret in [&pat, &sid, &pat_edge, &sid_edge] {
            let suffix = secret.split_once('_').map(|(_, r)| r).unwrap_or(secret);
            assert!(
                !clean.contains(secret.as_str()),
                "leaked full token in: {clean}"
            );
            assert!(!clean.contains(suffix), "leaked token suffix in: {clean}");
        }
        assert!(clean.contains("pat=[REDACTED_TOKEN]"));
        assert!(clean.contains("sid=[REDACTED_TOKEN]"));
        assert!(clean.contains("edge1=[REDACTED_TOKEN]"));
        assert!(clean.contains("edge2=[REDACTED_TOKEN]"));
        assert!(clean.contains("trailing_ok=1"));

        let mut json = serde_json::json!({
            "note": format!("minted {pat} for session {sid}"),
            "safe": "workspace-personal"
        });
        redact_json_value(&mut json);
        assert_eq!(
            json["note"],
            "minted [REDACTED_TOKEN] for session [REDACTED_TOKEN]"
        );
        assert_eq!(json["safe"], "workspace-personal");
    }

    #[test]
    fn scrub_text_deterministic_utf8_and_secret_fuzz_invariants() {
        let mut state: u64 = 0x5EED_CAFE_1234_5678;
        let mut next_u64 = || -> u64 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        let utf8_fragments = [
            "中文日志",
            "边界🚀测试",
            "αβγδε",
            "line\nbreak",
            "   ",
            "=",
            ":",
            "/",
            "?",
            "&",
            "\"",
            "'",
        ];

        for round in 0..128u64 {
            let suffix = format!("{:016x}{:08x}", next_u64(), round);
            let secrets = [
                format!("{}{}", ["sk", "-"].concat(), suffix),
                format!("{}{}", ["tskey", "-auth-"].concat(), suffix),
                format!("{}{}", ["cardo", "_pat_"].concat(), suffix),
                format!("{}{}", ["ghp", "_"].concat(), suffix),
                format!("{}{}", ["AIza", "Sy"].concat(), suffix),
            ];
            let secret = &secrets[(next_u64() as usize) % secrets.len()];
            let pre = utf8_fragments[(next_u64() as usize) % utf8_fragments.len()];
            let mid = utf8_fragments[(next_u64() as usize) % utf8_fragments.len()];
            let post = utf8_fragments[(next_u64() as usize) % utf8_fragments.len()];

            let sample = match round % 3 {
                0 => format!("{pre} token={secret} {mid} Authorization: Bearer {secret} {post}"),
                1 => format!("{pre} https://user:{secret}@api.example.com/v1?k={secret} {post}"),
                _ => format!("{pre} {mid} {secret} {post}"),
            };

            let once = redact_text(&sample);
            assert!(
                !once.contains(&suffix),
                "round {round}: secret suffix leaked in scrubbed output: {once}"
            );
            assert_eq!(
                redact_text(&once),
                once,
                "round {round}: scrub_text must be idempotent"
            );
        }
    }
}
