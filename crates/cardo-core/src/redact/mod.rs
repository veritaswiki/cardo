//! Mandatory all-path secret and PII redaction engine for Cardo logs, errors,
//! config diffs, diagnostic exports, and command outputs.

use anyhow::{Context, Result};
use regex::Regex;
use std::borrow::Cow;

mod patterns;
mod prefilter;
#[cfg(test)]
mod tests;

pub use patterns::SENSITIVE_JSON_KEYS;
use patterns::{MOBILE_PATTERN_IDX, REDACTOR};
use prefilter::{has_11_digit_mobile_trigger, might_contain_secret};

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

pub fn scrub_text(input: &str) -> String {
    redact_text(input)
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
                            if !(trimmed.starts_with("env:") || trimmed.starts_with("file:"))
                                && s != "[REDACTED]"
                            {
                                s.clear();
                                s.push_str("[REDACTED]");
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
