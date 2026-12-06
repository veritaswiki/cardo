//! Tool-name policy evaluation, UTF-8-safe truncation, and JSON response budget enforcement.

use super::WRITE_MUTATE_VERBS;
use cardo_core::config::McpProfileConfig;
use serde_json::{Value, json};
use std::io;

struct CountingWriter(usize);

impl io::Write for CountingWriter {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Fast guaranteed upper bound on `serde_json::to_vec(val).len()`.
/// Returns `None` immediately once the upper bound exceeds `limit` so the caller
/// can fall back to exact zero-alloc `CountingWriter` measurement.
pub(super) fn json_serialized_upper_bound(val: &Value, limit: usize) -> Option<usize> {
    fn walk(val: &Value, limit: usize, acc: &mut usize) -> bool {
        let add = match val {
            Value::Null => 4,
            Value::Bool(_) => 5,
            Value::Number(_) => 32,
            Value::String(s) => s.len().saturating_mul(6).saturating_add(2),
            Value::Array(items) => {
                *acc = acc.saturating_add(items.len().saturating_add(2));
                if *acc > limit {
                    return false;
                }
                for item in items {
                    if !walk(item, limit, acc) {
                        return false;
                    }
                }
                return true;
            }
            Value::Object(map) => {
                *acc = acc.saturating_add(map.len().saturating_mul(2).saturating_add(2));
                if *acc > limit {
                    return false;
                }
                for (k, v) in map {
                    *acc = acc.saturating_add(k.len().saturating_mul(6).saturating_add(2));
                    if *acc > limit || !walk(v, limit, acc) {
                        return false;
                    }
                }
                return true;
            }
        };
        *acc = acc.saturating_add(add);
        *acc <= limit
    }

    let mut total = 0usize;
    if walk(val, limit, &mut total) {
        Some(total)
    } else {
        None
    }
}

pub(super) fn json_serialized_len(val: &Value) -> usize {
    let mut counter = CountingWriter(0);
    if serde_json::to_writer(&mut counter, val).is_ok() {
        counter.0
    } else {
        0
    }
}

pub(super) fn glob_matches(pattern: &str, candidate: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    if pat == "*" {
        return true;
    }
    if let Some(inner) = pat.strip_prefix('*').and_then(|s| s.strip_suffix('*'))
        && !inner.is_empty()
    {
        return candidate.contains(inner);
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        return candidate.starts_with(prefix);
    }
    if let Some(suffix) = pat.strip_prefix('*') {
        return candidate.ends_with(suffix);
    }
    candidate == pat
}

/// Splits a tool identifier (`memory_delete`, `deleteMemory`, `ov.write-file`)
/// into lowercase word tokens so exact verb checks avoid false positives like
/// `dataset_read` or `offset_get`.
pub(super) fn split_identifier_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;
    let mut prev_upper = false;
    let mut chars = name.chars().peekable();

    while let Some(ch) = chars.next() {
        if matches!(ch, '_' | '-' | '.' | '/' | ':' | ' ') {
            if !current.is_empty() {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
            prev_lower = false;
            prev_upper = false;
            continue;
        }
        let next_is_lower = chars.peek().is_some_and(|n| n.is_ascii_lowercase());
        if ch.is_ascii_uppercase()
            && !current.is_empty()
            && (prev_lower || (prev_upper && next_is_lower))
        {
            tokens.push(current.to_ascii_lowercase());
            current.clear();
        }
        current.push(ch);
        prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        prev_upper = ch.is_ascii_uppercase();
    }
    if !current.is_empty() {
        tokens.push(current.to_ascii_lowercase());
    }
    tokens
}

fn looks_like_write_tool(profile: &McpProfileConfig, tool_name: &str) -> bool {
    let lower = tool_name.trim().to_ascii_lowercase();
    if profile
        .write_tool_prefixes
        .iter()
        .any(|prefix| !prefix.is_empty() && lower.starts_with(&prefix.to_ascii_lowercase()))
    {
        return true;
    }
    let tokens = split_identifier_tokens(tool_name);
    tokens
        .iter()
        .any(|tok| WRITE_MUTATE_VERBS.contains(&tok.as_str()))
}

/// Evaluates whether `tool_name` is permitted under `profile`.
///
/// Precedence:
/// 1. `deny_tools` always blocks.
/// 2. If `allow_tools` is non-empty, the tool MUST match `allow_tools` (and an
///    explicit whitelist entry overrides the heuristic `read_only` verb check).
/// 3. If `read_only == true` (with empty `allow_tools`), write/delete/mutate
///    tools are blocked.
pub fn evaluate_tool_policy(
    profile: &McpProfileConfig,
    tool_name: &str,
) -> std::result::Result<(), String> {
    let trimmed = tool_name.trim();
    if trimmed.is_empty() {
        return Err("missing MCP tool name".to_string());
    }
    if profile
        .deny_tools
        .iter()
        .filter(|pat| !pat.trim().is_empty())
        .any(|pat| glob_matches(pat, trimmed))
    {
        return Err(format!(
            "tool '{trimmed}' is explicitly denied by deny_tools"
        ));
    }
    if profile.allow_tools.iter().any(|pat| !pat.trim().is_empty()) {
        if profile
            .allow_tools
            .iter()
            .filter(|pat| !pat.trim().is_empty())
            .any(|pat| glob_matches(pat, trimmed))
        {
            return Ok(());
        }
        return Err(format!(
            "tool '{trimmed}' is not in profile '{}' allow_tools whitelist",
            profile.id
        ));
    }
    if profile.read_only && looks_like_write_tool(profile, trimmed) {
        return Err(format!(
            "write/mutate tool '{trimmed}' blocked by read_only profile '{}'",
            profile.id
        ));
    }
    Ok(())
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

pub(super) fn truncate_utf8_with_marker(raw: &str, max_bytes: usize) -> (String, bool) {
    if raw.len() <= max_bytes {
        return (raw.to_string(), false);
    }
    let orig_len = raw.len();
    // Reserve space for the structured marker; iterate once so `kept` matches exact prefix bytes.
    let approx_marker = format!("\n[cardo: truncated from {orig_len} to {max_bytes} bytes]");
    if max_bytes <= approx_marker.len() {
        let cut = floor_char_boundary(raw, max_bytes);
        return (raw.get(..cut).unwrap_or_default().to_string(), true);
    }
    let budget = max_bytes.saturating_sub(approx_marker.len());
    let cut = floor_char_boundary(raw, budget);
    let marker = format!("\n[cardo: truncated from {orig_len} to {cut} bytes]");
    let mut out = String::with_capacity(cut + marker.len());
    out.push_str(raw.get(..cut).unwrap_or_default());
    out.push_str(&marker);
    // Final safety clamp if marker length varied by 1 byte
    if out.len() > max_bytes {
        let adjusted_budget = max_bytes.saturating_sub(marker.len());
        let cut2 = floor_char_boundary(raw, adjusted_budget);
        let marker2 = format!("\n[cardo: truncated from {orig_len} to {cut2} bytes]");
        let mut out2 = String::with_capacity(cut2 + marker2.len());
        out2.push_str(raw.get(..cut2).unwrap_or_default());
        out2.push_str(&marker2);
        return (out2, true);
    }
    (out, true)
}

fn collect_long_strings_len(val: &Value) -> usize {
    match val {
        Value::String(s) => s.len(),
        Value::Array(items) => items.iter().map(collect_long_strings_len).sum(),
        Value::Object(map) => map.values().map(collect_long_strings_len).sum(),
        _ => 0,
    }
}

fn truncate_strings_in_value(val: &mut Value, max_per_string: usize) -> bool {
    match val {
        Value::String(s) => {
            if s.len() > max_per_string {
                let (next, changed) = truncate_utf8_with_marker(s, max_per_string);
                if changed {
                    *s = next;
                    return true;
                }
            }
            false
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items.iter_mut() {
                if truncate_strings_in_value(item, max_per_string) {
                    changed = true;
                }
            }
            changed
        }
        Value::Object(map) => {
            let mut changed = false;
            for (k, v) in map.iter_mut() {
                // Keep JSON-RPC envelope fields and tool names intact
                if matches!(k.as_str(), "jsonrpc" | "id" | "type" | "name") {
                    continue;
                }
                if truncate_strings_in_value(v, max_per_string) {
                    changed = true;
                }
            }
            changed
        }
        _ => false,
    }
}

pub(super) fn enforce_json_response_budget(body: &mut Value, limit: usize) -> bool {
    if json_serialized_upper_bound(body, limit).is_some() {
        return false;
    }
    let orig_bytes = json_serialized_len(body);
    if orig_bytes <= limit {
        return false;
    }

    // Attempt targeted truncation of MCP content text blocks / result strings first.
    let mut target_str_cap = limit.saturating_sub(128).max(64);
    for _ in 0..6 {
        if let Some(result) = body.get_mut("result") {
            let total_str_bytes = collect_long_strings_len(result);
            if total_str_bytes > 0 {
                truncate_strings_in_value(result, target_str_cap);
            }
        }
        if json_serialized_upper_bound(body, limit).is_some() || json_serialized_len(body) <= limit
        {
            return true;
        }
        if target_str_cap <= 64 {
            break;
        }
        target_str_cap /= 2;
    }

    // Fallback: replace `result` with a bounded structured text summary when a huge
    // non-string array/object exceeds `limit`.
    let id = body.get("id").cloned().unwrap_or(Value::Null);
    let summary_text = format!("[cardo: truncated from {orig_bytes} to {limit} bytes]");
    *body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": summary_text }],
            "truncated": true,
            "original_bytes": orig_bytes,
            "max_response_bytes": limit,
        }
    });
    true
}
