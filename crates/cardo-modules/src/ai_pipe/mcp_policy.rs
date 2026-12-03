//! Virtual MCP profile matching, tool policy enforcement (`tools/call` + `tools/list`),
//! bad-header stripping, header injection, and UTF-8-safe bounded response truncation.

use super::{DEFAULT_MAX_RESPONSE_BYTES, DefaultAiPipe};
use cardo_core::config::{McpProfileConfig, normalize_route_path, path_matches_prefix};
use cardo_core::model::ErrorClass;
use cardo_core::module::{Capability, McpInspectDecision, McpResponseRewrite, SandboxGuard};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Token verbs indicating mutating/destructive MCP tool operations blocked when
/// `profile.read_only == true` (unless explicitly whitelisted in `allow_tools`).
const WRITE_MUTATE_VERBS: &[&str] = &[
    "add", "create", "update", "delete", "write", "edit", "remove", "set", "put", "patch", "apply",
    "sync", "forget", "revise", "resolve", "purge", "drop", "save", "store", "insert", "mutate",
    "clear", "reset", "destroy", "upsert", "post",
];

fn glob_matches(pattern: &str, candidate: &str) -> bool {
    let pat = pattern.trim();
    if pat == "*" {
        return true;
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
fn split_identifier_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;

    for ch in name.chars() {
        if matches!(ch, '_' | '-' | '.' | '/' | ':' | ' ') {
            if !current.is_empty() {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
            prev_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower && !current.is_empty() {
            tokens.push(current.to_ascii_lowercase());
            current.clear();
        }
        current.push(ch);
        prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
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
        .any(|pat| glob_matches(pat, trimmed))
    {
        return Err(format!(
            "tool '{trimmed}' is explicitly denied by deny_tools"
        ));
    }
    if !profile.allow_tools.is_empty() {
        if profile
            .allow_tools
            .iter()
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

fn truncate_utf8_with_marker(raw: &str, max_bytes: usize) -> (String, bool) {
    if raw.len() <= max_bytes {
        return (raw.to_string(), false);
    }
    let orig_len = raw.len();
    // Reserve space for the structured marker; iterate once so `kept` matches exact prefix bytes.
    let approx_marker = format!("\n[cardo: truncated from {orig_len} to {max_bytes} bytes]");
    if max_bytes <= approx_marker.len() {
        let cut = floor_char_boundary(raw, max_bytes);
        return (raw[..cut].to_string(), true);
    }
    let budget = max_bytes.saturating_sub(approx_marker.len());
    let cut = floor_char_boundary(raw, budget);
    let marker = format!("\n[cardo: truncated from {orig_len} to {cut} bytes]");
    let mut out = String::with_capacity(cut + marker.len());
    out.push_str(&raw[..cut]);
    out.push_str(&marker);
    // Final safety clamp if marker length varied by 1 byte
    if out.len() > max_bytes {
        let adjusted_budget = max_bytes.saturating_sub(marker.len());
        let cut2 = floor_char_boundary(raw, adjusted_budget);
        let marker2 = format!("\n[cardo: truncated from {orig_len} to {cut2} bytes]");
        let mut out2 = String::with_capacity(cut2 + marker2.len());
        out2.push_str(&raw[..cut2]);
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

fn enforce_json_response_budget(body: &mut Value, limit: usize) -> bool {
    let orig_bytes = serde_json::to_vec(body).map(|v| v.len()).unwrap_or(0);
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
        let current_bytes = serde_json::to_vec(body).map(|v| v.len()).unwrap_or(0);
        if current_bytes <= limit {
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

impl DefaultAiPipe {
    pub(super) fn match_profile_impl(&self, path: &str) -> Option<McpProfileConfig> {
        let norm = normalize_route_path(path);
        // Exact match first
        if let Some(exact) = self
            .config
            .mcp_profiles
            .iter()
            .find(|p| normalize_route_path(&p.path) == norm)
        {
            return Some(exact.clone());
        }
        // Longest segment-boundary prefix match
        self.config
            .mcp_profiles
            .iter()
            .filter(|p| path_matches_prefix(&norm, &p.path))
            .max_by_key(|p| normalize_route_path(&p.path).len())
            .cloned()
    }

    pub(super) fn inspect_mcp_request_impl(
        &self,
        profile_id: &str,
        headers: &BTreeMap<String, String>,
        body: Option<&Value>,
    ) -> McpInspectDecision {
        if let Err(v) = self.guard.check_capability(Capability::EnforceToolPolicy) {
            return McpInspectDecision::Block {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 403,
                jsonrpc_error: json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32003,
                        "message": format!("sandbox_violation: {v}"),
                        "data": { "err_class": ErrorClass::PolicyBlocked.as_str() }
                    }
                }),
                reason: v.to_string(),
            };
        }

        let Some(profile) = self.find_profile(profile_id) else {
            return McpInspectDecision::Block {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 404,
                jsonrpc_error: json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32003,
                        "message": format!("policy_blocked: unknown MCP profile '{profile_id}'"),
                        "data": { "err_class": ErrorClass::PolicyBlocked.as_str(), "profile": profile_id }
                    }
                }),
                reason: format!("unknown MCP profile '{profile_id}'"),
            };
        };

        // 1. Header stripping (case-insensitive)
        let mut stripped_headers = Vec::new();
        for hdr_name in headers.keys() {
            if profile
                .strip_headers
                .iter()
                .any(|s| s.eq_ignore_ascii_case(hdr_name))
            {
                stripped_headers.push(hdr_name.clone());
            }
        }
        let injected_headers = profile.inject_headers.clone();

        // 2. Inspect JSON-RPC request(s) for `tools/call` policy enforcement
        let mut detected_tool_name: Option<String> = None;
        if let Some(payload) = body {
            let items: Vec<&Value> = match payload {
                Value::Array(arr) => arr.iter().collect(),
                obj @ Value::Object(_) => vec![obj],
                _ => Vec::new(),
            };

            for item in items {
                let method = item.get("method").and_then(Value::as_str).unwrap_or("");
                if method == "tools/call" {
                    let req_id = item.get("id").cloned().unwrap_or(Value::Null);
                    let tool_name = item
                        .pointer("/params/name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    detected_tool_name = Some(tool_name.to_string());

                    if let Err(reason) = evaluate_tool_policy(profile, tool_name) {
                        return McpInspectDecision::Block {
                            err_class: ErrorClass::PolicyBlocked,
                            http_status: 403,
                            jsonrpc_error: json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {
                                    "code": -32003,
                                    "message": format!("policy_blocked: {reason}"),
                                    "data": {
                                        "err_class": ErrorClass::PolicyBlocked.as_str(),
                                        "tool": tool_name,
                                        "profile": profile.id,
                                        "reason": reason,
                                    }
                                }
                            }),
                            reason,
                        };
                    }
                }
            }
        }

        McpInspectDecision::Allow {
            forwarded_body: body.cloned(),
            stripped_headers,
            injected_headers,
            tool_name: detected_tool_name,
        }
    }

    pub(super) fn rewrite_mcp_response_impl(
        &self,
        profile_id: &str,
        mut body: Value,
    ) -> McpResponseRewrite {
        let Some(profile) = self.find_profile(profile_id) else {
            return McpResponseRewrite {
                body,
                truncated: false,
                original_tools_count: None,
                filtered_tools_count: None,
            };
        };

        let mut original_tools_count = None;
        let mut filtered_tools_count = None;

        // 1. Filter `result.tools` on `tools/list` responses
        if let Some(tools) = body
            .get_mut("result")
            .and_then(|r| r.get_mut("tools"))
            .and_then(Value::as_array_mut)
        {
            let orig = tools.len();
            tools.retain(|tool| {
                tool.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| evaluate_tool_policy(profile, name).is_ok())
            });
            let filtered = tools.len();
            original_tools_count = Some(orig);
            filtered_tools_count = Some(filtered);

            if let Ok(mut cache) = self.tool_counts.write() {
                cache.insert(profile.id.clone(), (orig, filtered));
            }
        }

        // 2. Enforce `max_response_bytes`
        let truncated = match profile.max_response_bytes {
            Some(limit) if limit > 0 => enforce_json_response_budget(&mut body, limit),
            _ => false,
        };

        McpResponseRewrite {
            body,
            truncated,
            original_tools_count,
            filtered_tools_count,
        }
    }

    pub(super) fn truncate_text_response_impl(
        &self,
        profile_id: &str,
        raw: &str,
    ) -> (String, bool) {
        let limit = self
            .find_profile(profile_id)
            .and_then(|p| p.max_response_bytes)
            .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES);
        if limit == 0 {
            return (raw.to_string(), false);
        }
        truncate_utf8_with_marker(raw, limit)
    }
}
