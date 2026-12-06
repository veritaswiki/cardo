//! Virtual MCP profile matching, tool policy enforcement (`tools/call` + `tools/list`),
//! bad-header stripping, header injection, and UTF-8-safe bounded response truncation.

use super::{DEFAULT_MAX_RESPONSE_BYTES, DefaultAiPipe};
use cardo_core::config::{McpProfileConfig, normalize_route_path_str, path_matches_prefix};
use cardo_core::model::ErrorClass;
use cardo_core::module::{Capability, McpInspectDecision, McpResponseRewrite, SandboxGuard};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Token verbs indicating mutating/destructive MCP tool operations blocked when
/// `profile.read_only == true` (unless explicitly whitelisted in `allow_tools`).
const WRITE_MUTATE_VERBS: &[&str] = &[
    "add", "create", "update", "delete", "write", "edit", "remove", "set", "put", "patch", "apply",
    "sync", "forget", "revise", "resolve", "purge", "drop", "save", "store", "insert", "mutate",
    "clear", "reset", "destroy", "upsert", "post",
];

enum CompiledGlob {
    WildcardAll,
    Prefix(String),
    Suffix(String),
    Contains(String),
}

enum ExactToolLookup {
    Small(Vec<String>),
    Large(HashSet<String>),
}

impl ExactToolLookup {
    #[inline]
    fn contains(&self, candidate: &str) -> bool {
        match self {
            Self::Small(items) => items.iter().any(|s| s == candidate),
            Self::Large(set) => set.contains(candidate),
        }
    }
}

struct CompiledToolSet {
    exact: ExactToolLookup,
    globs: Vec<CompiledGlob>,
    is_empty: bool,
}

impl CompiledToolSet {
    fn compile(patterns: &[String]) -> Self {
        let mut exact_vec = Vec::with_capacity(patterns.len());
        let mut globs = Vec::new();
        for raw in patterns {
            let pat = raw.trim();
            if pat.is_empty() {
                continue;
            }
            if pat == "*" {
                globs.push(CompiledGlob::WildcardAll);
            } else if let Some(inner) = pat.strip_prefix('*').and_then(|s| s.strip_suffix('*'))
                && !inner.is_empty()
            {
                globs.push(CompiledGlob::Contains(inner.to_string()));
            } else if let Some(prefix) = pat.strip_suffix('*') {
                globs.push(CompiledGlob::Prefix(prefix.to_string()));
            } else if let Some(suffix) = pat.strip_prefix('*') {
                globs.push(CompiledGlob::Suffix(suffix.to_string()));
            } else {
                exact_vec.push(pat.to_string());
            }
        }
        let is_empty = exact_vec.is_empty() && globs.is_empty();
        let exact = if exact_vec.len() <= 16 {
            ExactToolLookup::Small(exact_vec)
        } else {
            ExactToolLookup::Large(exact_vec.into_iter().collect())
        };
        Self {
            exact,
            globs,
            is_empty,
        }
    }

    #[inline]
    fn matches(&self, candidate: &str) -> bool {
        if self.exact.contains(candidate) {
            return true;
        }
        for g in &self.globs {
            match g {
                CompiledGlob::WildcardAll => return true,
                CompiledGlob::Prefix(p) if candidate.starts_with(p.as_str()) => return true,
                CompiledGlob::Suffix(s) if candidate.ends_with(s.as_str()) => return true,
                CompiledGlob::Contains(c) if candidate.contains(c.as_str()) => return true,
                _ => {}
            }
        }
        false
    }
}

pub(super) struct CompiledProfile {
    pub(super) profile_idx: usize,
    pub(super) norm_path: String,
    strip_headers_lower: Vec<String>,
    allow_tools: CompiledToolSet,
    deny_tools: CompiledToolSet,
    write_prefixes_lower: Vec<String>,
    pub(super) has_observed: AtomicBool,
    pub(super) observed_orig: AtomicUsize,
    pub(super) observed_filtered: AtomicUsize,
}

impl CompiledProfile {
    pub(super) fn compile(
        profile_idx: usize,
        profile: &McpProfileConfig,
        norm_path: String,
    ) -> Self {
        let strip_headers_lower: Vec<String> = profile
            .strip_headers
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        let write_prefixes_lower: Vec<String> = profile
            .write_tool_prefixes
            .iter()
            .filter(|p| !p.is_empty())
            .map(|p| p.to_ascii_lowercase())
            .collect();
        Self {
            profile_idx,
            norm_path,
            strip_headers_lower,
            allow_tools: CompiledToolSet::compile(&profile.allow_tools),
            deny_tools: CompiledToolSet::compile(&profile.deny_tools),
            write_prefixes_lower,
            has_observed: AtomicBool::new(false),
            observed_orig: AtomicUsize::new(0),
            observed_filtered: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn should_strip_header(&self, hdr_name: &str) -> bool {
        self.strip_headers_lower
            .iter()
            .any(|h| h.eq_ignore_ascii_case(hdr_name))
    }

    #[inline]
    fn looks_like_write_tool(&self, tool_name: &str) -> bool {
        let lower = tool_name.trim().to_ascii_lowercase();
        if self
            .write_prefixes_lower
            .iter()
            .any(|prefix| lower.starts_with(prefix.as_str()))
        {
            return true;
        }
        let tokens = split_identifier_tokens(tool_name);
        tokens
            .iter()
            .any(|tok| WRITE_MUTATE_VERBS.contains(&tok.as_str()))
    }

    /// Zero-allocation boolean check for hot-path `tools/list` filtering.
    #[inline]
    fn is_tool_allowed(&self, read_only: bool, tool_name: &str) -> bool {
        let trimmed = tool_name.trim();
        if trimmed.is_empty() {
            return false;
        }
        if !self.deny_tools.is_empty && self.deny_tools.matches(trimmed) {
            return false;
        }
        if !self.allow_tools.is_empty {
            return self.allow_tools.matches(trimmed);
        }
        if read_only && self.looks_like_write_tool(trimmed) {
            return false;
        }
        true
    }

    fn evaluate_tool_policy(
        &self,
        profile: &McpProfileConfig,
        tool_name: &str,
    ) -> std::result::Result<(), String> {
        let trimmed = tool_name.trim();
        if trimmed.is_empty() {
            return Err("missing MCP tool name".to_string());
        }
        if !self.deny_tools.is_empty && self.deny_tools.matches(trimmed) {
            return Err(format!(
                "tool '{trimmed}' is explicitly denied by deny_tools"
            ));
        }
        if !self.allow_tools.is_empty {
            if self.allow_tools.matches(trimmed) {
                return Ok(());
            }
            return Err(format!(
                "tool '{trimmed}' is not in profile '{}' allow_tools whitelist",
                profile.id
            ));
        }
        if profile.read_only && self.looks_like_write_tool(trimmed) {
            return Err(format!(
                "write/mutate tool '{trimmed}' blocked by read_only profile '{}'",
                profile.id
            ));
        }
        Ok(())
    }

    #[inline]
    fn record_observed_counts(&self, orig: usize, filtered: usize) {
        if !self.has_observed.load(Ordering::Relaxed)
            || self.observed_orig.load(Ordering::Relaxed) != orig
            || self.observed_filtered.load(Ordering::Relaxed) != filtered
        {
            self.observed_orig.store(orig, Ordering::Relaxed);
            self.observed_filtered.store(filtered, Ordering::Relaxed);
            self.has_observed.store(true, Ordering::Release);
        }
    }
}

/// Zero-allocation byte counter for exact `serde_json` serialized size calculation.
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
fn json_serialized_upper_bound(val: &Value, limit: usize) -> Option<usize> {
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

fn json_serialized_len(val: &Value) -> usize {
    let mut counter = CountingWriter(0);
    if serde_json::to_writer(&mut counter, val).is_ok() {
        counter.0
    } else {
        0
    }
}

fn glob_matches(pattern: &str, candidate: &str) -> bool {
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
fn split_identifier_tokens(name: &str) -> Vec<String> {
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

fn truncate_utf8_with_marker(raw: &str, max_bytes: usize) -> (String, bool) {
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

fn enforce_json_response_budget(body: &mut Value, limit: usize) -> bool {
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

impl DefaultAiPipe {
    pub(super) fn match_profile_impl(&self, path: &str) -> Option<McpProfileConfig> {
        let norm = normalize_route_path_str(path);
        // Fast exact match first (avoid SipHash for typical small profile sets)
        if self.compiled_profiles.len() <= 16 {
            for compiled in &self.compiled_profiles {
                if compiled.norm_path == norm {
                    return Some(self.config.mcp_profiles[compiled.profile_idx].clone());
                }
            }
        } else if let Some(&idx) = self.profiles_by_exact_path.get(norm) {
            return Some(self.config.mcp_profiles[idx].clone());
        }
        // Longest segment-boundary prefix match (`prefix_order` pre-sorted longest-first)
        for &idx in &self.prefix_order {
            let compiled = &self.compiled_profiles[idx];
            if path_matches_prefix(norm, &compiled.norm_path) {
                return Some(self.config.mcp_profiles[compiled.profile_idx].clone());
            }
        }
        None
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

        let Some((profile, compiled)) = self.find_compiled_profile(profile_id) else {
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

        // 1. Header stripping (case-insensitive via pre-lowercased HashSet)
        let mut stripped_headers = Vec::new();
        for hdr_name in headers.keys() {
            if compiled.should_strip_header(hdr_name) {
                stripped_headers.push(hdr_name.clone());
            }
        }
        let injected_headers = profile.inject_headers.clone();

        // 2. Inspect JSON-RPC request(s) for `tools/call` policy enforcement (zero-alloc slice)
        let mut detected_tool_name: Option<String> = None;
        if let Some(payload) = body {
            let items: &[Value] = match payload {
                Value::Array(arr) => arr.as_slice(),
                obj @ Value::Object(_) => std::slice::from_ref(obj),
                _ => &[],
            };

            for item in items {
                let method = item.get("method").and_then(Value::as_str).unwrap_or("");
                if method == "tools/call" {
                    let tool_name = item
                        .get("params")
                        .and_then(|p| p.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    detected_tool_name = Some(tool_name.to_string());

                    if let Err(reason) = compiled.evaluate_tool_policy(profile, tool_name) {
                        let req_id = item.get("id").cloned().unwrap_or(Value::Null);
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

        // `DefaultAiPipe` never mutates request JSON; returning `None` lets the proxy
        // forward original request bytes zero-copy without deep-cloning & re-encoding JSON.
        McpInspectDecision::Allow {
            forwarded_body: None,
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
        let Some((profile, compiled)) = self.find_compiled_profile(profile_id) else {
            return McpResponseRewrite {
                body,
                truncated: false,
                original_tools_count: None,
                filtered_tools_count: None,
            };
        };

        let mut total_orig = 0usize;
        let mut total_filtered = 0usize;
        let mut matched_tools_list = false;
        let read_only = profile.read_only;

        // 1. Filter `result.tools` on `tools/list` responses (single object or JSON-RPC batch array)
        let items: &mut [Value] = match &mut body {
            Value::Array(arr) => arr.as_mut_slice(),
            obj @ Value::Object(_) => std::slice::from_mut(obj),
            _ => &mut [],
        };
        for item in items {
            if let Some(tools) = item
                .get_mut("result")
                .and_then(|r| r.get_mut("tools"))
                .and_then(Value::as_array_mut)
            {
                let orig = tools.len();
                tools.retain(|tool| {
                    tool.get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|name| compiled.is_tool_allowed(read_only, name))
                });
                let filtered = tools.len();
                total_orig = total_orig.saturating_add(orig);
                total_filtered = total_filtered.saturating_add(filtered);
                matched_tools_list = true;
            }
        }

        let (original_tools_count, filtered_tools_count) = if matched_tools_list {
            compiled.record_observed_counts(total_orig, total_filtered);
            (Some(total_orig), Some(total_filtered))
        } else {
            (None, None)
        };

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
            .find_compiled_profile(profile_id)
            .and_then(|(p, _)| p.max_response_bytes)
            .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES);
        if limit == 0 {
            return (raw.to_string(), false);
        }
        truncate_utf8_with_marker(raw, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile() -> McpProfileConfig {
        let cfg = cardo_core::config::CardoConfig::load_from_yaml_str(include_str!(
            "../../../../cardo.example.yaml"
        ))
        .unwrap();
        let mut profile = cfg
            .ai_pipe
            .mcp_profiles
            .into_iter()
            .next()
            .unwrap_or_else(|| {
                serde_json::from_value(json!({
                    "id": "test-ro",
                    "path": "/mcp/test",
                    "upstream_id": "test-up",
                }))
                .unwrap()
            });
        profile.id = "test-ro".to_string();
        profile.read_only = true;
        profile.allow_tools.clear();
        profile.deny_tools.clear();
        profile.write_tool_prefixes.clear();
        profile.max_response_bytes = None;
        profile
    }

    #[test]
    fn acronym_camelcase_write_tools_blocked_and_safe_tools_allowed() {
        assert_eq!(
            split_identifier_tokens("HTTPDelete"),
            vec!["http", "delete"]
        );
        assert_eq!(split_identifier_tokens("MCPWrite"), vec!["mcp", "write"]);
        assert_eq!(split_identifier_tokens("SQLDrop"), vec!["sql", "drop"]);
        assert_eq!(
            split_identifier_tokens("dataset_read"),
            vec!["dataset", "read"]
        );
        assert_eq!(split_identifier_tokens("offset_get"), vec!["offset", "get"]);

        let profile = sample_profile();
        for write_tool in ["HTTPDelete", "MCPWrite", "SQLDrop"] {
            assert!(
                evaluate_tool_policy(&profile, write_tool).is_err(),
                "read_only profile must block acronym write tool '{write_tool}'"
            );
        }
        for safe_tool in ["dataset_read", "offset_get"] {
            assert!(
                evaluate_tool_policy(&profile, safe_tool).is_ok(),
                "read_only profile must allow safe tool '{safe_tool}'"
            );
        }
    }

    #[test]
    fn whitespace_only_allow_and_deny_patterns_are_ignored() {
        let mut profile = sample_profile();
        profile.read_only = false;
        profile.allow_tools = vec!["".to_string(), "   ".to_string(), "\t\n".to_string()];
        profile.deny_tools = vec![" ".to_string(), "\t".to_string()];

        assert!(evaluate_tool_policy(&profile, "dataset_read").is_ok());
        assert!(evaluate_tool_policy(&profile, "custom_tool").is_ok());

        let compiled = CompiledToolSet::compile(&profile.allow_tools);
        assert!(compiled.is_empty);
        assert!(!compiled.matches("dataset_read"));
    }

    #[test]
    fn contains_glob_matching_in_policy_and_compiled_set() {
        let mut profile = sample_profile();
        profile.read_only = false;
        profile.deny_tools = vec!["*secret*".to_string()];
        profile.allow_tools = vec!["*read*".to_string()];

        assert!(evaluate_tool_policy(&profile, "fetch_read_only").is_ok());
        assert!(evaluate_tool_policy(&profile, "read_secret_key").is_err());
        assert!(evaluate_tool_policy(&profile, "list_items").is_err());

        let compiled = CompiledToolSet::compile(&profile.allow_tools);
        assert!(!compiled.is_empty);
        assert!(compiled.matches("fetch_read_only"));
        assert!(!compiled.matches("list_items"));
    }

    #[test]
    fn truncate_utf8_with_marker_respects_multibyte_boundaries_and_small_caps() {
        let raw = "你好世界🚀这是一段包含多字节字符的测试文本🎉abcdef";
        for max_bytes in [1usize, 5, 32, 64] {
            let (out, truncated) = truncate_utf8_with_marker(raw, max_bytes);
            assert!(truncated, "expected truncation for max_bytes={max_bytes}");
            assert!(
                out.len() <= max_bytes,
                "output length {} exceeded max_bytes={max_bytes}",
                out.len()
            );
            assert!(std::str::from_utf8(out.as_bytes()).is_ok());
        }
    }

    #[test]
    fn enforce_json_response_budget_handles_oversized_strings_and_arrays() {
        let mut str_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [{
                    "type": "text",
                    "text": "a".repeat(4096)
                }]
            }
        });
        assert!(enforce_json_response_budget(&mut str_body, 512));
        assert!(json_serialized_len(&str_body) <= 512);
        let text = str_body["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("[cardo: truncated from"));

        let numbers: Vec<i32> = (0..1000).collect();
        let mut arr_body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "numbers": numbers
            }
        });
        assert!(enforce_json_response_budget(&mut arr_body, 512));
        assert!(json_serialized_len(&arr_body) <= 512);
        assert_eq!(arr_body["id"], 2);
        assert_eq!(arr_body["result"]["truncated"], true);
    }

    #[test]
    fn truncate_utf8_with_marker_exhaustive_multibyte_boundaries() {
        let sample = "Aα中🚀Bβ界🧪Cγ测试🎯tail";
        for max_bytes in 0..=(sample.len() + 12) {
            let (out, truncated) = truncate_utf8_with_marker(sample, max_bytes);
            if max_bytes >= sample.len() {
                assert!(!truncated, "max_bytes={max_bytes} should not truncate");
                assert_eq!(out, sample);
            } else {
                assert!(truncated, "max_bytes={max_bytes} must truncate");
                assert!(
                    out.len() <= max_bytes,
                    "max_bytes={max_bytes}: output len {} exceeded budget: {out:?}",
                    out.len()
                );
            }
        }
    }

    #[test]
    fn mcp_policy_blocks_write_acronym_and_delimiter_variants_while_allowing_readonly() {
        let profile = McpProfileConfig {
            id: "strict".to_string(),
            path: "/mcp/strict".to_string(),
            upstream_id: "up1".to_string(),
            auth_scheme: cardo_core::config::AuthSchemeRequirement::None,
            read_only: true,
            allow_tools: vec![],
            deny_tools: vec![],
            write_tool_prefixes: vec!["rm_".to_string(), "del_".to_string(), "exec_".to_string()],
            strip_headers: vec![],
            inject_headers: std::collections::BTreeMap::new(),
            max_response_bytes: Some(4096),
            rate_limit_rpm: None,
            resource_name: None,
            scopes: vec![],
        };

        let write_variants = [
            "rm_file",
            "del_item",
            "exec_cmd",
            "fs.delete.item",
            "config/update/route",
            "dbDropTable",
            "cache_purge_all",
            "user:setRole",
            "patch_policy",
            "putSecret",
            "write_file",
            "CREATE_TENANT",
            "UPSERT_NODE",
            "HTTPDeleteUser",
            "memoryForgetEntry",
        ];
        for tool in write_variants {
            assert!(
                evaluate_tool_policy(&profile, tool).is_err(),
                "write-like tool '{tool}' must be blocked under readonly profile"
            );
        }

        let readonly_variants = [
            "list_workspaces",
            "get_status",
            "read_logs",
            "describe_node",
            "health_check",
            "search_docs",
            "inspect_topology",
            "fetchHTTPStatus",
        ];
        for tool in readonly_variants {
            assert!(
                evaluate_tool_policy(&profile, tool).is_ok(),
                "readonly tool '{tool}' should be allowed under readonly profile"
            );
        }
    }
}
