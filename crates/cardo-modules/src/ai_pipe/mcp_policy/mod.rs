use crate::ai_pipe::{DEFAULT_MAX_RESPONSE_BYTES, DefaultAiPipe};
use cardo_core::config::{McpProfileConfig, normalize_route_path_str, path_matches_prefix};
use cardo_core::model::ErrorClass;
use cardo_core::module::{Capability, McpInspectDecision, McpResponseRewrite, SandboxGuard};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub(super) const WRITE_MUTATE_VERBS: &[&str] = &[
    "add", "create", "update", "delete", "write", "edit", "remove", "set", "put", "patch", "apply",
    "sync", "forget", "revise", "resolve", "purge", "drop", "save", "store", "insert", "mutate",
    "clear", "reset", "destroy", "upsert", "post",
];

enum CompiledGlob {
    WildcardAll,
    Prefix(String),
    Suffix(String),
    Contains(String),
    Pattern(String),
}

impl CompiledGlob {
    #[inline]
    fn matches(&self, candidate: &str) -> bool {
        let matcher = match self {
            Self::WildcardAll => GlobMatch::WildcardAll,
            Self::Prefix(p) => GlobMatch::Prefix(p.as_str()),
            Self::Suffix(s) => GlobMatch::Suffix(s.as_str()),
            Self::Contains(c) => GlobMatch::Contains(c.as_str()),
            Self::Pattern(pat) => GlobMatch::Pattern(pat.as_str()),
        };
        matcher.matches(candidate)
    }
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
            match GlobMatch::classify(raw) {
                GlobMatch::Empty => {}
                GlobMatch::WildcardAll => globs.push(CompiledGlob::WildcardAll),
                GlobMatch::Exact(exact) => exact_vec.push(exact.to_string()),
                GlobMatch::Prefix(prefix) => globs.push(CompiledGlob::Prefix(prefix.to_string())),
                GlobMatch::Suffix(suffix) => globs.push(CompiledGlob::Suffix(suffix.to_string())),
                GlobMatch::Contains(inner) => globs.push(CompiledGlob::Contains(inner.to_string())),
                GlobMatch::Pattern(pat) => globs.push(CompiledGlob::Pattern(pat.to_string())),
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
        self.globs.iter().any(|g| g.matches(candidate))
    }
}

pub(in crate::ai_pipe) struct CompiledProfile {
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
    pub(in crate::ai_pipe) fn compile(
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

mod budget;
pub use budget::evaluate_tool_policy;
use budget::{
    GlobMatch, enforce_json_response_budget, split_identifier_tokens, truncate_utf8_with_marker,
};
#[cfg(test)]
use budget::{glob_matches, json_serialized_len};

impl DefaultAiPipe {
    pub(in crate::ai_pipe) fn match_profile_impl(&self, path: &str) -> Option<McpProfileConfig> {
        let norm = normalize_route_path_str(path);
        if self.compiled_profiles.len() <= 16 {
            for compiled in &self.compiled_profiles {
                if compiled.norm_path == norm {
                    return Some(self.config.mcp_profiles[compiled.profile_idx].clone());
                }
            }
        } else if let Some(&idx) = self.profiles_by_exact_path.get(norm) {
            return Some(self.config.mcp_profiles[idx].clone());
        }
        for &idx in &self.prefix_order {
            let compiled = &self.compiled_profiles[idx];
            if path_matches_prefix(norm, &compiled.norm_path) {
                return Some(self.config.mcp_profiles[compiled.profile_idx].clone());
            }
        }
        None
    }

    pub(in crate::ai_pipe) fn inspect_mcp_request_impl(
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

        let mut stripped_headers = Vec::new();
        for hdr_name in headers.keys() {
            if compiled.should_strip_header(hdr_name) {
                stripped_headers.push(hdr_name.clone());
            }
        }
        let injected_headers = profile.inject_headers.clone();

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

        McpInspectDecision::Allow {
            forwarded_body: None,
            stripped_headers,
            injected_headers,
            tool_name: detected_tool_name,
        }
    }

    pub(in crate::ai_pipe) fn rewrite_mcp_response_impl(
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

    pub(in crate::ai_pipe) fn truncate_text_response_impl(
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
            "../../../../../cardo.example.yaml"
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
            unwrap_sse_json: false,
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

    #[test]
    fn complex_globs_middle_multi_consecutive_and_non_backtracking() {
        let mut deny_profile = sample_profile();
        deny_profile.read_only = false;
        deny_profile.deny_tools = vec![
            "db_*_drop".to_string(),
            "*prod*delete*".to_string(),
            "mem_*_write*".to_string(),
        ];
        let compiled_deny = CompiledProfile::compile(0, &deny_profile, "/mcp/test".to_string());

        for blocked in [
            "db_users_drop",
            "db__drop",
            "db_main_table_drop",
            "prod_delete",
            "run_prod_db_delete_all",
            "mem_cache_write",
            "mem_v2_write_batch",
        ] {
            assert!(
                evaluate_tool_policy(&deny_profile, blocked).is_err(),
                "expected deny for {blocked}"
            );
            assert!(
                compiled_deny
                    .evaluate_tool_policy(&deny_profile, blocked)
                    .is_err()
            );
            assert!(!compiled_deny.is_tool_allowed(deny_profile.read_only, blocked));
        }

        for allowed in [
            "db_drop",
            "db_users_read",
            "prod_list",
            "staging_delete",
            "mem_cache_read",
        ] {
            assert!(
                evaluate_tool_policy(&deny_profile, allowed).is_ok(),
                "expected allow for {allowed}"
            );
            assert!(
                compiled_deny
                    .evaluate_tool_policy(&deny_profile, allowed)
                    .is_ok()
            );
            assert!(compiled_deny.is_tool_allowed(deny_profile.read_only, allowed));
        }

        for multi_star in ["*", "**", "***", "****"] {
            assert!(glob_matches(multi_star, ""));
            assert!(glob_matches(multi_star, "any_tool_name"));
            let mut allow_all = sample_profile();
            allow_all.read_only = true;
            allow_all.allow_tools = vec![multi_star.to_string()];
            let compiled = CompiledProfile::compile(0, &allow_all, "/mcp/test".to_string());
            assert!(evaluate_tool_policy(&allow_all, "db_users_drop").is_ok());
            assert!(
                compiled
                    .evaluate_tool_policy(&allow_all, "db_users_drop")
                    .is_ok()
            );
            assert!(compiled.is_tool_allowed(allow_all.read_only, "db_users_drop"));

            let mut deny_all = sample_profile();
            deny_all.read_only = false;
            deny_all.deny_tools = vec![multi_star.to_string()];
            let compiled_block = CompiledProfile::compile(0, &deny_all, "/mcp/test".to_string());
            assert!(evaluate_tool_policy(&deny_all, "read_only_tool").is_err());
            assert!(
                compiled_block
                    .evaluate_tool_policy(&deny_all, "read_only_tool")
                    .is_err()
            );
            assert!(!compiled_block.is_tool_allowed(deny_all.read_only, "read_only_tool"));
        }

        let long_pat = format!("{}b", "a*".repeat(40));
        let long_miss = "a".repeat(2000);
        let long_hit = format!("{}b", "a".repeat(2000));
        assert!(!glob_matches(&long_pat, &long_miss));
        assert!(glob_matches(&long_pat, &long_hit));

        let compiled_long = CompiledToolSet::compile(&[long_pat]);
        assert!(!compiled_long.matches(&long_miss));
        assert!(compiled_long.matches(&long_hit));
    }

    #[test]
    fn glob_policy_and_compiled_profile_are_100_percent_consistent_across_matrix() {
        let patterns = [
            "",
            "   ",
            "*",
            "**",
            "***",
            "exact_tool",
            "prefix_*",
            "prefix_**",
            "*_suffix",
            "**_suffix",
            "*mid*",
            "**mid**",
            "a*b",
            "a**b",
            "a*b*c",
            "*a*b*",
            "a*b*",
            "*a*b",
            "db_*_drop",
            "*prod*delete*",
            "mem_*_write*",
        ];
        let candidates = [
            "",
            " ",
            "exact_tool",
            "prefix_",
            "prefix_alpha",
            "_suffix",
            "beta_suffix",
            "mid",
            "x_mid_y",
            "ab",
            "axxb",
            "abc",
            "axbyc",
            "axbycz",
            "zzaxby",
            "db__drop",
            "db_users_drop",
            "db_drop",
            "my_prod_delete_job",
            "prod_read",
            "mem_kv_write_all",
            "mem_kv_read",
            "unrelated_tool",
        ];

        for pat in patterns {
            let compiled_set = CompiledToolSet::compile(&[pat.to_string()]);
            for cand in candidates {
                assert_eq!(
                    glob_matches(pat, cand),
                    compiled_set.matches(cand),
                    "mismatch for pattern={pat:?}, candidate={cand:?}"
                );
            }

            let mut allow_profile = sample_profile();
            allow_profile.read_only = false;
            allow_profile.allow_tools = vec![pat.to_string()];
            let compiled_allow =
                CompiledProfile::compile(0, &allow_profile, "/mcp/test".to_string());

            let mut deny_profile = sample_profile();
            deny_profile.read_only = false;
            deny_profile.deny_tools = vec![pat.to_string()];
            let compiled_deny = CompiledProfile::compile(0, &deny_profile, "/mcp/test".to_string());

            for cand in candidates {
                let eval_allow = evaluate_tool_policy(&allow_profile, cand).is_ok();
                assert_eq!(
                    eval_allow,
                    compiled_allow
                        .evaluate_tool_policy(&allow_profile, cand)
                        .is_ok(),
                    "allow_tools evaluate mismatch for pat={pat:?}, cand={cand:?}"
                );
                assert_eq!(
                    eval_allow,
                    compiled_allow.is_tool_allowed(allow_profile.read_only, cand),
                    "allow_tools is_tool_allowed mismatch for pat={pat:?}, cand={cand:?}"
                );

                let eval_deny = evaluate_tool_policy(&deny_profile, cand).is_ok();
                assert_eq!(
                    eval_deny,
                    compiled_deny
                        .evaluate_tool_policy(&deny_profile, cand)
                        .is_ok(),
                    "deny_tools evaluate mismatch for pat={pat:?}, cand={cand:?}"
                );
                assert_eq!(
                    eval_deny,
                    compiled_deny.is_tool_allowed(deny_profile.read_only, cand),
                    "deny_tools is_tool_allowed mismatch for pat={pat:?}, cand={cand:?}"
                );
            }
        }
    }

    #[test]
    fn truncate_utf8_with_marker_tiny_budgets_with_cjk_and_emoji() {
        let sample = "🚀🎉你好世界🌍测试文本";
        for max_bytes in [0usize, 1, 2, 3, 4, 8, 16, 32] {
            let (out, truncated) = truncate_utf8_with_marker(sample, max_bytes);
            assert!(truncated, "expected truncation at max_bytes={max_bytes}");
            assert!(
                out.len() <= max_bytes,
                "out.len()={} exceeded max_bytes={max_bytes}",
                out.len()
            );
            assert!(std::str::from_utf8(out.as_bytes()).is_ok());
        }
    }

    #[test]
    fn enforce_json_response_budget_bounds_normal_and_oversized_ids() {
        let numbers: Vec<i32> = (0..500).collect();
        let mut normal_id_body = json!({
            "jsonrpc": "2.0",
            "id": "req-normal-42",
            "result": { "numbers": numbers }
        });
        assert!(enforce_json_response_budget(&mut normal_id_body, 512));
        assert!(json_serialized_len(&normal_id_body) <= 512);
        assert_eq!(normal_id_body["jsonrpc"], "2.0");
        assert_eq!(normal_id_body["id"], "req-normal-42");
        assert_eq!(normal_id_body["result"]["truncated"], true);

        let oversized_id = "id_你好🚀_".repeat(300);
        let mut oversized_id_body = json!({
            "jsonrpc": "2.0",
            "id": oversized_id,
            "result": { "numbers": (0..500).collect::<Vec<i32>>() }
        });
        assert!(enforce_json_response_budget(&mut oversized_id_body, 512));
        assert!(
            json_serialized_len(&oversized_id_body) <= 512,
            "oversized id fallback exceeded limit: {}",
            json_serialized_len(&oversized_id_body)
        );
        assert_eq!(oversized_id_body["jsonrpc"], "2.0");
        assert_eq!(oversized_id_body["result"]["truncated"], true);

        let escaped_oversized_id = "\"".repeat(1024);
        let mut escaped_id_body = json!({
            "jsonrpc": "2.0",
            "id": escaped_oversized_id,
            "result": { "numbers": (0..500).collect::<Vec<i32>>() }
        });
        assert!(enforce_json_response_budget(&mut escaped_id_body, 256));
        assert!(json_serialized_len(&escaped_id_body) <= 256);

        for tiny_limit in [1usize, 2, 4, 16, 32, 64, 128] {
            let mut tiny_body = json!({
                "jsonrpc": "2.0",
                "id": "x".repeat(512),
                "result": { "numbers": (0..200).collect::<Vec<i32>>() }
            });
            assert!(enforce_json_response_budget(&mut tiny_body, tiny_limit));
            assert!(
                json_serialized_len(&tiny_body) <= tiny_limit,
                "tiny_limit={tiny_limit} exceeded: {}",
                json_serialized_len(&tiny_body)
            );
        }
    }
}
