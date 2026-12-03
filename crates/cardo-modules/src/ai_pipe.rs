//! 坎 (`AiPipeSlot`) — Virtual MCP tool pruning (`tools/list`), physical write/deny
//! tool interception (`tools/call` -> `policy_blocked`), bad-header stripping
//! (`x-nmem-space-protocol`), header injection, UTF-8-safe bounded response
//! truncation, logical model alias routing (effort caps + RPM + daily USD budget),
//! and sanitized 30-second client setup snippets.

use cardo_core::config::{CardoConfig, McpProfileConfig, ModelAliasConfig, normalize_route_path};
use cardo_core::model::{
    AiConnectSnapshot, AiPipeProfileView, ClientSnippetBundle, ControlPlanSummary, ErrorClass,
    HealthStatus, ModelContractView,
};
use cardo_core::module::{
    AiPipeSlot, Capability, CapabilityGuard, McpInspectDecision, McpResponseRewrite,
    ModelRouteDecision, ModelRouteRequest, ModuleManifest, SandboxGuard, SlotHealth, VaultRefSlot,
};
use chrono::{NaiveDate, Utc};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

const DEFAULT_MAX_RESPONSE_BYTES: usize = 262_144;
const RPM_WINDOW_SECS: u64 = 60;

/// Token verbs indicating mutating/destructive MCP tool operations blocked when
/// `profile.read_only == true` (unless explicitly whitelisted in `allow_tools`).
const WRITE_MUTATE_VERBS: &[&str] = &[
    "add", "create", "update", "delete", "write", "edit", "remove", "set", "put", "patch", "apply",
    "sync", "forget", "revise", "resolve", "purge", "drop", "save", "store", "insert", "mutate",
    "clear", "reset", "destroy", "upsert", "post",
];

/// Builtin 坎 (`AiPipeSlot`) implementation.
pub struct DefaultAiPipe {
    manifest: ModuleManifest,
    guard: CapabilityGuard,
    config: CardoConfig,
    vault: Arc<dyn VaultRefSlot>,
    /// Live observed `(upstream_tool_count, filtered_tool_count)` per profile ID.
    tool_counts: RwLock<HashMap<String, (usize, usize)>>,
    /// Per-alias sliding 60-second request timestamps for RPM limiting.
    rpm_windows: Mutex<HashMap<String, VecDeque<Instant>>>,
    /// Per-alias UTC daily USD budget ledger: `alias -> (utc_date, spent_usd)`.
    daily_spend: Mutex<HashMap<String, (NaiveDate, f64)>>,
}

impl DefaultAiPipe {
    pub fn new(
        manifest: ModuleManifest,
        config: CardoConfig,
        vault: Arc<dyn VaultRefSlot>,
    ) -> Self {
        let guard = CapabilityGuard::from_manifest(&manifest);
        Self {
            manifest,
            guard,
            config,
            vault,
            tool_counts: RwLock::new(HashMap::new()),
            rpm_windows: Mutex::new(HashMap::new()),
            daily_spend: Mutex::new(HashMap::new()),
        }
    }

    fn find_profile(&self, profile_id: &str) -> Option<&McpProfileConfig> {
        self.config
            .ai_pipe
            .mcp_profiles
            .iter()
            .find(|p| p.id == profile_id)
    }

    fn find_alias(&self, alias: &str) -> Option<&ModelAliasConfig> {
        self.config
            .ai_pipe
            .model_aliases
            .iter()
            .find(|m| m.alias == alias)
    }

    /// Generates sanitized 30-second setup snippets for major MCP/Agent clients.
    pub fn generate_client_snippets(
        config: &CardoConfig,
        client_filter: Option<&str>,
    ) -> Vec<ClientSnippetBundle> {
        let base_url = public_mcp_base_url(config);
        let default_profile_path = config
            .ai_pipe
            .mcp_profiles
            .first()
            .map(|p| normalize_route_path(&p.path))
            .unwrap_or_else(|| "/mcp/nmem/ro".to_string());
        let primary_mcp_url = format!("{base_url}{default_profile_path}");
        let control_url = format!(
            "{base_url}{}",
            normalize_route_path(&config.control_mcp.path)
        );
        let model_base_url = format!("{base_url}/v1");

        let all = vec![
            ClientSnippetBundle {
                client: "claude".to_string(),
                label: "Claude Code / Desktop".to_string(),
                transport: "streamable_http".to_string(),
                endpoint_url: primary_mcp_url.clone(),
                snippet: serde_json::to_string_pretty(&json!({
                    "mcpServers": {
                        "cardo-memory": {
                            "type": "http",
                            "url": primary_mcp_url,
                            "headers": {
                                "Authorization": "Bearer ${CARDO_MCP_TOKEN}"
                            }
                        }
                    }
                }))
                .unwrap_or_default(),
                notes: vec![
                    "Set CARDO_MCP_TOKEN in your local shell environment; never commit raw tokens."
                        .to_string(),
                    "All write/delete tools are enforced server-side by Cardo AiPipe.".to_string(),
                ],
            },
            ClientSnippetBundle {
                client: "amp".to_string(),
                label: "Amp (Workload Identity JWT)".to_string(),
                transport: "streamable_http".to_string(),
                endpoint_url: primary_mcp_url.clone(),
                snippet: serde_json::to_string_pretty(&json!({
                    "amp.mcpServers": {
                        "cardo-memory": {
                            "url": primary_mcp_url
                        }
                    }
                }))
                .unwrap_or_default(),
                notes: vec![
                    "Uses Amp RS256 workload-identity JWT verified against configured JWKS."
                        .to_string(),
                    format!("Cardo Control MCP endpoint: {control_url}"),
                ],
            },
            ClientSnippetBundle {
                client: "codex".to_string(),
                label: "Codex CLI".to_string(),
                transport: "streamable_http".to_string(),
                endpoint_url: primary_mcp_url.clone(),
                snippet: format!(
                    "[mcp_servers.cardo_memory]\nurl = \"{primary_mcp_url}\"\nbearer_token_env_var = \"CARDO_MCP_TOKEN\"\n\n[model_providers.cardo]\nbase_url = \"{model_base_url}\"\nenv_key = \"CARDO_API_TOKEN\"\n"
                ),
                notes: vec![
                    "Logical model aliases resolve through Cardo north-bound contracts."
                        .to_string(),
                ],
            },
            ClientSnippetBundle {
                client: "antigravity".to_string(),
                label: "Antigravity (AGY / OAuth 2.1)".to_string(),
                transport: "streamable_http".to_string(),
                endpoint_url: primary_mcp_url.clone(),
                snippet: serde_json::to_string_pretty(&json!({
                    "mcpServers": {
                        "cardo-hub": {
                            "serverUrl": primary_mcp_url,
                            "auth": {
                                "type": "oauth2.1",
                                "discovery": format!("{base_url}/.well-known/oauth-authorization-server")
                            }
                        }
                    }
                }))
                .unwrap_or_default(),
                notes: vec![
                    "Supports RFC 7591 DCR + PKCE S256 + RFC 8707 resource isolation."
                        .to_string(),
                ],
            },
            ClientSnippetBundle {
                client: "generic".to_string(),
                label: "Generic MCP Client".to_string(),
                transport: "streamable_http".to_string(),
                endpoint_url: primary_mcp_url.clone(),
                snippet: format!(
                    "curl -sS -X POST \"{primary_mcp_url}\" \\\n  -H \"Authorization: Bearer ${{CARDO_MCP_TOKEN}}\" \\\n  -H \"Content-Type: application/json\" \\\n  -d '{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{{}}}}'"
                ),
                notes: vec![
                    "Zero secrets embedded; supply CARDO_MCP_TOKEN at runtime.".to_string(),
                ],
            },
        ];

        match client_filter
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        {
            Some(filter) => {
                let f = filter.to_ascii_lowercase();
                all.into_iter()
                    .filter(|b| b.client == f || b.label.to_ascii_lowercase().contains(&f))
                    .collect()
            }
            None => all,
        }
    }
}

fn public_mcp_base_url(config: &CardoConfig) -> String {
    if let Some(ref oauth) = config.identity.oauth21
        && !oauth.public_base_url.trim().is_empty()
    {
        return oauth
            .public_base_url
            .trim()
            .trim_end_matches('/')
            .to_string();
    }
    if !config.ingress.primary_domain.trim().is_empty() {
        return format!("https://mem.{}", config.ingress.primary_domain.trim());
    }
    format!("http://{}:{}", config.server.bind_host, config.server.port)
}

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

impl AiPipeSlot for DefaultAiPipe {
    fn manifest(&self) -> &ModuleManifest {
        &self.manifest
    }

    fn health(&self) -> SlotHealth {
        if self
            .guard
            .check_capability(Capability::EnforceToolPolicy)
            .is_err()
        {
            return SlotHealth::Degraded {
                reason: "missing EnforceToolPolicy capability".to_string(),
            };
        }
        SlotHealth::Healthy
    }

    fn match_profile(&self, path: &str) -> Option<McpProfileConfig> {
        let norm = normalize_route_path(path);
        // Exact match first
        if let Some(exact) = self
            .config
            .ai_pipe
            .mcp_profiles
            .iter()
            .find(|p| normalize_route_path(&p.path) == norm)
        {
            return Some(exact.clone());
        }
        // Longest segment-boundary prefix match
        self.config
            .ai_pipe
            .mcp_profiles
            .iter()
            .filter(|p| {
                let pn = normalize_route_path(&p.path);
                pn == "/" || (norm.starts_with(&pn) && norm.as_bytes().get(pn.len()) == Some(&b'/'))
            })
            .max_by_key(|p| normalize_route_path(&p.path).len())
            .cloned()
    }

    fn inspect_mcp_request(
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
                        "data": { "err_class": "policy_blocked" }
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
                        "data": { "err_class": "policy_blocked", "profile": profile_id }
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
                                        "err_class": "policy_blocked",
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

    fn rewrite_mcp_response(&self, profile_id: &str, mut body: Value) -> McpResponseRewrite {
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

    fn truncate_text_response(&self, profile_id: &str, raw: &str) -> (String, bool) {
        let limit = self
            .find_profile(profile_id)
            .and_then(|p| p.max_response_bytes)
            .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES);
        if limit == 0 {
            return (raw.to_string(), false);
        }
        truncate_utf8_with_marker(raw, limit)
    }

    fn route_model(&self, req: &ModelRouteRequest) -> ModelRouteDecision {
        if let Err(v) = self.guard.check_capability(Capability::RouteModels) {
            return ModelRouteDecision::Deny {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 403,
                reason: v.to_string(),
            };
        }

        let Some(alias) = self.find_alias(&req.alias) else {
            return ModelRouteDecision::Deny {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 404,
                reason: format!("unknown logical model alias '{}'", req.alias),
            };
        };

        if !alias.enabled {
            return ModelRouteDecision::Deny {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 403,
                reason: format!("logical model alias '{}' is disabled", alias.alias),
            };
        }

        // Effort policy checks
        if let Some(ref effort) = req.effort {
            let eff = effort.trim();
            if !eff.is_empty() {
                if alias
                    .denied_efforts
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(eff))
                {
                    return ModelRouteDecision::Deny {
                        err_class: ErrorClass::PolicyBlocked,
                        http_status: 403,
                        reason: format!(
                            "reasoning effort '{}' is denied for alias '{}'",
                            eff, alias.alias
                        ),
                    };
                }
                if !alias.allowed_efforts.is_empty()
                    && !alias
                        .allowed_efforts
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(eff))
                {
                    return ModelRouteDecision::Deny {
                        err_class: ErrorClass::PolicyBlocked,
                        http_status: 403,
                        reason: format!(
                            "reasoning effort '{}' is not permitted for alias '{}'",
                            eff, alias.alias
                        ),
                    };
                }
            }
        }

        // Resolve upstream target & optional secret BEFORE mutating rate/budget counters.
        let Some(upstream) = self
            .config
            .ai_pipe
            .upstreams
            .iter()
            .find(|u| u.id == alias.upstream_id)
        else {
            return ModelRouteDecision::Deny {
                err_class: ErrorClass::ConfigInvalid,
                http_status: 500,
                reason: format!(
                    "upstream '{}' not found for alias '{}'",
                    alias.upstream_id, alias.alias
                ),
            };
        };

        let auth_header = match upstream.auth_mode.as_str() {
            "bearer_inject" => {
                let Some(ref sref) = upstream.auth_secret_ref else {
                    return ModelRouteDecision::Deny {
                        err_class: ErrorClass::ConfigInvalid,
                        http_status: 503,
                        reason: "upstream bearer_inject configured without auth_secret_ref"
                            .to_string(),
                    };
                };
                match self.vault.resolve_secret(sref) {
                    Ok(secret) => {
                        let header_name = upstream
                            .auth_header
                            .clone()
                            .unwrap_or_else(|| "Authorization".to_string());
                        Some((header_name, format!("Bearer {secret}")))
                    }
                    Err(_) => {
                        return ModelRouteDecision::Deny {
                            err_class: ErrorClass::Internal,
                            http_status: 503,
                            reason: "upstream credential unavailable".to_string(),
                        };
                    }
                }
            }
            "header_inject" => {
                let Some(ref sref) = upstream.auth_secret_ref else {
                    return ModelRouteDecision::Deny {
                        err_class: ErrorClass::ConfigInvalid,
                        http_status: 503,
                        reason: "upstream header_inject configured without auth_secret_ref"
                            .to_string(),
                    };
                };
                match self.vault.resolve_secret(sref) {
                    Ok(secret) => {
                        let header_name = upstream
                            .auth_header
                            .clone()
                            .unwrap_or_else(|| "X-Api-Key".to_string());
                        Some((header_name, secret))
                    }
                    Err(_) => {
                        return ModelRouteDecision::Deny {
                            err_class: ErrorClass::Internal,
                            http_status: 503,
                            reason: "upstream credential unavailable".to_string(),
                        };
                    }
                }
            }
            _ => None,
        };

        // Sliding-window RPM check
        let now = Instant::now();
        let window = Duration::from_secs(RPM_WINDOW_SECS);
        if let Some(limit) = alias.rpm_limit
            && let Ok(mut rpm_map) = self.rpm_windows.lock()
        {
            let queue = rpm_map.entry(alias.alias.clone()).or_default();
            while queue
                .front()
                .is_some_and(|t| now.duration_since(*t) >= window)
            {
                queue.pop_front();
            }
            if queue.len() >= limit as usize {
                return ModelRouteDecision::Deny {
                    err_class: ErrorClass::RateLimited,
                    http_status: 429,
                    reason: format!(
                        "rate limit exceeded ({limit} rpm) for model alias '{}'",
                        alias.alias
                    ),
                };
            }
        }

        // Daily UTC USD budget check
        let today = Utc::now().date_naive();
        let est_cost = req
            .estimated_cost_usd
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(0.0);
        if let Some(budget) = alias.daily_budget_usd
            && let Ok(mut spend_map) = self.daily_spend.lock()
        {
            let entry = spend_map.entry(alias.alias.clone()).or_insert((today, 0.0));
            if entry.0 != today {
                *entry = (today, 0.0);
            }
            if entry.1 + est_cost > budget + f64::EPSILON
                || (est_cost == 0.0 && entry.1 >= budget && budget > 0.0)
            {
                return ModelRouteDecision::Deny {
                    err_class: ErrorClass::BudgetExceeded,
                    http_status: 429,
                    reason: format!(
                        "daily USD budget ({budget:.2}) exceeded for model alias '{}'",
                        alias.alias
                    ),
                };
            }
            entry.1 += est_cost;
        }

        // Commit RPM timestamp now that all checks succeeded
        if alias.rpm_limit.is_some()
            && let Ok(mut rpm_map) = self.rpm_windows.lock()
        {
            let queue = rpm_map.entry(alias.alias.clone()).or_default();
            queue.push_back(now);
        }

        ModelRouteDecision::Allow {
            upstream_id: upstream.id.clone(),
            upstream_url: upstream.url.clone(),
            upstream_model: alias.upstream_model.clone(),
            context_window: alias.context_window,
            max_output_tokens: alias.max_output_tokens,
            auth_header,
        }
    }

    fn ai_connect_snapshot(
        &self,
        recent_plans: Vec<ControlPlanSummary>,
        can_rollback: bool,
    ) -> AiConnectSnapshot {
        let counts = self.tool_counts.read().ok();
        let mcp_profiles = self
            .config
            .ai_pipe
            .mcp_profiles
            .iter()
            .map(|p| {
                let observed = counts.as_ref().and_then(|c| c.get(&p.id).copied());
                let (upstream_tool_count, exposed_tool_count) = match observed {
                    Some((orig, filt)) => (Some(orig), filt),
                    None => (None, p.allow_tools.len()),
                };
                AiPipeProfileView {
                    id: p.id.clone(),
                    path: p.path.clone(),
                    upstream_id: p.upstream_id.clone(),
                    auth_scheme: p.auth_scheme.clone(),
                    read_only: p.read_only,
                    upstream_tool_count,
                    exposed_tool_count,
                    allow_tools: p.allow_tools.clone(),
                    deny_tools: p.deny_tools.clone(),
                    strip_headers: p.strip_headers.clone(),
                    inject_headers: p.inject_headers.clone(),
                    max_response_bytes: p.max_response_bytes,
                    health: HealthStatus::Healthy,
                }
            })
            .collect();

        let model_contracts = self
            .config
            .ai_pipe
            .model_aliases
            .iter()
            .map(|m| ModelContractView {
                alias: m.alias.clone(),
                upstream_id: m.upstream_id.clone(),
                upstream_model: m.upstream_model.clone(),
                context_window: m.context_window,
                max_output_tokens: m.max_output_tokens,
                allowed_efforts: m.allowed_efforts.clone(),
                denied_efforts: m.denied_efforts.clone(),
                rpm_limit: m.rpm_limit,
                daily_budget_usd: m.daily_budget_usd,
                enabled: m.enabled,
                phase_note: m.phase_note.clone(),
            })
            .collect();

        AiConnectSnapshot {
            generated_at: Utc::now(),
            mcp_profiles,
            model_contracts,
            client_snippets: Self::generate_client_snippets(&self.config, None),
            recent_plans,
            control_mcp_path: self.config.control_mcp.path.clone(),
            can_rollback,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_ref::DefaultVaultRef;
    use cardo_core::config::{SecretRef, VaultConfig};
    use cardo_core::crypto::{sha256_hex, write_file_0600};
    use cardo_core::module::SlotKind;

    fn test_manifest(slot: SlotKind, caps: Vec<Capability>) -> ModuleManifest {
        ModuleManifest {
            id: format!("cardo.test.{}", slot.as_str()),
            version: "0.1.0".to_string(),
            slot,
            sha256: sha256_hex(slot.as_str().as_bytes()),
            ed25519_sig: String::new(),
            capabilities: caps,
            description: "test".to_string(),
            builtin: true,
        }
    }

    fn example_ai_pipe() -> (DefaultAiPipe, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let model_key = dir.path().join("model.key");
        write_file_0600(&model_key, b"upstream-model-token-999").unwrap();

        let raw = include_str!("../../../cardo.example.yaml");
        let mut cfg = CardoConfig::load_from_yaml_str(raw).unwrap();
        // Point model upstream auth_secret_ref at our temp 0600 secret file
        for up in &mut cfg.ai_pipe.upstreams {
            if up.id == "model-gateway-local" {
                up.auth_secret_ref = Some(SecretRef::new(format!("file:{}", model_key.display())));
            }
        }
        // Tight RPM & budget on fast-lite for deterministic testing
        for alias in &mut cfg.ai_pipe.model_aliases {
            if alias.alias == "cardo/fast-lite" {
                alias.rpm_limit = Some(2);
                alias.daily_budget_usd = Some(1.0);
            }
        }
        // Add a read-only profile with empty allow_tools to test heuristic write blocking
        cfg.ai_pipe.mcp_profiles.push(McpProfileConfig {
            id: "generic-ro".to_string(),
            path: "/mcp/generic/ro".to_string(),
            upstream_id: "nmem-local".to_string(),
            auth_scheme: "amp_jwt".to_string(),
            read_only: true,
            allow_tools: Vec::new(),
            deny_tools: Vec::new(),
            write_tool_prefixes: vec!["write_".to_string(), "delete_".to_string()],
            strip_headers: vec!["x-nmem-space-protocol".to_string()],
            inject_headers: BTreeMap::new(),
            max_response_bytes: Some(256),
            rate_limit_rpm: None,
            resource_name: Some("Generic RO".to_string()),
            scopes: vec!["mcp:tools".to_string()],
        });

        let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
            test_manifest(
                SlotKind::VaultRef,
                vec![Capability::ReadConfig, Capability::ReadSecretsRef],
            ),
            VaultConfig::default(),
        ));

        let pipe = DefaultAiPipe::new(
            test_manifest(
                SlotKind::AiPipe,
                vec![
                    Capability::ReadConfig,
                    Capability::ReadSecretsRef,
                    Capability::InspectTraffic,
                    Capability::ModifyHeaders,
                    Capability::EnforceToolPolicy,
                    Capability::RouteModels,
                ],
            ),
            cfg,
            vault,
        );
        (pipe, dir)
    }

    #[test]
    fn mcp_request_inspection_strips_bad_headers_injects_headers_and_blocks_writes() {
        let (pipe, _dir) = example_ai_pipe();

        // Exact & subpath profile matching
        assert_eq!(pipe.match_profile("/mcp/nmem/ro").unwrap().id, "nmem-ro");
        assert_eq!(
            pipe.match_profile("/mcp/nmem/ro/sse").unwrap().id,
            "nmem-ro"
        );
        assert!(pipe.match_profile("/mcp/unknown").is_none());

        // Allowed tool strips X-Nmem-Space-Protocol (case-insensitive) & injects profile header
        let hdrs = BTreeMap::from([
            ("X-Nmem-Space-Protocol".to_string(), "exact-v1".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ]);
        let allow_req = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "memory_search", "arguments": { "q": "cardo" } }
        });
        match pipe.inspect_mcp_request("nmem-ro", &hdrs, Some(&allow_req)) {
            McpInspectDecision::Allow {
                stripped_headers,
                injected_headers,
                tool_name,
                ..
            } => {
                assert_eq!(stripped_headers, vec!["X-Nmem-Space-Protocol"]);
                assert_eq!(
                    injected_headers
                        .get("x-nowledge-tool-schema-profile")
                        .map(String::as_str),
                    Some("google_genai")
                );
                assert_eq!(tool_name.as_deref(), Some("memory_search"));
            }
            McpInspectDecision::Block { reason, .. } => {
                panic!("expected Allow, got Block: {reason}")
            }
        }

        // Write/delete tool blocked with PolicyBlocked + JSON-RPC -32003
        let deny_req = json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "memory_delete", "arguments": { "id": "m1" } }
        });
        match pipe.inspect_mcp_request("nmem-ro", &hdrs, Some(&deny_req)) {
            McpInspectDecision::Block {
                err_class,
                http_status,
                jsonrpc_error,
                ..
            } => {
                assert_eq!(err_class, ErrorClass::PolicyBlocked);
                assert_eq!(http_status, 403);
                assert_eq!(jsonrpc_error["id"], 8);
                assert_eq!(jsonrpc_error["error"]["code"], -32003);
                assert_eq!(
                    jsonrpc_error["error"]["data"]["err_class"],
                    "policy_blocked"
                );
            }
            McpInspectDecision::Allow { .. } => panic!("expected Block for memory_delete"),
        }

        // Read-only heuristic blocks mutate verbs (e.g. memory_add, revise_note, forget_fact)
        // while allowing read tools (e.g. dataset_read)
        for blocked_tool in ["memory_add", "revise_note", "forget_fact", "updateMemory"] {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": { "name": blocked_tool }
            });
            assert!(
                matches!(
                    pipe.inspect_mcp_request("generic-ro", &hdrs, Some(&req)),
                    McpInspectDecision::Block {
                        err_class: ErrorClass::PolicyBlocked,
                        ..
                    }
                ),
                "expected {blocked_tool} to be blocked under read_only profile"
            );
        }
        let read_req = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "dataset_read" }
        });
        assert!(matches!(
            pipe.inspect_mcp_request("generic-ro", &hdrs, Some(&read_req)),
            McpInspectDecision::Allow { .. }
        ));
    }

    #[test]
    fn mcp_response_prunes_tools_list_updates_snapshot_and_truncates_utf8_safely() {
        let (pipe, _dir) = example_ai_pipe();

        let tools_list = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [
                    { "name": "memory_search" },
                    { "name": "memory_get" },
                    { "name": "memory_add" },
                    { "name": "memory_delete" },
                    { "name": "memory_purge" }
                ]
            }
        });

        let rewritten = pipe.rewrite_mcp_response("nmem-ro", tools_list);
        assert_eq!(rewritten.original_tools_count, Some(5));
        assert_eq!(rewritten.filtered_tools_count, Some(2));
        assert!(!rewritten.truncated);
        let kept: Vec<&str> = rewritten.body["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(kept, vec!["memory_search", "memory_get"]);

        // Live snapshot reflects observed upstream vs exposed counts + sanitized snippets
        let snap = pipe.ai_connect_snapshot(Vec::new(), false);
        let prof_view = snap
            .mcp_profiles
            .iter()
            .find(|p| p.id == "nmem-ro")
            .unwrap();
        assert_eq!(prof_view.upstream_tool_count, Some(5));
        assert_eq!(prof_view.exposed_tool_count, 2);
        assert_eq!(snap.client_snippets.len(), 5);
        for snippet in &snap.client_snippets {
            assert!(!snippet.snippet.contains("upstream-model-token-999"));
        }

        // UTF-8 safe truncation (multi-byte CJK chars) on text & JSON response
        let huge_cjk = "中文测试数据".repeat(100);
        let (trunc_text, was_trunc) = pipe.truncate_text_response("generic-ro", &huge_cjk);
        assert!(was_trunc);
        assert!(trunc_text.len() <= 256);
        assert!(trunc_text.contains("[cardo: truncated from"));

        let oversized_json = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "content": [{ "type": "text", "text": huge_cjk }]
            }
        });
        let trunc_resp = pipe.rewrite_mcp_response("generic-ro", oversized_json);
        assert!(trunc_resp.truncated);
        let serialized = serde_json::to_string(&trunc_resp.body).unwrap();
        assert!(serialized.contains("[cardo: truncated from"));
    }

    #[test]
    fn model_router_enforces_effort_caps_rpm_budget_and_resolves_vault_auth() {
        let (pipe, _dir) = example_ai_pipe();

        // Denied effort blocked
        let denied_eff = pipe.route_model(&ModelRouteRequest {
            alias: "cardo/fast-lite".to_string(),
            effort: Some("high".to_string()),
            principal: "agent-1".to_string(),
            estimated_cost_usd: Some(0.1),
        });
        assert!(matches!(
            denied_eff,
            ModelRouteDecision::Deny {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 403,
                ..
            }
        ));

        // 1st allowed call succeeds with resolved upstream Bearer header
        let ok1 = pipe.route_model(&ModelRouteRequest {
            alias: "cardo/fast-lite".to_string(),
            effort: Some("low".to_string()),
            principal: "agent-1".to_string(),
            estimated_cost_usd: Some(0.6),
        });
        match ok1 {
            ModelRouteDecision::Allow {
                upstream_model,
                context_window,
                auth_header,
                ..
            } => {
                assert_eq!(upstream_model, "example-fast-v4");
                assert_eq!(context_window, 128000);
                assert_eq!(
                    auth_header,
                    Some((
                        "Authorization".to_string(),
                        "Bearer upstream-model-token-999".to_string()
                    ))
                );
            }
            ModelRouteDecision::Deny { reason, .. } => panic!("expected Allow: {reason}"),
        }

        // Budget exceeded (0.6 + 0.5 > 1.0) -> 429 BudgetExceeded
        let budget_deny = pipe.route_model(&ModelRouteRequest {
            alias: "cardo/fast-lite".to_string(),
            effort: Some("low".to_string()),
            principal: "agent-1".to_string(),
            estimated_cost_usd: Some(0.5),
        });
        assert!(matches!(
            budget_deny,
            ModelRouteDecision::Deny {
                err_class: ErrorClass::BudgetExceeded,
                http_status: 429,
                ..
            }
        ));

        // 2nd allowed call fits within budget (0.6 + 0.3 = 0.9 <= 1.0)
        assert!(matches!(
            pipe.route_model(&ModelRouteRequest {
                alias: "cardo/fast-lite".to_string(),
                effort: Some("medium".to_string()),
                principal: "agent-1".to_string(),
                estimated_cost_usd: Some(0.3),
            }),
            ModelRouteDecision::Allow { .. }
        ));

        // 3rd call hits RPM limit (2 rpm) -> 429 RateLimited
        let rpm_deny = pipe.route_model(&ModelRouteRequest {
            alias: "cardo/fast-lite".to_string(),
            effort: Some("low".to_string()),
            principal: "agent-1".to_string(),
            estimated_cost_usd: Some(0.01),
        });
        assert!(matches!(
            rpm_deny,
            ModelRouteDecision::Deny {
                err_class: ErrorClass::RateLimited,
                http_status: 429,
                ..
            }
        ));

        // Unknown alias -> 404 PolicyBlocked
        assert!(matches!(
            pipe.route_model(&ModelRouteRequest {
                alias: "cardo/nonexistent".to_string(),
                effort: None,
                principal: "agent-1".to_string(),
                estimated_cost_usd: None,
            }),
            ModelRouteDecision::Deny {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 404,
                ..
            }
        ));
    }

    #[test]
    fn jsonrpc_batch_cannot_bypass_tool_policy() {
        let (pipe, _dir) = example_ai_pipe();
        let batch = json!([
            { "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "memory_search" } },
            { "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "memory_delete" } }
        ]);
        assert!(matches!(
            pipe.inspect_mcp_request("nmem-ro", &BTreeMap::new(), Some(&batch)),
            McpInspectDecision::Block {
                err_class: ErrorClass::PolicyBlocked,
                http_status: 403,
                ..
            }
        ));
    }
}
