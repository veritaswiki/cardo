//! 坎 (`AiPipeSlot`) — Virtual MCP tool pruning (`tools/list`), physical write/deny
//! tool interception (`tools/call` -> `policy_blocked`), bad-header stripping
//! (`x-nmem-space-protocol`), header injection, UTF-8-safe bounded response
//! truncation, and logical model alias routing (effort caps + RPM + daily USD budget).

mod mcp_policy;
mod model_router;

pub use mcp_policy::evaluate_tool_policy;

use crate::snippets::{AiPipeSnippetContext, generate_client_snippets};
use cardo_core::config::{
    AiPipeConfig, AiUpstreamConfig, McpProfileConfig, ModelAliasConfig, normalize_route_path,
};
use cardo_core::model::{
    AiConnectSnapshot, AiPipeProfileView, ControlPlanSummary, HealthStatus, ModelContractView,
};
use cardo_core::module::{
    AiPipeSlot, Capability, CapabilityGuard, McpInspectDecision, McpResponseRewrite,
    ModelRouteDecision, ModelRouteRequest, ModuleManifest, SandboxGuard, SlotHealth, VaultRefSlot,
};
use chrono::{NaiveDate, Utc};
use mcp_policy::CompiledProfile;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub(super) const DEFAULT_MAX_RESPONSE_BYTES: usize = 262_144;
pub(super) const RPM_WINDOW_SECS: u64 = 60;
pub(super) const MAX_TRACKED_KEYS: usize = 4096;

/// Builtin 坎 (`AiPipeSlot`) implementation (narrowed strictly to `AiPipeConfig` +
/// `AiPipeSnippetContext`, never ingesting full `CardoConfig`).
pub struct DefaultAiPipe {
    manifest: ModuleManifest,
    pub(super) guard: CapabilityGuard,
    pub(super) config: AiPipeConfig,
    compiled_profiles: Vec<CompiledProfile>,
    profiles_by_id: HashMap<String, usize>,
    profiles_by_exact_path: HashMap<String, usize>,
    prefix_order: Vec<usize>,
    aliases_by_name: HashMap<String, usize>,
    upstreams_by_id: HashMap<String, usize>,
    snippet_ctx: AiPipeSnippetContext,
    pub(super) vault: Arc<dyn VaultRefSlot>,
    /// Per-alias sliding 60-second request timestamps for RPM limiting (capped at `MAX_TRACKED_KEYS`).
    pub(super) rpm_windows: Mutex<HashMap<String, VecDeque<Instant>>>,
    /// Per-alias UTC daily USD budget ledger: `alias -> (utc_date, spent_usd)` (capped at `MAX_TRACKED_KEYS`).
    pub(super) daily_spend: Mutex<HashMap<String, (NaiveDate, f64)>>,
}

impl DefaultAiPipe {
    pub fn new(
        manifest: ModuleManifest,
        config: AiPipeConfig,
        snippet_ctx: AiPipeSnippetContext,
        vault: Arc<dyn VaultRefSlot>,
    ) -> Self {
        let guard = CapabilityGuard::from_manifest(&manifest);

        let mut compiled_profiles = Vec::with_capacity(config.mcp_profiles.len());
        let mut profiles_by_id = HashMap::with_capacity(config.mcp_profiles.len());
        let mut profiles_by_exact_path = HashMap::with_capacity(config.mcp_profiles.len());
        for (idx, profile) in config.mcp_profiles.iter().enumerate() {
            let norm_path = normalize_route_path(&profile.path);
            profiles_by_id.entry(profile.id.clone()).or_insert(idx);
            profiles_by_exact_path
                .entry(norm_path.clone())
                .or_insert(idx);
            compiled_profiles.push(CompiledProfile::compile(idx, profile, norm_path));
        }

        let mut prefix_order: Vec<usize> = (0..compiled_profiles.len()).collect();
        prefix_order.sort_by(|&a, &b| {
            compiled_profiles[b]
                .norm_path
                .len()
                .cmp(&compiled_profiles[a].norm_path.len())
        });

        let mut aliases_by_name = HashMap::with_capacity(config.model_aliases.len());
        for (idx, alias) in config.model_aliases.iter().enumerate() {
            aliases_by_name.entry(alias.alias.clone()).or_insert(idx);
        }

        let mut upstreams_by_id = HashMap::with_capacity(config.upstreams.len());
        for (idx, upstream) in config.upstreams.iter().enumerate() {
            upstreams_by_id.entry(upstream.id.clone()).or_insert(idx);
        }

        Self {
            manifest,
            guard,
            config,
            compiled_profiles,
            profiles_by_id,
            profiles_by_exact_path,
            prefix_order,
            aliases_by_name,
            upstreams_by_id,
            snippet_ctx,
            vault,
            rpm_windows: Mutex::new(HashMap::new()),
            daily_spend: Mutex::new(HashMap::new()),
        }
    }

    #[inline]
    fn find_compiled_profile(
        &self,
        profile_id: &str,
    ) -> Option<(&McpProfileConfig, &CompiledProfile)> {
        if self.compiled_profiles.len() <= 16 {
            for (idx, profile) in self.config.mcp_profiles.iter().enumerate() {
                if profile.id == profile_id {
                    return Some((profile, &self.compiled_profiles[idx]));
                }
            }
            return None;
        }
        let &idx = self.profiles_by_id.get(profile_id)?;
        Some((&self.config.mcp_profiles[idx], &self.compiled_profiles[idx]))
    }

    #[inline]
    pub(super) fn find_alias(&self, alias: &str) -> Option<&ModelAliasConfig> {
        if self.config.model_aliases.len() <= 16 {
            return self.config.model_aliases.iter().find(|a| a.alias == alias);
        }
        let &idx = self.aliases_by_name.get(alias)?;
        self.config.model_aliases.get(idx)
    }

    #[inline]
    pub(super) fn find_upstream(&self, upstream_id: &str) -> Option<&AiUpstreamConfig> {
        if self.config.upstreams.len() <= 16 {
            return self.config.upstreams.iter().find(|u| u.id == upstream_id);
        }
        let &idx = self.upstreams_by_id.get(upstream_id)?;
        self.config.upstreams.get(idx)
    }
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
        self.match_profile_impl(path)
    }

    fn inspect_mcp_request(
        &self,
        profile_id: &str,
        headers: &BTreeMap<String, String>,
        body: Option<&Value>,
    ) -> McpInspectDecision {
        self.inspect_mcp_request_impl(profile_id, headers, body)
    }

    fn rewrite_mcp_response(&self, profile_id: &str, body: Value) -> McpResponseRewrite {
        self.rewrite_mcp_response_impl(profile_id, body)
    }

    fn truncate_text_response(&self, profile_id: &str, raw: &str) -> (String, bool) {
        self.truncate_text_response_impl(profile_id, raw)
    }

    fn route_model(&self, req: &ModelRouteRequest) -> ModelRouteDecision {
        self.route_model_impl(req)
    }

    fn ai_connect_snapshot(
        &self,
        recent_plans: Vec<ControlPlanSummary>,
        can_rollback: bool,
    ) -> AiConnectSnapshot {
        let mcp_profiles = self
            .config
            .mcp_profiles
            .iter()
            .zip(self.compiled_profiles.iter())
            .map(|(p, compiled)| {
                let (upstream_tool_count, exposed_tool_count) =
                    if compiled.has_observed.load(Ordering::Acquire) {
                        (
                            Some(compiled.observed_orig.load(Ordering::Relaxed)),
                            compiled.observed_filtered.load(Ordering::Relaxed),
                        )
                    } else {
                        (None, p.allow_tools.len())
                    };
                AiPipeProfileView {
                    id: p.id.clone(),
                    path: p.path.clone(),
                    upstream_id: p.upstream_id.clone(),
                    auth_scheme: p.auth_scheme.as_str().to_string(),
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
            client_snippets: generate_client_snippets(&self.config, &self.snippet_ctx, None),
            recent_plans,
            control_mcp_path: self.snippet_ctx.control_mcp_path.clone(),
            can_rollback,
            workspace_id: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_ref::DefaultVaultRef;
    use cardo_core::config::{AuthSchemeRequirement, CardoConfig, SecretRef, VaultConfig};
    use cardo_core::crypto::{sha256_hex, write_file_0600};
    use cardo_core::model::ErrorClass;
    use cardo_core::module::SlotKind;
    use serde_json::json;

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

        let raw = include_str!("../../../../cardo.example.yaml");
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
            auth_scheme: AuthSchemeRequirement::AmpJwt,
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
            unwrap_sse_json: false,
        });

        let vault: Arc<dyn VaultRefSlot> = Arc::new(DefaultVaultRef::new(
            test_manifest(
                SlotKind::VaultRef,
                vec![Capability::ReadConfig, Capability::ReadSecretsRef],
            ),
            VaultConfig::default(),
        ));

        let snippet_ctx = AiPipeSnippetContext::from_config(&cfg);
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
            cfg.ai_pipe,
            snippet_ctx,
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

    #[test]
    fn model_router_caps_and_prunes_rpm_and_spend_tracking_maps() {
        let (pipe, _dir) = example_ai_pipe();
        let stale_instant = Instant::now()
            .checked_sub(std::time::Duration::from_secs(RPM_WINDOW_SECS + 5))
            .unwrap_or_else(Instant::now);
        let yesterday = Utc::now().date_naive() - chrono::Duration::days(1);

        {
            let mut rpm = pipe.rpm_windows.lock().unwrap();
            for i in 0..MAX_TRACKED_KEYS {
                let mut q = VecDeque::new();
                q.push_back(stale_instant);
                rpm.insert(format!("stale-alias-{i}"), q);
            }
            assert_eq!(rpm.len(), MAX_TRACKED_KEYS);
        }
        {
            let mut spend = pipe.daily_spend.lock().unwrap();
            for i in 0..MAX_TRACKED_KEYS {
                spend.insert(format!("stale-alias-{i}"), (yesterday, 1.0));
            }
            assert_eq!(spend.len(), MAX_TRACKED_KEYS);
        }

        let res = pipe.route_model(&ModelRouteRequest {
            alias: "cardo/fast-lite".to_string(),
            effort: Some("low".to_string()),
            principal: "agent-1".to_string(),
            estimated_cost_usd: Some(0.1),
        });
        assert!(matches!(res, ModelRouteDecision::Allow { .. }));

        let rpm_len = pipe.rpm_windows.lock().unwrap().len();
        let spend_len = pipe.daily_spend.lock().unwrap().len();
        assert!(
            rpm_len <= MAX_TRACKED_KEYS,
            "rpm_windows exceeded MAX_TRACKED_KEYS: {rpm_len}"
        );
        assert!(
            spend_len <= MAX_TRACKED_KEYS,
            "daily_spend exceeded MAX_TRACKED_KEYS: {spend_len}"
        );
        // Stale yesterday spend entries must have been pruned
        assert_eq!(spend_len, 1);
    }
}
